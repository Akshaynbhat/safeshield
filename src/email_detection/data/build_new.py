"""The second email batch: read SafeShield_Email_Datasets_New, map labels, drop duplicates and split what is new.

    .venv312\\Scripts\\python -m src.email_detection.data.build_new

Nothing in the source folder is changed, and archives are read in memory, never extracted to disk. Every record from
every source gets one row in data/processed/email_new/records.parquet, with the reason it was kept, set aside or dropped,
so each removal can be traced. manifest.csv is the same table without the text. Counts go to
reports/email_pipeline_v2/build_results.json.

Labels map to the email model's two classes only when the source's own definition matches:
  * phishing: Phishing Pot (honeypot phishing, CC BY-NC 4.0) and PhishMMF's copy of it, when the message asks for a
    login, account details, a payment or a transfer, or offers money to claim (honeypots also catch plain marketing)
  * legitimate: PhishMMF's CEAS 2008 and SpamAssassin ham, Dror Rabin "safe email" (CEAS 2008)
  * set aside whole: IBM (Enron-Spam style: its "Phishing" is advertising, its "Normal" is Enron mail the first build
    samples, and its tokenised style is its own) and PhishMMF's Datacon 2023 (mostly Chinese; the English part is
    journal and conference adverts)
  * not mapped, evaluation only: CW-L ("unsolicited", spam, scam and phishing left unsorted by its authors)
  * set aside: Dror Rabin "phishing email" (CEAS 2008 spam: pill and dating adverts carry the label), anything not
    in English (the model reads English words), and phishing-labelled mail that reads as advertising spam
  * synthetic, kept apart: E-PhishLLM (LLM-written); training on it needs --allow-synthetic
Duplicates, in order: the same file bytes; the same masked model text; the same text once punctuation, digits and
spacing are dropped; near-duplicates (5-word shingles, Jaccard >= 0.7, as the first build); and each of these against
the first build's 20,589 messages (data/processed/email/messages.parquet). One message is kept per near-duplicate
group. A duplicate set whose members carry opposite labels is set aside whole.
"""

from __future__ import annotations

import argparse
import ast
import csv
import hashlib
import io
import json
import re
import time
import zipfile
from collections import Counter, defaultdict
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from src.email_detection.data.build import (
    SUBJECT_PREFIX,
    Groups,
    near_duplicate_pairs,
    simhash,
    year_of,
)
from src.email_detection.features import (
    FEATURE_NAMES,
    FREE_MAIL,
    engineered,
    mask,
    model_text,
)
from src.email_detection.inference import MIN_WORDS
from src.email_detection.parsing import parse_bytes

ROOT = Path(__file__).resolve().parents[3]
NEW = ROOT / "SafeShield_Email_Datasets_New"
OLD = ROOT / "data" / "processed" / "email" / "messages.parquet"
OUT = ROOT / "data" / "processed" / "email_new"
REPORTS = ROOT / "reports" / "email_pipeline_v2"
SEED = 20261130
SPLIT_SHARES = (0.70, 0.15)  # train, validation; the rest is test
# The order a duplicate set keeps its copy from: full .eml files before flattened copies, real mail before generated.
PRIORITY = ["phishing_pot", "cwl", "phishmmf_ceas08", "phishmmf_spamassassin", "phishmmf_phishing_pot", "phishmmf_datacon2023",
            "ibm", "dror_rabin", "e_phishllm", "spaphish"]
LICENCES = {"phishing_pot": "CC BY-NC 4.0 (non-commercial only)", "cwl": "MIT", "phishmmf": "MIT (repackages CEAS 2008, SpamAssassin, "
            "Datacon 2023 and Phishing Pot; their own terms apply)", "ibm": "not stated", "dror_rabin": "not stated (from a Kaggle set)",
            "e_phishllm": "CC BY 4.0", "spaphish": "see its README"}

_ENGLISH = frozenset(["the", "and", "to", "of", "you", "your", "for", "is", "in", "this", "that", "we", "please", "with", "on", "be", "are", "have", "it", "our", "will", "from", "not", "or", "as", "at", "by", "if", "can", "an", "all", "would", "which", "there", "their", "been", "has", "was", "were", "they", "he", "she", "his", "her", "them", "my", "me", "i", "do", "any"])
_NON_LATIN = re.compile(r"[Ѐ-ӿ֐-ۿऀ-෿฀-๿぀-ヿ㐀-鿿가-힯]")
_LETTERS = re.compile(r"[^a-z]+")
# Advertising spam that some sources file under "phishing": medicines, adult, casino, replica goods, SEO and mailing offers.
_ADVERT = re.compile(r"\b(?:viagra|cialis|levitra|pharmacy|pills?|meds|erectile|penis|enlarge\w*|sexual|dating|singles|casino|poker|"
                     r"slots?|replica|rolex|watches|seo|backlinks|weight loss|diet|mortgage rates?|unsubscribe from this list|stock alert|"
                     r"hot stock|newsletter)\b", re.IGNORECASE)
# What makes mail phishing or a scam rather than unwanted marketing: it asks for a login, account details, a payment or a
# transfer, or dangles money to be claimed. Phishing-labelled mail without any of these is set aside as probable spam.
_PHISHING_ASK = re.compile(r"\b(?:password|passcode|verify|verification|confirm|login|log in|sign in|account|suspend\w*|locked|unusual activity|"
                           r"invoice|payment|refund|wallet|seed phrase|bank|card|ssn|credentials|security alert|update your|"
                           r"beneficiary|inheritance|lottery|winner|claim|fund|wire|transfer|bitcoin|crypto|investment|loan|tax|parcel|"
                           r"delivery fee|customs)\b", re.IGNORECASE)
# Publishers' anonymisation left the same words in every message of a source: Phishing Pot replaced recipients with
# phishing@pot (and greetings with "phishing"), CW-L with "redacted". Left in, they would tell the model the label.
_ANONYMISED = {"phishing_pot": re.compile(r"\b(?:phishing|pot)\b"), "phishmmf_phishing_pot": re.compile(r"\b(?:phishing|pot)\b"),
               "cwl": re.compile(r"\bredacted\b")}
_DROR = re.compile(r"(?s)^(?:Is the following email safe or phishing\?+\s*)?(?:Date:\s*(?P<date>[^\n]*)\s*)?(?:Sender:\s*(?P<sender>[^\n]*)\s*)?"
                   r"(?:Receiver:\s*[^\n]*\s*)?(?:Email Subject:\s*(?P<subject>[^\n]*)\s*)?(?:Email Body:\s*)?(?P<body>.*?)"
                   r"(?:\s*Email type is:.*)?$")


# ---------------------------------------------------------------- readers: each yields one dict per source record


def _record(dataset: str, sub: str, record: str, path: str, original: str, mapped: str | None, *, raw: bytes | None = None,
            fields: dict[str, str] | None = None, synthetic: bool = False, language: str | None = None, note: str = "") -> dict[str, Any]:
    return {"dataset": dataset, "sub_source": sub, "record": record, "path": path, "original_label": original, "mapped_label": mapped,
            "raw": raw, "fields": fields, "synthetic": synthetic, "given_language": language, "note": note}


def _eml_files(folder: Path) -> Iterator[Path]:
    yield from sorted(path for path in folder.rglob("*.eml") if ".git" not in path.parts)


def phishing_pot() -> Iterator[dict[str, Any]]:
    # email/oroginal3989.csv is a list of people's contact details, not mail: it is never opened.
    for path in _eml_files(NEW / "Phishing_Pot" / "email"):
        yield _record("phishing_pot", "eml", path.name, str(path.relative_to(NEW)), "phishing (honeypot)", "phishing", raw=path.read_bytes())


def cwl() -> Iterator[dict[str, Any]]:
    for path in _eml_files(NEW / "CW-L_Email_Corpus" / "submissions" / "email"):
        yield _record("cwl", "eml", path.stem[:16], str(path.relative_to(NEW)), "unsolicited (spam, scam or phishing, unsorted)", "unwanted",
                      raw=path.read_bytes(), note="routing headers stripped and URLs defanged by the publisher")


def _phishmmf_text(value: Any) -> str:
    """PhishMMF's phishing files store the body as a printed Python dict: {'text': ..., 'html': {'text': ...}}."""
    if isinstance(value, str) and value.startswith("{"):
        try:
            value = ast.literal_eval(value)  # literals only: nothing is executed
        except (ValueError, SyntaxError):
            return value
    if isinstance(value, dict):
        html = value.get("html")
        parts = [str(value.get("text") or ""), str(html.get("text") or "") if isinstance(html, dict) else ""]
        return "\n".join(part for part in parts if part.strip())
    return str(value or "")


def _metadata(value: Any) -> dict[str, Any]:
    if isinstance(value, str) and value.startswith("{"):
        try:
            value = ast.literal_eval(value)
        except (ValueError, SyntaxError):
            return {}
    return value if isinstance(value, dict) else {}


def phishmmf() -> Iterator[dict[str, Any]]:
    parts = {"CEAS_08_0": ("phishmmf_ceas08", "legitimate"), "SpamAssasin_0": ("phishmmf_spamassassin", "legitimate"),
             "phishing_pot": ("phishmmf_phishing_pot", "phishing"),
             # Datacon 2023 is mostly Chinese, and its English part is journal and conference adverts, not phishing.
             "datacon2023_1": ("phishmmf_datacon2023", None), "datacon2023_2": ("phishmmf_datacon2023", None)}
    for name, (dataset, mapped) in parts.items():
        with zipfile.ZipFile(NEW / "PhishMMF" / f"{name}.zip") as archive:
            for index, line in enumerate(archive.open(f"{name}.jsonl")):
                row = json.loads(line)
                meta = _metadata(row.get("Metadata"))
                lowered = {str(key).casefold(): value for key, value in meta.items()}
                fields = {"subject": str(row.get("subject") or lowered.get("subject") or ""),
                          "sender": str(row.get("sender") or lowered.get("from") or lowered.get("sender") or ""),
                          "date": str(row.get("date") or lowered.get("date") or ""),
                          "body": _phishmmf_text(row.get("body") if "body" in row else row.get("Body"))}
                yield _record(dataset, name, f"{name}#{row.get('Index', index)}", f"PhishMMF/{name}.zip", f"label {row.get('label')}", mapped,
                              fields=fields, note="flattened by PhishMMF: no raw headers" if mapped else
                              "Datacon 2023: mostly Chinese; its English part is journal and conference adverts labelled phishing")


def ibm() -> Iterator[dict[str, Any]]:
    for part in ("train", "test"):
        table = pq.read_table(NEW / "IBM" / "data" / f"{part}-00000-of-00001.parquet")
        for row in table.to_pylist():
            # Set aside whole: its "Phishing" rows read as Enron-Spam advertising (software, offers, stock), its "Normal"
            # rows are Enron mail the first build already samples, and its lower-cased, space-split style belongs to it alone.
            yield _record("ibm", part, f"{part}#{row['index']}", f"IBM/data/{part}", row["Classify"], None,
                          fields={"subject": "", "sender": "", "date": "", "body": row["message"] or ""},
                          note="Enron-Spam style source: 'Phishing' is advertising spam, and the tokenised style is a shortcut")


def dror_rabin() -> Iterator[dict[str, Any]]:
    for part in ("train", "test"):
        table = pq.read_table(NEW / "Dror_Rabin" / "data" / f"{part}-00000-of-00001.parquet")
        for index, row in enumerate(table.to_pylist()):
            found = _DROR.match(row["text"] or "")
            fields = {key: (found.group(key) or "") if found else "" for key in ("subject", "sender", "date")}
            fields["body"] = found.group("body") if found else (row["text"] or "")
            # CEAS 2008 spam (pills, dating) carries "phishing email" here, so that side is set aside, not trained on.
            mapped = "legitimate" if row["email_type"] == "safe email" else None
            yield _record("dror_rabin", part, f"{part}#{index}", f"Dror_Rabin/data/{part}", row["email_type"], mapped, fields=fields,
                          note="" if mapped else "source labels CEAS 2008 spam as phishing")


def e_phishllm() -> Iterator[dict[str, Any]]:
    rows = json.loads((NEW / "E-PhishLLM" / "ephishLLM.json").read_text(encoding="utf-8"))
    for index, row in enumerate(rows):
        mapped = {0: "legitimate", 1: "phishing"}.get(row.get("type"))
        yield _record("e_phishllm", str(row.get("Language")), str(index), "E-PhishLLM/ephishLLM.json", f"type {row.get('type')}", mapped,
                      fields={"subject": row.get("Subject") or "", "sender": "", "date": "", "body": row.get("Body") or ""},
                      synthetic=True, language=str(row.get("Language") or ""))


def spaphish() -> Iterator[dict[str, Any]]:
    name = "SpaPhish A Spanish Dataset for Phishing and Psycho"
    with zipfile.ZipFile(NEW / f"{name}.zip") as archive, archive.open(f"{name}/Spaphish dataset - DiB.csv") as handle:
        for row in csv.DictReader(io.TextIOWrapper(handle, "utf-8-sig", errors="replace")):
            mapped = {"0": "legitimate", "1": "phishing"}.get(row.get("Label", ""))
            yield _record("spaphish", "csv", row.get("hash", "")[:16], f"{name}.zip", f"Label {row.get('Label')}", mapped,
                          fields={"subject": row.get("subject") or "", "sender": "", "date": row.get("date") or "", "body": row.get("body") or ""},
                          language="es")


READERS = {"phishing_pot": phishing_pot, "cwl": cwl, "phishmmf": phishmmf, "ibm": ibm, "dror_rabin": dror_rabin, "e_phishllm": e_phishllm,
           "spaphish": spaphish}


# ---------------------------------------------------------------- one record -> parsed fields


def _one_line(value: str) -> str:
    return " ".join(str(value).split())[:500]


def _as_message(fields: dict[str, str]) -> bytes:
    """A flat record as a plain-text message, so it goes through the same parser and masking as a real .eml file."""
    head = [f"Subject: {_one_line(fields.get('subject', ''))}"]
    if fields.get("sender"):
        head.append(f"From: {_one_line(fields['sender'])}")
    if fields.get("date"):
        head.append(f"Date: {_one_line(fields['date'])}")
    head.append("Content-Type: text/plain; charset=utf-8")
    return ("\n".join(head) + "\n\n" + str(fields.get("body", ""))).encode("utf-8", "replace")


def language_of(text: str, given: str | None) -> str:
    if given:
        return given.split("-")[0].casefold()
    sample = text[:4000]
    if len(_NON_LATIN.findall(sample)) > 0.15 * max(1, len(sample.replace(" ", ""))):
        return "non-latin"
    tokens = re.findall(r"[a-z']+", sample.casefold())
    if len(tokens) < 12:
        return "en" if tokens and sum(token in _ENGLISH for token in tokens) else "unknown"
    return "en" if sum(token in _ENGLISH for token in tokens) / len(tokens) >= 0.06 else "other"


def letters_key(text: str) -> str:
    """The masked text with everything but letters dropped: catches copies that differ in spacing, digits or punctuation."""
    return hashlib.sha256(_LETTERS.sub("", text.replace("emailtoken", "").replace("urltoken", "")).encode()).hexdigest()


def parse_record(row: dict[str, Any]) -> dict[str, Any]:
    raw = row["raw"] if row["raw"] is not None else _as_message(row["fields"] or {})
    out = {key: value for key, value in row.items() if key not in ("raw", "fields")}
    try:
        parsed = parse_bytes(raw)
    except Exception as error:  # noqa: BLE001 - a broken message is recorded, not fatal
        return {**out, "parse_error": f"{type(error).__name__}: {error}"[:200]}
    text = model_text(parsed)
    body = mask(parsed.body[:20_000]).casefold()
    if row["dataset"] in _ANONYMISED:
        text = " ".join(_ANONYMISED[row["dataset"]].sub(" ", text).split())
        body = " ".join(_ANONYMISED[row["dataset"]].sub(" ", body).split())
    facts = engineered(parsed)
    return {**out, "parse_error": "", "raw_sha256": hashlib.sha256(raw).hexdigest(), "text": text,
            "text_sha256": hashlib.sha256(text.encode()).hexdigest(), "letters_sha256": letters_key(text), "body_letters_sha256": letters_key(body),
            "words": len(text.split()), "language": language_of(f"{parsed.subject}\n{parsed.body}", row["given_language"]),
            "year": year_of(parsed.date), "thread": SUBJECT_PREFIX.sub("", parsed.subject).strip().casefold()[:200],
            "sender": parsed.from_address.casefold()[:200], "from_domain": parsed.from_domain.casefold()[:200],
            "html_body": parsed.html_body, "has_auth_results": bool(parsed.auth), "n_links": len(parsed.links),
            "features": [facts[name] for name in FEATURE_NAMES], "problems": ";".join(parsed.problems)[:300]}


# ---------------------------------------------------------------- the build


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=6)
    args = parser.parse_args()
    started = time.perf_counter()
    OUT.mkdir(parents=True, exist_ok=True)
    REPORTS.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        for name, reader in READERS.items():
            t = time.perf_counter()
            batch = list(pool.map(parse_record, reader(), chunksize=64))
            records.extend(batch)
            print(f"{name}: {len(batch)} records in {time.perf_counter() - t:.0f} s", flush=True)
    rank = {name: index for index, name in enumerate(PRIORITY)}
    records.sort(key=lambda r: (rank[r["dataset"]], r["path"], r["record"]))
    for index, record in enumerate(records):
        record["id"] = f"n{index:06d}"
        record.update(status="", role="", reason="", duplicate_of="", group="", split="")

    def drop(record: dict[str, Any], status: str, reason: str, of: str = "") -> None:
        record.update(status=status, role="dropped", reason=reason, duplicate_of=of)

    # 1. Unreadable or too short for the app to score (it needs MIN_WORDS words).
    for record in records:
        if record["parse_error"]:
            drop(record, "rejected", f"couldn't be parsed: {record['parse_error']}")
        elif record["words"] < MIN_WORDS:
            drop(record, "rejected", f"fewer than {MIN_WORDS} words after parsing")
    alive = [r for r in records if not r["status"]]

    # 2. Exact and normalised duplicates inside the batch: same file, same model text, same letters, same body letters.
    conflicts: set[str] = set()
    for key, status in (("raw_sha256", "duplicate_file"), ("text_sha256", "duplicate_exact"), ("letters_sha256", "duplicate_normalised"),
                        ("body_letters_sha256", "duplicate_normalised_body")):
        first: dict[str, dict[str, Any]] = {}
        for record in alive:
            if record["status"]:
                continue
            seen = first.setdefault(record[key], record)
            if seen is record:
                continue
            if {seen["mapped_label"], record["mapped_label"]} == {"phishing", "legitimate"}:
                conflicts.update((seen["id"], record["id"]))
            drop(record, status, f"same {key.replace('_sha256', '')} as {seen['dataset']} {seen['record']}", seen["id"])

    # 3. Against the first build: every split, including its test set, so nothing it was measured on comes back as new.
    old = pq.read_table(OLD, columns=["text", "text_sha256", "label", "source", "split"]).to_pylist()
    old_text = {row["text_sha256"]: row for row in old}
    old_letters = {letters_key(row["text"]): row for row in old}
    for record in alive:
        if record["status"]:
            continue
        match = old_text.get(record["text_sha256"]) or old_letters.get(record["letters_sha256"])
        if match:
            if {match["label"], record["mapped_label"]} == {"phishing", "legitimate"}:
                record["note"] = (record["note"] + "; " if record["note"] else "") + f"first build labelled it {match['label']}"
            drop(record, "duplicate_of_first_build", f"already in the first build ({match['source']}, {match['split']} split)")

    # 4. Near-duplicates, inside the batch and against the first build, confirmed on 5-word shingles.
    pool_new = [r for r in alive if not r["status"]]
    texts = [r["text"] for r in pool_new] + [row["text"] for row in old]
    pairs = near_duplicate_pairs(texts, [simhash(text) for text in texts])
    n_new = len(pool_new)
    groups = Groups(len(texts))
    near_old: dict[int, int] = {}
    for a, b in pairs:
        groups.join(a, b)
        if a < n_new <= b:
            near_old.setdefault(a, b - n_new)
        elif b < n_new <= a:
            near_old.setdefault(b, a - n_new)
        if a < n_new and b < n_new and {pool_new[a]["mapped_label"], pool_new[b]["mapped_label"]} == {"phishing", "legitimate"}:
            conflicts.update((pool_new[a]["id"], pool_new[b]["id"]))
    for index, record in enumerate(pool_new):
        if index in near_old:
            row = old[near_old[index]]
            drop(record, "near_duplicate_of_first_build", f"near-duplicate of a first-build message ({row['source']}, {row['split']} split)")
    # Any group touching the first build is dropped whole; otherwise one message is kept per group.
    touches_old = {groups.find(n_new + i) for i in range(len(old))}
    kept_root: dict[int, dict[str, Any]] = {}
    for index, record in enumerate(pool_new):
        if record["status"]:
            continue
        root = groups.find(index)
        if root in touches_old:
            drop(record, "near_duplicate_of_first_build", "in a near-duplicate group that reaches a first-build message")
            continue
        keeper = kept_root.setdefault(root, record)
        if keeper is not record:
            drop(record, "near_duplicate", f"near-duplicate of {keeper['dataset']} {keeper['record']}", keeper["id"])

    # 5. Labels and suitability, on what survived.
    survivors = [r for r in records if not r["status"]]
    for record in survivors:
        record["status"] = "unique"
        advert = record["mapped_label"] == "phishing" and _ADVERT.search(record["text"]) and not _PHISHING_ASK.search(record["text"])
        if record["id"] in conflicts:
            record.update(role="quarantine", reason="a duplicate of it carries the opposite label")
        elif record["mapped_label"] is None:
            record.update(role="quarantine", reason=record["note"] or "label doesn't map to phishing or legitimate")
        elif record["language"] != "en":
            record.update(role="quarantine", reason=f"not English ({record['language']}); the model reads English words")
        elif record["mapped_label"] == "unwanted":
            record.update(role="evaluation_only", reason="unsorted spam, scam and phishing: measured, never trained on")
        elif advert:
            record.update(role="quarantine", reason="labelled phishing but reads as advertising spam")
        elif record["mapped_label"] == "phishing" and not _PHISHING_ASK.search(record["text"]):
            record.update(role="quarantine", reason="labelled phishing but asks for nothing: no login, payment, account or money claim")
        elif record["synthetic"]:
            record.update(role="synthetic", reason="written by a language model: kept apart from real mail")
        else:
            record.update(role="train_eligible", reason="")

    # 6. Splits, by group: near-duplicate group, thread subject, sender, and a phishing sender's own domain.
    usable = [r for r in survivors if r["role"] in ("train_eligible", "synthetic", "evaluation_only")]
    joins = Groups(len(usable))
    owner: dict[tuple[str, str], int] = {}
    for index, record in enumerate(usable):
        keys = [("thread", record["thread"]) if len(record["thread"]) >= 12 else None, ("sender", record["sender"]) if record["sender"] else None]
        if record["mapped_label"] == "phishing" and record["from_domain"] and record["from_domain"] not in FREE_MAIL:
            keys.append(("domain", record["from_domain"]))
        for key in filter(None, keys):
            joins.join(owner.setdefault(key, index), index)
    for index, record in enumerate(usable):
        root = usable[joins.find(index)]["id"]
        record["group"] = root
        unit = int(hashlib.blake2b(f"{SEED}:{root}".encode(), digest_size=8).hexdigest(), 16) / 2**64
        record["split"] = "train" if unit < SPLIT_SHARES[0] else "validation" if unit < sum(SPLIT_SHARES) else "test"

    # 7. Write: the full table (text included, git-ignored), a manifest without text, and counts.
    columns = ["id", "dataset", "sub_source", "record", "path", "original_label", "mapped_label", "synthetic", "language", "year", "status", "role",
               "reason", "duplicate_of", "group", "split", "raw_sha256", "text_sha256", "letters_sha256", "words", "sender", "from_domain",
               "html_body", "has_auth_results", "n_links", "problems", "note"]
    table = pa.Table.from_pylist([{key: r.get(key) for key in [*columns, "text", "features", "thread"]} for r in records])
    pq.write_table(table, OUT / "records.parquet", compression="zstd")
    with (OUT / "manifest.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=[c for c in columns if c not in ("sender",)], extrasaction="ignore")
        writer.writeheader()
        writer.writerows(records)
    by = defaultdict(Counter)
    for record in records:
        by["status"][f"{record['dataset']}|{record['status']}"] += 1
        by["role"][f"{record['dataset']}|{record['role']}|{record['mapped_label']}"] += 1
        if record["split"]:
            by["split"][f"{record['split']}|{record['role']}|{record['dataset']}|{record['mapped_label']}"] += 1
        if record["role"] == "quarantine":
            by["quarantine_reasons"][f"{record['dataset']}|{record['reason'][:60]}"] += 1
    results = {
        "what": "Second email batch: SafeShield_Email_Datasets_New, deduplicated within itself and against the first build",
        "records_read": len(records), "by_dataset": dict(Counter(r["dataset"] for r in records)),
        "licences": LICENCES, "conflicting_label_records": len(conflicts), "near_duplicate_pairs": len(pairs),
        **{key: dict(sorted(value.items())) for key, value in by.items()},
        "languages_of_unique": dict(Counter(f"{r['dataset']}|{r['language']}" for r in survivors).most_common()),
        "years_of_train_eligible": dict(sorted(Counter(f"{r['mapped_label']}|{r['year']}" for r in survivors if r["role"] == "train_eligible").items())),
        "html_body_share_train_eligible": {label: round(sum(r["html_body"] for r in survivors if r["role"] == "train_eligible" and r["mapped_label"] == label)
                                                         / max(1, sum(1 for r in survivors if r["role"] == "train_eligible" and r["mapped_label"] == label)), 3)
                                           for label in ("phishing", "legitimate")},
        "not_read": {"Phishing_Pot/email/oroginal3989.csv": "personal contact details, not email: excluded unread",
                     "PhishMMF/all.zip, *.npy": "LLM-extracted features, not email text: not usable by this model",
                     "phishing_pot-main.zip, message-corpus-main.zip, PhishMMF-main.zip": "archive copies of the extracted folders",
                     "SpaPhish/ (folder)": "empty; the dataset is read from its zip"},
        "seconds": round(time.perf_counter() - started),
    }
    (REPORTS / "build_results.json").write_text(json.dumps(results, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: v for k, v in results.items() if k in ("records_read", "by_dataset", "role", "split", "conflicting_label_records", "seconds")}, indent=1))


if __name__ == "__main__":
    main()
