"""Email data: read every usable local corpus, parse, label, deduplicate, group and split. Offline and read-only on the raw files.

    .venv312\\Scripts\\python -m src.email_detection.data.build [--enron-rate 0.045]

Labels (kept with the original label and source of every message):
- phishing: the Nazario phishing corpus (hand-classified by its author, CC-BY-4.0).
- legitimate: SpamAssassin easy and hard ham; a deterministic sample of the Enron corpus.
- spam: SpamAssassin spam. Spam is not phishing, so it is never a training label of either kind; it is scored as its own
  evaluation set to show how the model treats it.
- Ling-Spam (pre-processed, lower-cased text) is a cross-corpus check only: its style differs from every other source.

Leakage control:
- exact duplicates (same masked text) are merged; one text with two labels is excluded and counted;
- near-duplicates (64-bit SimHash of word 3-shingles, Hamming distance <= 3), the same thread subject and the same sender
  join one group, and a group never spans splits;
- phishing is split by time: 2024-2025 test, 2023 validation, older train. A group with any test-year member goes wholly to
  test (and validation likewise), so a campaign never leaks backwards;
- legitimate mail has no recent corpus, so it is split by group hash (70/15/15).

Writes data/processed/email/{messages.parquet, split_manifest.json} and reports/email_pipeline/build_results.json.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import tarfile
import time
from collections import Counter, defaultdict
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from src.email_detection.features import FEATURE_NAMES, engineered, model_text
from src.email_detection.parsing import iter_mbox, parse_bytes
from src.url_detection.data_processing.common import ROOT, sha256, write_json

DATA = ROOT / "SafeShield_Email_HTML_Datasets" / "datasets" / "Email"
ARCHIVE_ROOT = ROOT / "SafeShield_Email_HTML_Datasets"
OUT = ROOT / "data" / "processed" / "email"
REPORTS = ROOT / "reports" / "email_pipeline"
SEED = 20261129
NOT_A_MESSAGE = "FOLDER INTERNAL DATA"
SUBJECT_PREFIX = re.compile(r"^(?:\s*(?:re|fw|fwd|aw|tr|sv)\s*(?:\[\d+\])?\s*:\s*)+", re.IGNORECASE)


def year_of(date: str, fallback: int | None = None) -> int | None:
    try:
        year = parsedate_to_datetime(date).year
        return year if 1990 <= year <= 2026 else fallback
    except (TypeError, ValueError, IndexError, OverflowError):
        return fallback


def unit(text: str) -> float:
    return int.from_bytes(hashlib.blake2b(f"{SEED}:{text}".encode(), digest_size=8).digest(), "big") / 2**64


def nazario() -> list[dict[str, Any]]:
    rows = []
    folder = DATA / "Nazario"
    for path in sorted(folder.iterdir()):
        if not (path.name.startswith("phishing-") or path.suffix == ".mbox"):
            continue
        file_year = int(path.name.split("-")[1]) if path.name.startswith("phishing-") else None
        for key, raw in iter_mbox(path):
            rows.append({"source": "nazario", "sub_source": path.name, "record": f"{path.name}#{key}", "raw": raw,
                         "label": "phishing", "original_label": "phishing (hand-classified)", "file_year": file_year})
    return rows


def spamassassin() -> list[dict[str, Any]]:
    rows = []
    for path in sorted((DATA / "SpamAssassin").glob("*.tar.bz2")):
        with tarfile.open(path, "r:bz2") as archive:
            for member in archive:
                if not member.isfile() or member.name.endswith("cmds"):
                    continue
                folder = member.name.split("/")[0]
                label = "spam" if "spam" in folder else "legitimate"
                handle = archive.extractfile(member)
                if handle is None:
                    continue
                rows.append({"source": "spamassassin", "sub_source": folder, "record": f"{path.name}#{member.name}", "raw": handle.read(),
                             "label": label, "original_label": folder, "file_year": None})
    return rows


def enron(rate: float) -> list[dict[str, Any]]:
    """A deterministic sample (by path hash) of the Enron maildir, leaving out folders that only repeat other folders."""
    path = ARCHIVE_ROOT / "enron_mail_20150507.tar.gz"
    rows = []
    skip = ("all_documents", "discussion_threads", "notes_inbox", "deleted_items", "_sent_mail", "sent_items", "contacts", "calendar")
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            if not member.isfile():
                continue
            parts = member.name.split("/")
            if len(parts) < 4 or any(part.casefold() in skip for part in parts[2:-1]):
                continue
            if unit("enron:" + member.name) >= rate:
                continue
            handle = archive.extractfile(member)
            if handle is None:
                continue
            rows.append({"source": "enron", "sub_source": "/".join(parts[1:3]), "record": member.name, "raw": handle.read(),
                         "label": "legitimate", "original_label": "corporate mailbox", "file_year": None})
    return rows


def lingspam() -> list[dict[str, Any]]:
    rows = []
    with tarfile.open(DATA / "lingspam_public.tar.gz", "r:gz") as archive:
        for member in archive:
            if not member.isfile() or "/bare/" not in member.name:
                continue
            handle = archive.extractfile(member)
            if handle is None:
                continue
            spam = Path(member.name).name.startswith("spmsg")
            rows.append({"source": "lingspam", "sub_source": "bare", "record": member.name, "raw": handle.read(),
                         "label": "spam" if spam else "legitimate", "original_label": "spam" if spam else "legit", "file_year": None})
    return rows


def simhash(text: str) -> int:
    words = text.split()
    if len(words) < 8:
        return int.from_bytes(hashlib.blake2b(text.encode(), digest_size=8).digest(), "big")
    weights = [0] * 64
    for index in range(len(words) - 2):
        value = int.from_bytes(hashlib.blake2b(" ".join(words[index:index + 3]).encode(), digest_size=8).digest(), "big")
        for bit in range(64):
            weights[bit] += 1 if value >> bit & 1 else -1
    return sum(1 << bit for bit in range(64) if weights[bit] > 0)


class Groups:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, item: int) -> int:
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def join(self, a: int, b: int) -> None:
        a, b = self.find(a), self.find(b)
        if a != b:
            self.parent[max(a, b)] = min(a, b)


def shingles(text: str) -> set[int]:
    words = text.split()[:2000]
    return {hash(" ".join(words[i:i + 5])) for i in range(max(0, len(words) - 4))}


def near_duplicate_pairs(texts: list[str], hashes: list[int], min_words: int = 30, jaccard: float = 0.7) -> list[tuple[int, int]]:
    """Pairs whose 5-word shingle sets overlap by at least ``jaccard``. Candidates come from 4 bands of a 64-bit SimHash;
    each is confirmed on the shingles, so shared boilerplate alone doesn't make two messages one."""
    eligible = [len(text.split()) >= min_words for text in texts]
    cache: dict[int, set[int]] = {}

    def shingle_set(index: int) -> set[int]:
        if index not in cache:
            cache[index] = shingles(texts[index])
        return cache[index]

    seen: set[tuple[int, int]] = set()
    pairs = []
    for band in range(4):
        buckets: dict[int, list[int]] = defaultdict(list)
        for index, value in enumerate(hashes):
            if eligible[index]:
                buckets[value >> (band * 16) & 0xFFFF].append(index)
        for members in buckets.values():
            members = members[:300]
            for i, a in enumerate(members):
                for b in members[i + 1:]:
                    if (a, b) in seen or (hashes[a] ^ hashes[b]).bit_count() > 6:
                        continue
                    seen.add((a, b))
                    first, second = shingle_set(a), shingle_set(b)
                    if first and second and len(first & second) / len(first | second) >= jaccard:
                        pairs.append((a, b))
    return pairs


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--enron-rate", type=float, default=0.045)
    args = parser.parse_args()
    started = time.perf_counter()
    OUT.mkdir(parents=True, exist_ok=True)
    REPORTS.mkdir(parents=True, exist_ok=True)
    raw_rows: list[dict[str, Any]] = []
    counts: dict[str, Any] = {}
    for name, reader in (("nazario", nazario), ("spamassassin", spamassassin), ("enron", lambda: enron(args.enron_rate)), ("lingspam", lingspam)):
        t = time.perf_counter()
        rows = reader()
        counts[name] = {"read": len(rows), "seconds": round(time.perf_counter() - t, 1), "labels": dict(Counter(row["label"] for row in rows))}
        print(name, counts[name], flush=True)
        raw_rows += rows

    records: list[dict[str, Any]] = []
    dropped = Counter()
    for row in raw_rows:
        parsed = parse_bytes(row["raw"])
        if NOT_A_MESSAGE in parsed.subject:
            dropped["mail-folder housekeeping message"] += 1
            continue
        text = model_text(parsed)
        if len(text.split()) < 3:
            dropped["fewer than 3 words after parsing"] += 1
            continue
        year = row["file_year"] or year_of(parsed.date)
        thread = SUBJECT_PREFIX.sub("", parsed.subject).strip().casefold()
        records.append({
            "source": row["source"], "sub_source": row["sub_source"], "record": row["record"], "label": row["label"],
            "original_label": row["original_label"], "year": year, "text": text, "text_sha256": hashlib.sha256(text.encode()).hexdigest(),
            "raw_sha256": hashlib.sha256(row["raw"]).hexdigest(), "features": [engineered(parsed)[n] for n in FEATURE_NAMES],
            "thread": thread if len(thread) >= 12 else "", "sender": parsed.from_address, "from_domain": parsed.from_domain,
            "n_links": len(parsed.links), "html_body": parsed.html_body, "has_auth_results": bool(parsed.auth),
            "received_count": parsed.received_count, "problems": ";".join(parsed.problems),
        })
    print("parsed", len(records), dict(dropped), flush=True)

    # Exact duplicates and label conflicts on the masked text.
    by_text: dict[str, list[int]] = defaultdict(list)
    for index, record in enumerate(records):
        by_text[record["text_sha256"]].append(index)
    keep, conflicts, merged = [], 0, 0
    for members in by_text.values():
        labels = {records[i]["label"] for i in members}
        if len(labels) > 1:
            conflicts += 1
            dropped["text with conflicting labels"] += len(members)
            continue
        first = records[members[0]]
        first["duplicates"] = len(members) - 1
        first["duplicate_sources"] = ",".join(sorted({records[i]["source"] for i in members}))
        merged += len(members) - 1
        keep.append(first)
    records = keep
    print("after exact dedupe", len(records), "merged", merged, "conflicting texts", conflicts, flush=True)

    hashes = [simhash(record["text"]) for record in records]
    groups = Groups(len(records))
    pairs = near_duplicate_pairs([record["text"] for record in records], hashes)
    near_label_conflicts, cross_corpus_overlaps = 0, set()
    for a, b in pairs:
        one_lingspam = (records[a]["source"] == "lingspam") != (records[b]["source"] == "lingspam")
        if one_lingspam:
            # The cross-corpus check must not contain copies of training mail: drop its member of the pair.
            cross_corpus_overlaps.add(a if records[a]["source"] == "lingspam" else b)
            continue
        if records[a]["label"] != records[b]["label"]:
            near_label_conflicts += 1
        groups.join(a, b)
    for key, limit in (("thread", 50), ("sender", 100)):
        by_value: dict[str, list[int]] = defaultdict(list)
        for index, record in enumerate(records):
            if not record[key] or record["source"] == "lingspam":
                continue
            if record["label"] == "phishing":
                # Phishing senders are forged (service@paypal.com across unrelated campaigns), so phishing is grouped by
                # content and by subject within one year only.
                if key == "sender":
                    continue
                by_value[f"phishing|{record['year']}|{record[key]}"].append(index)
            else:
                by_value[f"{record['label']}|{record[key]}"].append(index)
        for members in by_value.values():
            # A subject or sender shared by more than ``limit`` messages is a generic subject or a bulk sender (a mailing
            # list), not one thread or campaign; those are left to near-duplicate grouping.
            if 1 < len(members) <= limit:
                for other in members[1:]:
                    groups.join(members[0], other)
    if cross_corpus_overlaps:
        dropped["Ling-Spam copy of a message in another corpus"] += len(cross_corpus_overlaps)
        keep_index = [i for i in range(len(records)) if i not in cross_corpus_overlaps]
        remap = {old: new for new, old in enumerate(keep_index)}
        regrouped = Groups(len(keep_index))
        for old in keep_index:
            root = groups.find(old)
            if root in remap:
                regrouped.join(remap[old], remap[root])
            else:
                # The group's root was dropped: join to the first kept member of the same group.
                regrouped.join(remap[old], remap[min(i for i in keep_index if groups.find(i) == root)])
        records = [records[i] for i in keep_index]
        groups = regrouped
    members_of: dict[int, list[int]] = defaultdict(list)
    for index in range(len(records)):
        members_of[groups.find(index)].append(index)
    sizes = sorted((len(m) for m in members_of.values()), reverse=True)
    print("groups", len(members_of), "largest", sizes[:10], "near-dup pairs", len(pairs), flush=True)

    order = {"train": 0, "validation": 1, "test": 2}
    for root, members in members_of.items():
        labels = Counter(records[i]["label"] for i in members)
        sources = {records[i]["source"] for i in members}
        if "lingspam" in sources:
            split = "cross_corpus"
        elif labels.get("spam") and not labels.get("phishing") and not labels.get("legitimate"):
            split = "spam_eval"
        elif labels.get("phishing"):
            years = [records[i]["year"] or 0 for i in members if records[i]["label"] == "phishing"]
            latest = max(years)
            split = "test" if latest >= 2024 else "validation" if latest == 2023 else "train"
            for i in members:
                year = records[i]["year"] or 0
                # Older members carried forward with a later campaign: kept out of training, flagged in evaluation.
                records[i]["pulled_forward"] = records[i]["label"] == "phishing" and (split == "test" and year < 2024 or split == "validation" and year < 2023)
        else:
            value = unit(f"group:{min(records[i]['record'] for i in members)}")
            split = "test" if value < 0.15 else "validation" if value < 0.30 else "train"
        for i in members:
            record = records[i]
            record["group"] = f"g{root}"
            record["group_size"] = len(members)
            # Spam inside a mixed group stays out of training too.
            record["split"] = "spam_eval" if record["label"] == "spam" and split in order else split
    near_mixed = sum(1 for members in members_of.values() if len({records[i]["label"] for i in members}) > 1)

    for record in records:
        record.setdefault("pulled_forward", False)
    table = pa.Table.from_pylist(records)
    pq.write_table(table, OUT / "messages.parquet")
    summary = Counter((record["split"], record["label"]) for record in records)
    by_source = Counter((record["split"], record["source"], record["label"]) for record in records)
    manifest = {"seed": SEED, "file": "messages.parquet", "sha256": sha256(OUT / "messages.parquet"), "rows": len(records),
                "feature_names": FEATURE_NAMES, "enron_rate": args.enron_rate}
    write_json(OUT / "split_manifest.json", manifest)
    results = {
        "read": counts, "dropped": dict(dropped), "after_exact_dedupe": len(records), "exact_duplicates_merged": merged,
        "texts_with_conflicting_labels": conflicts, "near_duplicate_pairs": len(pairs), "near_duplicate_pairs_across_labels": near_label_conflicts,
        "groups": len(members_of), "largest_groups": sizes[:10], "groups_with_mixed_labels": near_mixed,
        "phishing_pulled_forward": Counter(r["split"] for r in records if r.get("pulled_forward")),
        "largest_group_makeup": [dict(Counter(f"{records[i]['source']}/{records[i]['label']}" for i in members))
                                 for members in sorted(members_of.values(), key=len, reverse=True)[:5]],
        "splits": {f"{split}|{label}": n for (split, label), n in sorted(summary.items())},
        "splits_by_source": {f"{split}|{source}|{label}": n for (split, source, label), n in sorted(by_source.items())},
        "phishing_years": dict(sorted(Counter(record["year"] for record in records if record["label"] == "phishing").items(), key=lambda item: item[0] or 0)),
        "legitimate_years": dict(sorted(Counter(record["year"] for record in records if record["label"] == "legitimate").items(), key=lambda item: item[0] or 0)),
        "html_body_share": {label: round(sum(r["html_body"] for r in records if r["label"] == label) / max(1, sum(r["label"] == label for r in records)), 3)
                            for label in ("phishing", "legitimate", "spam")},
        "auth_results_share": {source: round(sum(r["has_auth_results"] for r in records if r["source"] == source) / max(1, sum(r["source"] == source for r in records)), 3)
                               for source in ("nazario", "spamassassin", "enron", "lingspam")},
        "manifest": manifest, "seconds": round(time.perf_counter() - started),
    }
    write_json(REPORTS / "build_results.json", results)
    for key, value in results["splits"].items():
        print(f"  {key:28} {value}")
    print("seconds", results["seconds"])


if __name__ == "__main__":
    main()
