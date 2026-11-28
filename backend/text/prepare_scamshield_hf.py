"""Extra training rows from the Hugging Face dataset sidzzz07/scamshield-dataset (MIT), cleaned and kept apart from evaluation.

    pip install datasets                                   (brings huggingface_hub)
    python -m backend.text.prepare_scamshield_hf --version v1
    python -m backend.text.train_scam_classifier --model muril --candidate NAME \\
        --extra local_data/prepared/scamshield_hf/v1/training.jsonl --extra-repeat 1

Writes local_data/prepared/scamshield_hf/<version>/training.jsonl (rows {"text", "label", ...}, the shape --extra reads) and
stats.json beside it, and counts only to evaluation/results/scamshield_hf_<version>_stats.json. No message text leaves
local_data/. A version is never overwritten.

Why only two of its sources, by default. Reading 200 rows (28 November 2026):
  * About 27 of 73 rows labelled scam were fraud. The rest were adverts, genuine operator and bank notices, or quotes,
    and intents such as "UPI Fraud" and "Loan Scam" also held bank adverts. This project calls adverts genuine (promo).
  * Many scam rows are lowercased with digits and punctuation stripped, or lemmatised, and the genuine rows aren't:
    a model would learn the style, not the scam.
  * Most genuine rows are Singapore chat, and Kaggle_Hindi_Merged is machine-translated.
  * Synthetic_Tier_C (Indian templates, with genuine bank, OTP and IRCTC notices as hard negatives) and the Hinglish set
    (ysangam/Indian_Cyber_Scam_Hinglish) are the useful part. Both are treated as synthetic, and as training-only.
``--include-source`` adds another source by its exact source_dataset name, at the reader's risk.

What is done to the chosen rows, in order (stats.json counts each step):
  1. Labels: is_scam, except rows whose intent is advertising ("General Spam / Telemarketing"): --spam-policy drop
     (default), negative (this project's convention: adverts are genuine) or positive (the source's label).
  2. Repair: mojibake (UTF-8 read as cp1252) is undone; <DECIMAL>-style tags become numbers; other unknown <TAGS> and
     unfilled {placeholders} drop the row. <URL>, <PHONE_NUMBER>, <EMAIL_ADDRESS> and <NUMBER> stay: mask() makes them.
  3. Style shortcut: a scam row that is all lowercase with no digit and no punctuation is dropped.
  4. Exact duplicates are merged (masked, normalised text); a text with both labels is dropped.
  5. Kept out, exact or near-duplicate (character 4-gram Jaccard >= NEAR on masked text, as prepare_datasets.py):
     the gate's held-out rows, the final split, the 120 hand-written messages, the regression scenarios and the stress
     cases. Exact copies of base training rows (scam-shield train, Gemini-written, real dev) are dropped too.
  6. Templates: at most --per-group rows per template (source and split_group for Synthetic_Tier_C), and per
     near-duplicate group of what remains, so one template can't fill the set.
  7. --max-rows, if given: a seeded sample.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import unicodedata
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from backend.text.paths import DATA_ROOT
from backend.text.prepare_datasets import NEAR, digest, shingles

REPO = "sidzzz07/scamshield-dataset"
FILES = ("train.jsonl", "val.jsonl", "test.jsonl")
OUT_ROOT = DATA_ROOT / "prepared" / "scamshield_hf"
STATS = Path(__file__).parent / "evaluation" / "results"
ROOT = Path(__file__).resolve().parents[2]
SEED = 13
TIER_C = "Synthetic_Tier_C"
SPAM_INTENT = "general spam / telemarketing"
SPAM_POLICIES = ("drop", "negative", "positive")
# Tags the model's own masking makes, so they read as they will in the app.
KEPT_TAGS = {"URL", "PHONE_NUMBER", "EMAIL_ADDRESS", "NUMBER"}
_TAG = re.compile(r"<\s*([A-Z_]{2,})\s*>")
_UNFILLED = re.compile(r"\{\{?\s*[A-Za-z_][A-Za-z0-9_ ]*\}?\}|\[(?:NAME|AMOUNT|LINK|URL|PHONE|DATE|BANK)\]", re.IGNORECASE)
_MOJIBAKE = re.compile(r"[ÃÂâ][\x80-\xbf€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ¡-¿]")
_PUNCT = re.compile(r"[.,!?:;'\"()/@₹-]")
_LETTERS = re.compile(r"[A-Za-z]")
Row = dict


def is_default_source(name: str) -> bool:
    """Synthetic_Tier_C by name, and the Hinglish set by any name holding 'hinglish' (its exact name in the dump varies)."""
    return name == TIER_C or "hinglish" in name.casefold()


def repair_encoding(text: str) -> str:
    """Undo UTF-8 that was read as cp1252 or Latin-1, at most twice, keeping a step only if it leaves fewer marks."""
    for _ in range(2):
        if not _MOJIBAKE.search(text):
            break
        for codec in ("cp1252", "latin-1"):
            try:
                fixed = text.encode(codec).decode("utf-8")
            except (UnicodeEncodeError, UnicodeDecodeError):
                continue
            if len(_MOJIBAKE.findall(fixed)) < len(_MOJIBAKE.findall(text)):
                text = fixed
                break
        else:
            break
    return text


def fill_placeholders(text: str, rng: random.Random) -> str | None:
    """Tags become what they stand for, or the row is unusable (None)."""
    if _UNFILLED.search(text):
        return None

    def one(match: re.Match) -> str:
        name = match.group(1)
        if name in KEPT_TAGS:
            return f"<{name}>"
        if name == "DECIMAL":
            return str(rng.randint(1, 12)) if rng.random() < 0.5 else f"{rng.randint(1, 9999)}.{rng.randint(0, 99):02d}"
        if name in {"INTEGER", "INT", "DIGIT", "DIGITS"}:
            return str(rng.randint(1, 9999))
        raise KeyError(name)

    try:
        return re.sub(r"\s+", " ", _TAG.sub(one, text)).strip()
    except KeyError:
        return None


def style_shortcut(text: str) -> bool:
    """A Latin-script message with letters, no capital, no digit and no punctuation: a stripped copy, not a message."""
    letters = _LETTERS.findall(text)
    if len(letters) < 20 or len(letters) < 0.5 * len(re.sub(r"\s", "", text)):
        return False
    return text == text.lower() and not re.search(r"\d", text) and not _PUNCT.search(text) and "<" not in text


def label_of(row: Row, spam_policy: str) -> int | None:
    intent = str(row.get("head2_scam_intent") or "").strip().casefold()
    if int(row["is_scam"]) == 1 and intent == SPAM_INTENT:
        return {"drop": None, "negative": 0, "positive": 1}[spam_policy]
    return int(row["is_scam"])


def near_matches(left: list[str], right: list[str], line: float = NEAR) -> list[set[int]]:
    """For each left text, the right texts at or above ``line`` Jaccard over 4-gram shingles (prepare_datasets.shingles).

    A sparse product counts shared shingles, so 30,000 by 10,000 texts take seconds, not the hours of pairwise sets.
    """
    from sklearn.feature_extraction.text import CountVectorizer  # pyright: ignore[reportMissingImports]  # requirements-eval.txt

    out: list[set[int]] = [set() for _ in left]
    if not left or not right:
        return out
    import numpy as np
    from scipy import sparse  # pyright: ignore[reportMissingImports]  # with scikit-learn

    analyse: Any = lambda text: list(shingles(text))
    vectoriser = CountVectorizer(analyzer=analyse, binary=True)
    vectoriser.fit(left + right)
    a: Any = sparse.csr_matrix(vectoriser.transform(left))
    b: Any = sparse.csr_matrix(vectoriser.transform(right))
    size_a, size_b = np.diff(a.indptr), np.diff(b.indptr)
    bt = b.T.tocsc()
    for start in range(0, a.shape[0], 2000):
        shared = (a[start : start + 2000] @ bt).tocoo()
        for i, j, common in zip(shared.row, shared.col, shared.data, strict=True):
            row = start + int(i)
            if common / (size_a[row] + size_b[j] - common) >= line:
                out[row].add(int(j))
    return out


def near_groups(texts: list[str]) -> list[int]:
    """Union-find over near-duplicates within one list (by the sparse product above)."""
    parent = list(range(len(texts)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    for index, others in enumerate(near_matches(texts, texts)):
        for other in others:
            if other != index:
                parent[find(other)] = find(index)
    return [find(index) for index in range(len(texts))]


def cap(rows: list[Row], key: Callable[[Row], object], most: int, rng: random.Random) -> tuple[list[Row], int]:
    """At most ``most`` rows per key, chosen at random but reproducibly; returns (kept, dropped)."""
    groups: dict[object, list[Row]] = defaultdict(list)
    for row in rows:
        groups[key(row)].append(row)
    kept = []
    for name in sorted(groups, key=str):
        members = groups[name]
        kept += members if len(members) <= most else rng.sample(members, most)
    return kept, len(rows) - len(kept)


def held_out_texts() -> dict[str, list[str]]:
    """Every text nothing may train on, by where it comes from. Downloads the pinned base datasets once if needed."""
    from backend.text.train_scam_classifier import (
        abroad_messages,
        indian_written,
        real_messages,
    )

    hand = [json.loads(line)["text"] for line in (Path(__file__).parent / "evaluation" / "scam_examples.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    scenarios = [case["text"] for case in json.loads((ROOT / "evaluation" / "scenarios" / "cases.json").read_text(encoding="utf-8"))["cases"]]
    try:
        from evaluation.stress.text_cases import CASES

        stress = [case[3] for case in CASES]
    except ImportError:
        stress = []
    return {
        "gate_abroad": [text for text, _ in abroad_messages()],
        "gate_unseen_generator": [text for text, _ in indian_written()[1]],
        "final": [row["text"] for row in real_messages("final")],
        "hand_written": hand,
        "scenarios": scenarios,
        "stress": stress,
    }


def base_training_texts() -> list[str]:
    from backend.text.train_scam_classifier import (
        indian_written,
        real_messages,
        shield_train,
    )

    return [text for text, _ in shield_train()] + [text for text, _ in indian_written()[0]] + [row["text"] for row in real_messages("dev")]


BANGLA = "BanglaBarta"
BANGLA_LABELS = {"smish": 1, "promo": 0, "normal": 0}


def bangla_rows(path: Path) -> list[Row]:
    """BanglaBarta (Bangla spam and smishing SMS, Bangladesh): smish is a scam; promo and normal are genuine, as adverts are here.

    Its rows are repeated for balance; duplicates merge in prepare().
    """
    import csv

    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    out = []
    for index, row in enumerate(rows):
        label = BANGLA_LABELS.get(str(row.get("label", "")).strip().casefold())
        if label is None or not str(row.get("text") or "").strip():
            continue
        out.append({"id": f"bangla_{index}", "text": row["text"], "is_scam": label, "source_dataset": BANGLA,
                    "head2_scam_intent": "Smishing" if label else f"Legitimate / Benign ({row['label'].strip()})", "split_group": "bangla"})
    return out


def download(revision: str) -> tuple[list[Row], str]:
    """All rows of the three files, and the commit they came from."""
    from huggingface_hub import HfApi, hf_hub_download  # pyright: ignore[reportMissingImports]  # pip install datasets

    sha = HfApi().dataset_info(REPO, revision=revision).sha or revision
    rows: list[Row] = []
    for name in FILES:
        path = hf_hub_download(REPO, name, repo_type="dataset", revision=sha)
        # Texts can hold line separators (U+2028) that splitlines would break on.
        for line in Path(path).read_text(encoding="utf-8").split("\n"):
            if line.strip():
                rows.append({**json.loads(line), "hf_file": name})
    return rows, sha


def prepare(
    rows: Iterable[Row],
    held_out: dict[str, list[str]],
    base: list[str],
    *,
    sources: Callable[[str], bool] = is_default_source,
    spam_policy: str = "drop",
    per_group: int = 25,
    max_rows: int | None = None,
) -> tuple[list[Row], dict]:
    """The cleaning itself, with no network or files, so it can be tested. Returns (rows, counts)."""
    rng = random.Random(SEED)
    rows = list(rows)
    stats: dict = {"rows_in_dump": len(rows), "by_source_in_dump": dict(Counter(row.get("source_dataset", "?") for row in rows))}
    chosen = [row for row in rows if sources(str(row.get("source_dataset", "")))]
    stats["chosen_sources"] = dict(Counter(row["source_dataset"] for row in chosen))
    dropped: Counter = Counter()
    clean: list[Row] = []
    for row in chosen:
        label = label_of(row, spam_policy)
        if label is None:
            dropped["advertising_dropped_by_spam_policy"] += 1
            continue
        text = repair_encoding(unicodedata.normalize("NFC", str(row.get("text") or "")))
        text = fill_placeholders(text, rng)
        if not text or len(text) < 8:
            dropped["unusable_placeholder_or_empty"] += 1
            continue
        if label == 1 and style_shortcut(text):
            dropped["style_shortcut"] += 1
            continue
        clean.append({
            "text": text, "label": label, "source": row["source_dataset"], "intent": row.get("head2_scam_intent"),
            "group": f"{row['source_dataset']}:{row.get('split_group')}", "hf_id": row.get("id"), "is_synthetic": True,
            "language": "devanagari" if re.search(r"[ऀ-ॿ]", text) else "latin",
        })

    by_hash: dict[str, list[Row]] = defaultdict(list)
    for row in clean:
        by_hash[digest(row["text"])].append(row)
    conflicts = {key for key, group in by_hash.items() if len({row["label"] for row in group}) > 1}
    dropped["exact_duplicate_merged"] = len(clean) - len(by_hash)
    dropped["conflicting_labels"] = sum(len(by_hash[key]) for key in conflicts)
    unique = [group[0] for key, group in by_hash.items() if key not in conflicts]

    base_hashes = {digest(text) for text in base}
    in_base = [row for row in unique if digest(row["text"]) in base_hashes]
    dropped["same_as_base_training"] = len(in_base)
    unique = [row for row in unique if digest(row["text"]) not in base_hashes]

    kept_out: dict[str, dict[str, int]] = {}
    for name, texts in held_out.items():
        hashes = {digest(text) for text in texts}
        exact = [row for row in unique if digest(row["text"]) in hashes]
        unique = [row for row in unique if digest(row["text"]) not in hashes]
        close = near_matches([row["text"] for row in unique], texts)
        near = [row for row, found in zip(unique, close, strict=True) if found]
        unique = [row for row, found in zip(unique, close, strict=True) if not found]
        kept_out[name] = {"held_out_texts": len(texts), "exact": len(exact), "near": len(near)}
    stats["kept_out_of_training"] = kept_out

    unique.sort(key=lambda row: digest(row["text"]))
    templated = [row for row in unique if row["source"] == TIER_C]
    others = [row for row in unique if row["source"] != TIER_C]
    templated, dropped["over_template_cap"] = cap(templated, lambda row: row["group"], per_group, rng)
    unique = templated + others
    groups = near_groups([row["text"] for row in unique])
    for row, group in zip(unique, groups, strict=True):
        row["near_group"] = hashlib.sha256(digest(unique[group]["text"]).encode()).hexdigest()[:12]
    unique, dropped["over_near_duplicate_cap"] = cap(unique, lambda row: row["near_group"], per_group, rng)
    hf_rows = [row for row in unique if row["source"] != BANGLA]
    if max_rows is not None and len(hf_rows) > max_rows:
        dropped["over_max_rows"] = len(hf_rows) - max_rows
        unique = rng.sample(hf_rows, max_rows) + [row for row in unique if row["source"] == BANGLA]
    unique.sort(key=lambda row: digest(row["text"]))

    stats["dropped"] = dict(dropped)
    stats["rows"] = len(unique)
    stats["labels"] = {"scam": sum(row["label"] for row in unique), "genuine": sum(1 - row["label"] for row in unique)}
    stats["by_source"] = {name: {"scam": sum(r["label"] for r in unique if r["source"] == name), "genuine": sum(1 - r["label"] for r in unique if r["source"] == name)}
                          for name in sorted({row["source"] for row in unique})}
    stats["by_intent"] = dict(Counter(f"{row['label']}:{row['intent']}" for row in unique).most_common())
    stats["by_language"] = dict(Counter(row["language"] for row in unique))
    stats["template_groups"] = len({row["group"] for row in unique})
    stats["near_duplicate_groups"] = len({row["near_group"] for row in unique})
    return unique, stats


def run(version: str, revision: str, include: list[str], spam_policy: str, per_group: int, max_rows: int | None, bangla: Path | None = None) -> dict:
    out = OUT_ROOT / version
    if out.exists():
        raise SystemExit(f"{out} exists. Versions are never overwritten; choose a new one.")
    rows, sha = download(revision)
    names = {str(row.get("source_dataset", "")) for row in rows}
    missing = [name for name in include if name not in names]
    if missing:
        raise SystemExit(f"No such source_dataset: {missing}. The dump has: {sorted(names)}")
    if not any(is_default_source(name) and name != TIER_C for name in names):
        print(f"Warning: no source named like Hinglish. Going on without it. The dump has: {sorted(names)}", flush=True)
    if TIER_C not in names:
        raise SystemExit(f"{TIER_C} isn't in the dump. It has: {sorted(names)}")
    extra = set(include)
    added = bangla_rows(bangla) if bangla else []
    if added:
        extra.add(BANGLA)
    training, stats = prepare(
        rows + added, held_out_texts(), base_training_texts(),
        sources=lambda name: is_default_source(name) or name in extra, spam_policy=spam_policy, per_group=per_group, max_rows=max_rows,
    )
    out.mkdir(parents=True)
    # Escaped, so no line separator inside a text can split a row for a reader that uses splitlines (extra_rows does).
    body = "".join(json.dumps(row, ensure_ascii=True, sort_keys=True) + "\n" for row in training)
    (out / "training.jsonl").write_text(body, encoding="utf-8")
    stats = {
        "version": version,
        "prepared_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "dataset": {"id": REPO, "revision": sha, "licence": "MIT", "files": list(FILES)},
        "options": {"bangla": str(bangla) if bangla else None, "include_source": include, "spam_policy": spam_policy, "per_group": per_group, "max_rows": max_rows, "near": NEAR, "seed": SEED},
        "training_jsonl_sha256": hashlib.sha256(body.encode()).hexdigest(),
        **stats,
        "caveats": [
            "Every row is synthetic or of unknown provenance, and is for training only. Nothing is measured on it.",
            "Labels are the source's, after the policy above; nobody here read every row.",
            "Train with --extra-repeat 1: at the default 4 these rows outnumber the base data.",
        ],
    }
    (out / "stats.json").write_text(json.dumps(stats, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    STATS.mkdir(parents=True, exist_ok=True)
    (STATS / f"scamshield_hf_{version}_stats.json").write_text(json.dumps(stats, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", required=True, help="such as v1; a new folder under local_data/prepared/scamshield_hf")
    parser.add_argument("--revision", default="main", help="a commit of the dataset; the one used is recorded")
    parser.add_argument("--include-source", action="append", default=[], help="another source_dataset by exact name (repeatable)")
    parser.add_argument("--spam-policy", choices=SPAM_POLICIES, default="drop", help="rows labelled scam whose intent is advertising")
    parser.add_argument("--per-group", type=int, default=25, help="most rows per template group and per near-duplicate group")
    parser.add_argument("--max-rows", type=int, help="a seeded sample of at most this many rows of the HF dataset (added sets are kept whole)")
    parser.add_argument("--bangla", type=Path, help="BanglaBarta's CSV (label, text), added as a training-only source")
    args = parser.parse_args()
    if not re.fullmatch(r"v\d+[a-z0-9-]*", args.version):
        parser.error("A version looks like v1 or v2-hindi.")
    if args.per_group < 1 or (args.max_rows is not None and args.max_rows < 1):
        parser.error("--per-group and --max-rows are 1 or more.")
    stats = run(args.version, args.revision, args.include_source, args.spam_policy, args.per_group, args.max_rows, args.bangla)
    print(json.dumps({key: stats[key] for key in ("dataset", "rows", "labels", "by_source", "dropped", "kept_out_of_training")}, indent=2, ensure_ascii=False))
    print(f"Written to {OUT_ROOT / args.version}")


if __name__ == "__main__":
    main()
