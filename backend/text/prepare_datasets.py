"""Versioned, reproducible collections for model work: hard negatives, hard positives, ambiguous messages and splits.

    python -m backend.text.prepare_datasets --version v1

Reads only what is already on this machine (local_data/datasets, from collect_indian_messages.py) and writes a new folder
local_data/prepared/<version>. It never changes a source file and never overwrites an earlier version. Message text stays
in local_data/, out of Git; only the counts are written to evaluation/results/prepared_<version>_stats.json.

What goes in, and what never does:
  * Development split only. The final split is read just to hash its masked texts, so that nothing near-identical to it
    gets into any collection. Nothing is measured on it.
  * Hard negatives: genuine messages (service notices, bank alerts, adverts, chat) that use words scams use, or that the
    rules flag. They teach that alarming words aren't fraud by themselves.
  * Hard positives: real scams the rules don't flag strongly, so the model can't lean on obvious wording, plus the
    invented regression scenarios, marked synthetic.
  * Ambiguous: reports the annotator marked unclear ("x"), from development groups. Kept apart, never forced into a label.
  * Categories are kept apart: legitimate, spam_marketing, smishing (scam reports here are SMS) and so on. Adverts are
    spam_marketing, never fraud.
  * Train and validation are split by near-duplicate group, so similar wording can't sit on both sides.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import unicodedata
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

from backend.text.paths import DATA_ROOT
from backend.text.scam_classifier import mask
from backend.text.scams import NONE_FOUND, STRONG, find_signs

SOURCE = DATA_ROOT / "datasets" / "indian_messages" / "labelled.jsonl"
OUT_ROOT = DATA_ROOT / "prepared"
STATS = Path(__file__).parent / "evaluation" / "results"
SCENARIOS = Path(__file__).resolve().parents[2] / "evaluation" / "scenarios" / "cases.json"
NEAR = 0.8
VALIDATION_SHARE = 20
CATEGORY = {"scam": "smishing", "service": "legitimate", "bank_alert": "legitimate", "chat": "legitimate", "promo": "spam_marketing"}
# Words that scams use and genuine notices use too (docs/DATASET_ENGINEERING.md).
ALARMING = re.compile(
    r"\b(otp|kyc|verif\w*|account|block\w*|suspend\w*|expir\w*|update|urgent\w*|password|pin|payment|debited|credited|refund|"
    r"click|login|log in|security|api key|token|deactivat\w*|limit|due|overdue|penalty|reward|prize|offer)\b",
    re.IGNORECASE,
)
# Licences as recorded in docs/DATASETS.md.
LICENCES = {
    "imc25": "CC BY 4.0", "junioralive": "MIT", "iiitd2011": "not stated", "paulpriyam": "not stated",
    "pennywise_test": "AGPL-3.0", "pennywise_issue": "AGPL-3.0", "scenario": "invented here",
}


def normalise(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", mask(text)).casefold().split())


def digest(text: str) -> str:
    return hashlib.sha256(normalise(text).encode()).hexdigest()


def shingles(text: str) -> frozenset[str]:
    clean = normalise(text)
    return frozenset(clean[index : index + 4] for index in range(max(1, len(clean) - 3)))


def similar(left: frozenset[str], right: frozenset[str]) -> float:
    return len(left & right) / len(left | right) if left and right else 0.0


def near_groups(rows: list[dict]) -> list[int]:
    """Union-find over near-duplicates. Only rows of similar length are compared, which a 0.8 overlap needs anyway."""
    parent = list(range(len(rows)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    sets = [shingles(row["text"]) for row in rows]
    order = sorted(range(len(rows)), key=lambda index: len(sets[index]))
    for position, index in enumerate(order):
        for other in order[position + 1 :]:
            if len(sets[other]) * NEAR > len(sets[index]):
                break
            if similar(sets[index], sets[other]) >= NEAR:
                parent[find(other)] = find(index)
    return [find(index) for index in range(len(rows))]


def ambiguous_rows() -> list[dict]:
    """Reports marked unclear, from development groups only. Needs the cached source files collect_indian_messages read."""
    from backend.text import collect_indian_messages as collect

    labels = json.loads(collect.LABELS.read_text(encoding="utf-8"))["messages"]
    out = []
    for row in collect.grouped(collect.pool()):
        if row["split"] == "dev" and labels.get(row["cid"]) == "x":
            out.append({"cid": row["cid"], "text": row["text"], "label": None, "category": "uncertain", "source": row["source"], "split": "dev"})
    return out


def run(version: str) -> dict:
    out = OUT_ROOT / version
    if out.exists():
        raise SystemExit(f"{out} exists. Versions are never overwritten; choose a new one.")
    rows = [json.loads(line) for line in SOURCE.read_text(encoding="utf-8").split("\n") if line]
    final_hashes = {digest(row["text"]) for row in rows if row["split"] == "final"}
    final_sets = [shingles(row["text"]) for row in rows if row["split"] == "final"]
    dev = [row for row in rows if row["split"] == "dev"]
    del rows

    # Exact duplicates and conflicting labels, after normalising.
    by_hash: dict[str, list[dict]] = defaultdict(list)
    for row in dev:
        by_hash[digest(row["text"])].append(row)
    conflicts = [key for key, group in by_hash.items() if len({row["label"] for row in group}) > 1]
    unique = [group[0] for key, group in by_hash.items() if key not in conflicts]
    contaminated = [row["cid"] for row in unique if digest(row["text"]) in final_hashes]
    clean_rows = [row for row in unique if digest(row["text"]) not in final_hashes]
    near_final = [row["cid"] for row in clean_rows if any(similar(shingles(row["text"]), other) >= NEAR for other in final_sets)]
    clean_rows = [row for row in clean_rows if row["cid"] not in set(near_final)]

    groups = near_groups(clean_rows)
    prepared = []
    for row, group in zip(clean_rows, groups, strict=True):
        report = find_signs(row["text"])
        strong = any(sign.strength == STRONG for sign in report.signs)
        words = sorted({match.group(0).casefold() for match in ALARMING.finditer(row["text"])})
        group_key = hashlib.sha256(clean_rows[group]["cid"].encode()).hexdigest()
        prepared.append({
            "cid": row["cid"], "text": row["text"], "label": row["label"], "category": CATEGORY.get(row["category"], row["category"]),
            "source_category": row["category"], "source": row["source"], "licence": LICENCES.get(row["source"], "see DATASETS.md"),
            "is_synthetic": False, "language": "devanagari" if re.search(r"[ऀ-ॿ]", row["text"]) else "latin",
            "rules": report.assessment, "rules_strong": strong, "alarming_words": words, "near_group": group_key[:12],
            "split": "validation" if int(group_key, 16) % 100 < VALIDATION_SHARE else "train",
        })
    hard_negatives = [row for row in prepared if row["label"] == 0 and (row["alarming_words"] or row["rules"] != NONE_FOUND)]
    hard_positives = [row for row in prepared if row["label"] == 1 and not row["rules_strong"]]
    scenarios = json.loads(SCENARIOS.read_text(encoding="utf-8"))["cases"]
    synthetic = [
        {"cid": case["id"], "text": case["text"], "label": {"scam": 1, "legitimate": 0}.get(case["kind"]), "category": "smishing" if case["kind"] == "scam" else "legitimate" if case["kind"] == "legitimate" else "uncertain",
         "source": "scenario", "licence": LICENCES["scenario"], "is_synthetic": True, "split": "evaluation_only"}
        for case in scenarios
    ]
    hard_negatives += [row for row in synthetic if row["label"] == 0]
    hard_positives += [row for row in synthetic if row["label"] == 1]
    try:
        ambiguous = [row for row in ambiguous_rows() if digest(row["text"]) not in final_hashes]
        ambiguous_note = None
    except Exception as exc:  # noqa: BLE001 - The source files may be missing on another machine; the rest still stands.
        ambiguous, ambiguous_note = [], f"Not built: {type(exc).__name__}. collect_indian_messages.py's cached files are needed."

    out.mkdir(parents=True)
    files = {}
    for name, chosen in (
        ("train.jsonl", [row for row in prepared if row["split"] == "train"]),
        ("validation.jsonl", [row for row in prepared if row["split"] == "validation"]),
        ("hard_negatives.jsonl", hard_negatives),
        ("hard_positives.jsonl", hard_positives),
        ("ambiguous.jsonl", ambiguous),
    ):
        body = "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in chosen)
        (out / name).write_text(body, encoding="utf-8")
        files[name] = {"rows": len(chosen), "sha256": hashlib.sha256(body.encode()).hexdigest()}

    def counts(chosen: list[dict]) -> dict:
        return {
            "by_category": dict(Counter(row["category"] for row in chosen)),
            "by_source": dict(Counter(row["source"] for row in chosen)),
            "synthetic": sum(1 for row in chosen if row.get("is_synthetic")),
            "devanagari": sum(1 for row in chosen if row.get("language") == "devanagari"),
        }

    stats = {
        "version": version,
        "prepared_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "source": {"file": "local_data/datasets/indian_messages/labelled.jsonl", "sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(), "split_used": "dev"},
        "files": files,
        "development_rows": len(dev),
        "exact_duplicates_merged": len(dev) - len(by_hash),
        "conflicting_label_groups": len(conflicts),
        "dropped_same_as_final": len(contaminated),
        "dropped_near_final": len(near_final),
        "near_duplicate_groups": len(set(groups)),
        "rows_in_a_near_duplicate_group": sum(count for count in Counter(groups).values() if count > 1),
        "hard_negatives": counts(hard_negatives),
        "hard_positives": counts(hard_positives),
        "ambiguous": {**counts(ambiguous), "note": ambiguous_note},
        "train_validation": {name: counts([row for row in prepared if row["split"] == name]) for name in ("train", "validation")},
        "definitions": {
            "hard_negative": "label 0 and (an alarming word, or any rule sign), plus invented legitimate scenarios",
            "hard_positive": "label 1 and no strong rule sign, plus invented scam scenarios",
            "near_duplicate": f"character 4-gram Jaccard >= {NEAR} on masked, normalised text",
        },
        "caveats": [
            "Labels are the source's or one AI annotator's, not a human's (DATASETS.md).",
            "Scam reports are masked by their source, so links and numbers can't be learned from them.",
            "Hard positives are few: the development split holds 54 real scams.",
            "Synthetic scenario rows are marked and are for evaluation only.",
        ],
    }
    (out / "manifest.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    (STATS / f"prepared_{version}_stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", required=True, help="such as v1; a new folder is made under local_data/prepared")
    args = parser.parse_args()
    if not re.fullmatch(r"v\d+[a-z0-9-]*", args.version):
        parser.error("A version looks like v1 or v2-hindi.")
    stats = run(args.version)
    print(json.dumps({key: stats[key] for key in ("files", "exact_duplicates_merged", "conflicting_label_groups", "dropped_same_as_final", "dropped_near_final")}, indent=2))


if __name__ == "__main__":
    main()
