"""A second annotator's package for the message labels, and the agreement once it is filled in.

    python -m backend.text.annotation export --set final          (writes a CSV outside the repository, labels blank)
    python -m backend.text.annotation score the_filled_in.csv --who human-1 [--write]
    python -m backend.text.annotation agree human-1 human-2       (between two scored annotators)

docs/ANNOTATION_GUIDE.md says what each label means. The CSV holds message text, so it stays out of the repository
(local_data/annotation). What is written into the repository is hashes, labels and totals.

The rows are the public reports (IMC 2025) that one AI assistant labelled, including those it found unclear, in a random
order and without its labels. ``final`` is the half the app is judged on, ``dev`` the half it is trained and tuned on.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from backend.text.collect_indian_messages import LABELS, OUT
from backend.text.paths import DATA_ROOT

FOLDER = DATA_ROOT / "annotation"
RESULTS = Path(__file__).parent / "evaluation" / "results" / "annotation.json"
CHOICES = {"s": "scam", "g": "genuine service or official", "p": "advertising", "c": "personal chat", "x": "unclear"}
SETS = ("final", "dev")


def rows(which: str) -> list[dict]:
    """Labelled reports of one half, the unclear ones too. Needs the collected messages."""
    from backend.text.collect_indian_messages import grouped, pool

    labels = json.loads(LABELS.read_text(encoding="utf-8"))["messages"]
    return [{"id": row["cid"], "text": row["text"], "label": labels[row["cid"]]} for row in grouped(pool()) if row["split"] == which and row["cid"] in labels]


def export(which: str, seed: int = 20261126) -> Path:
    found = rows(which)
    random.Random(seed).shuffle(found)
    FOLDER.mkdir(parents=True, exist_ok=True)
    path = FOLDER / f"reports_{which}.csv"
    if path.exists():
        raise SystemExit(f"{path} already exists. It may hold someone's work, so it isn't replaced.")
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["id", "text", "label (s g p c x)", "sure (y n)", "note"])
        # A cell starting with one of these would be read as a formula by a spreadsheet.
        writer.writerows([row["id"], f"'{row['text']}" if row["text"][:1] in "=+-@" else row["text"], "", "", ""] for row in found)
    return path


def read(path: Path) -> tuple[dict[str, str], dict[str, str]]:
    labels, sure = {}, {}
    with path.open(encoding="utf-8-sig", newline="") as handle:
        for number, row in enumerate(list(csv.reader(handle))[1:], start=2):
            label = row[2].strip().casefold()
            if not label:
                continue
            if label not in CHOICES:
                raise SystemExit(f"Row {number}: {label!r} isn't one of {', '.join(CHOICES)}.")
            labels[row[0]], sure[row[0]] = label, row[3].strip().casefold() if len(row) > 3 else ""
    return labels, sure


def kappa(left: list[str], right: list[str]) -> float:
    """Cohen's kappa: agreement beyond what two people labelling at random, with these totals, would reach."""
    size = len(left)
    same = sum(a == b for a, b in zip(left, right, strict=True)) / size
    chance = sum(Counter(left)[name] * Counter(right)[name] for name in CHOICES) / size**2
    return round((same - chance) / (1 - chance), 4) if chance < 1 else 1.0


def agreement(first: dict[str, str], second: dict[str, str]) -> dict:
    both = sorted(set(first) & set(second))
    if not both:
        raise SystemExit("The two annotators share no rows.")
    left, right = [first[key] for key in both], [second[key] for key in both]
    scam = lambda labels: ["s" if label == "s" else "g" for label in labels]
    clear = [index for index in range(len(both)) if "x" not in (left[index], right[index])]
    out = {
        "rows": len(both),
        "same_label": round(sum(a == b for a, b in zip(left, right, strict=True)) / len(both), 4),
        "kappa_all_labels": kappa(left, right),
        "kappa_scam_or_not_where_both_were_clear": kappa(scam([left[i] for i in clear]), scam([right[i] for i in clear])) if clear else None,
        "rows_where_both_were_clear": len(clear),
        "scam_for_one_and_not_the_other": sum((left[i] == "s") != (right[i] == "s") for i in clear),
        "table": {f"{CHOICES[a]} / {CHOICES[b]}": count for (a, b), count in sorted(Counter(zip(left, right, strict=True)).items())},
        "disagreements": [both[index] for index in range(len(both)) if left[index] != right[index]],
    }
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("export")
    make.add_argument("--set", choices=SETS, default="final")
    score = commands.add_parser("score")
    score.add_argument("csv", type=Path)
    score.add_argument("--who", required=True, help="a name for this annotator, such as human-1. It is written to the results file")
    score.add_argument("--kind", choices=("human", "ai"), default="human")
    score.add_argument("--write", action="store_true")
    both = commands.add_parser("agree")
    both.add_argument("first")
    both.add_argument("second")
    args = parser.parse_args()
    saved = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else {"annotators": {}}
    if args.command == "export":
        print(f"{export(args.set)}\nLabel it following docs/ANNOTATION_GUIDE.md. {OUT.parent.name} text stays on this machine.")
        return
    if args.command == "agree":
        print(json.dumps(agreement(*(saved["annotators"][name]["labels"] for name in (args.first, args.second))), indent=2))
        return
    labels, sure = read(args.csv)
    existing = json.loads(LABELS.read_text(encoding="utf-8"))["messages"]
    result = agreement({key: value for key, value in existing.items() if key in labels}, labels)
    unsure = [key for key, value in sure.items() if value == "n"]
    print(json.dumps({key: value for key, value in result.items() if key != "disagreements"}, indent=2))
    print(f"{len(result['disagreements'])} disagreements, {len(unsure)} rows not sure")
    if args.write:
        saved["annotators"][args.who] = {
            "kind": args.kind, "scored_on": datetime.now(UTC).date().isoformat(), "labels": labels, "not_sure": unsure, "against_the_labels_in_use": result,
        }
        RESULTS.write_text(json.dumps(saved, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
