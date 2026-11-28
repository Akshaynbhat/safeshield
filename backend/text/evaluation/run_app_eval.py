"""The overall level the app shows for real Indian messages, through the whole analysis. Prints totals only.

    python -m backend.text.evaluation.run_app_eval --split dev --label "before" [--write]
    python -m backend.text.evaluation.run_app_eval --split dev --label cand --folds muril-hf1 --fits local_data/models/candidates/NAME/scam_fusion.json

Every other message benchmark scores one component. This one submits each message as a person would and counts the
level on the screen, so links, rules, the model and the way they are combined all take part. Live checks are off.

On ``dev`` the app's model was trained on these messages, so its scores are replaced by those of models that never saw
them (``train_scam_classifier --folds``). On ``final`` the app's own model runs.

Links and phones are masked in nearly all reported scams (``<URL>``), and whole in advertising. Compared as they are,
a fact about links therefore counts against advertising only. ``--mask`` masks them in every message, so that only
the wording is compared. Neither is how messages arrive: the truth lies between.
"""

from __future__ import annotations

import argparse
import json
import os
import tempfile
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

RESULTS = Path(__file__).parent / "results" / "app_real_eval.json"
CATEGORIES = ("scam", "service", "bank_alert", "promo", "chat")
LEVELS = ("low", "inconclusive", "moderate", "high", "critical")


def _script(text: str) -> str:
    if sum("\u0900" <= ch <= "\u097f" for ch in text) > 10:
        return "Devanagari"
    return "other Indian script" if sum("\u0980" <= ch <= "\u0d7f" for ch in text) > 10 else "Latin"


def wilson(hits: int, size: int) -> list[float]:
    z, share = 1.96, hits / size
    middle = (share + z * z / (2 * size)) / (1 + z * z / size)
    half = z * (share * (1 - share) / size + z * z / (4 * size * size)) ** 0.5 / (1 + z * z / size)
    return [round(max(0.0, middle - half), 3), round(min(1.0, middle + half), 3)]


def _rates(levels: list[str]) -> dict:
    size, counts = len(levels), Counter(levels)
    flagged = {"moderate_or_above": 0, "high_or_above": 0}
    flagged["high_or_above"] = counts["high"] + counts["critical"]
    flagged["moderate_or_above"] = flagged["high_or_above"] + counts["moderate"]
    out: dict = {"n": size, "levels": {name: counts[name] for name in LEVELS}}
    for name, hits in flagged.items():
        out[name] = round(hits / size, 4)
        out[f"{name}_95"] = wilson(hits, size)
    return out


def scam_types() -> dict[str, str]:
    """The kind of scam that IMC 2025's authors gave each report, by cleaned text."""
    import csv
    import io

    from backend.text.collect_indian_messages import CACHE, clean

    csv.field_size_limit(10**8)
    path = CACHE / "imc25.csv"
    if not path.exists():
        return {}
    return {clean(row["text"]): row["scam_type"] for row in csv.DictReader(io.StringIO(path.read_text(encoding="utf-8", errors="replace")))}


def report(rows: list[dict], found: list[tuple[str, float]]) -> dict:
    from backend.text.evaluation.run_scam_crossval import summary

    levels = [level for level, _ in found]
    out: dict = {"n": len(rows), "by_category": {}, "by_script": {}, "by_source": {}, "scams_by_type": {}}
    part = summary([score for _, score in found], [row["label"] for row in rows])
    out["overall_score"] = {key: part[key] for key in ("pr_auc", "brier", "ece")}
    types = scam_types()
    kinds = [types.get(row["text"], "not given") if row["label"] else "" for row in rows]
    for name in sorted(set(kinds) - {""}):
        out["scams_by_type"][name] = _rates([level for kind, level in zip(kinds, levels, strict=True) if kind == name])
    for name in CATEGORIES:
        picked = [level for row, level in zip(rows, levels, strict=True) if row["category"] == name]
        if picked:
            out["by_category"][name] = _rates(picked)
    for key, field in (("by_script", lambda row: _script(row["text"])), ("by_source", lambda row: row["source"])):
        for name in sorted({field(row) for row in rows}):
            for kind, label in (("scam", 1), ("not scam", 0)):
                picked = [level for row, level in zip(rows, levels, strict=True) if field(row) == name and row["label"] == label]
                if picked:
                    out[key][f"{name}: {kind}"] = _rates(picked)
    for line in ("moderate_or_above", "high_or_above"):
        hit = {"moderate_or_above": ("moderate", "high", "critical"), "high_or_above": ("high", "critical")}[line]
        true = sum(row["label"] == 1 and level in hit for row, level in zip(rows, levels, strict=True))
        false = sum(row["label"] == 0 and level in hit for row, level in zip(rows, levels, strict=True))
        scams = sum(row["label"] for row in rows)
        precision, recall = true / max(1, true + false), true / max(1, scams)
        out[line] = {
            "confusion": {"scam_flagged": true, "scam_missed": scams - true, "genuine_flagged": false, "genuine_passed": len(rows) - scams - false},
            "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(2 * precision * recall / max(1e-9, precision + recall), 4),
            "false_positive_rate": round(false / max(1, len(rows) - scams), 4),
        }
    return out


def app_levels(texts: list[str], scores: dict[str, float] | None) -> list[tuple[str, float]]:
    """``scores`` replaces the model's, by text. None runs the app's own model."""
    # Set before the app is imported, so no case from here reaches the user's own history.
    os.environ["CASE_STORE_PATH"] = str(Path(tempfile.mkdtemp()) / "eval.db")
    os.environ["LINK_THREAT_FEEDS"] = "off"
    os.environ["TEXT_SCAM_CLASSIFIER_WARMUP"] = "off"
    from backend.api.app import review
    from backend.api.app.main import analyze_case

    # Measures the automated checks, which reviewers see before review (review.evaluation_run).
    review.evaluation_run()
    from backend.api.app.models import AnalyzeRequest
    from backend.text import scam_classifier
    from backend.text.scam_model import PhishingOutcome

    original = scam_classifier.classify
    if scores is not None:
        scam_classifier.classify = lambda text: PhishingOutcome("complete", score=scores[text])
    try:
        cases = (analyze_case(AnalyzeRequest(text=text)) for text in texts)
        return [(case.overall_risk.value, (case.unified_risk.score if case.unified_risk else None) or 0.0) for case in cases]
    finally:
        scam_classifier.classify = original


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", required=True)
    parser.add_argument("--split", choices=("final", "dev"), required=True)
    parser.add_argument("--mask", action="store_true", help="mask links, phones and long numbers in every message")
    parser.add_argument("--folds", default="muril", help="the folds file, for dev")
    parser.add_argument("--fits", type=Path, help="a candidate's scam_fusion.json, read in place of the app's (dev only)")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.fits:
        if args.split != "dev":
            parser.error("--fits is for dev: on final the app's own model and fit run.")
        from backend.text import scam_score

        chosen = json.loads(args.fits.read_text(encoding="utf-8"))["fits"]
        # Read the way the app reads one (scam_score.fits), as run_gate_metrics.py does for a candidate.
        scam_score.fits = lambda: chosen
    from backend.text.scam_classifier import active_model_label, mask
    from backend.text.train_scam_classifier import OOF, real_messages

    rows = real_messages(args.split)
    texts = [mask(row["text"]) if args.mask else row["text"] for row in rows]
    scores = None
    if args.split == "dev":
        unseen = json.loads((OOF / f"{args.folds}.json").read_text(encoding="utf-8"))["dev"]
        scores = {text: unseen[row["cid"]] for row, text in zip(rows, texts, strict=True)}
    started = time.perf_counter()
    levels = app_levels(texts, scores)
    entry = {"run_at": datetime.now(UTC).isoformat(timespec="seconds"), "split": args.split, "masked": args.mask, "model": active_model_label(),
             "folds": args.folds if args.split == "dev" else None, "fits": str(args.fits) if args.fits else None}
    entry |= {"milliseconds_per_message": round(1000 * (time.perf_counter() - started) / len(rows), 1), **report(rows, levels)}
    if args.write:
        saved = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else {}
        saved[args.label] = entry
        RESULTS.write_text(json.dumps(saved, indent=2) + "\n", encoding="utf-8")
    for key in ("by_category", "by_script", "by_source", "scams_by_type"):
        for name, part in entry[key].items():
            print(f"{name:32} n {part['n']:5} {part['levels']}  moderate+ {part['moderate_or_above']:.3f}  high+ {part['high_or_above']:.3f}")
    print(entry["overall_score"])
    print(entry["moderate_or_above"], entry["high_or_above"], entry["milliseconds_per_message"], "ms", sep="\n")


if __name__ == "__main__":
    main()
