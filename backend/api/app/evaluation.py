"""The Evaluation page: precision, recall, F1 and confusion matrices for the app as it runs now (29 November 2026).

A risk score is given per message; precision, recall and F1 only exist over many messages whose true answer is known.
This runs a labelled set (data/samples/evaluation_cases.json: SMS, email and URLs in English, Hindi, Hinglish and
Bangla, all invented) through the same pipeline a user's check goes through, without saving anything, and counts:

  * Binary: a scam (expected potentially_fraudulent or suspicious) is caught when the app's result isn't Likely safe.
    Inconclusive counts as caught: it tells the user not to trust the message. Precision, recall, F1, accuracy, false
    positive and false negative rates, and the 2x2 matrix.
  * Three-way: expected class against the app's class (with Inconclusive as a fourth column), with precision, recall and
    F1 for each class and their macro average.
  * By channel (SMS, email, URL) and by language, and every wrong case with the app's own explanation.

Beside it, from real use: the AI's result against what administrators verified on disputed cases. Those are cases users
questioned, not a random sample, so they show where the app goes wrong, not how often.

python -m backend.api.app.evaluation [--ai]   runs it from the command line and prints the summary.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

CASES_FILE = Path(__file__).resolve().parents[3] / "data" / "samples" / "evaluation_cases.json"
CLASSES = ("likely_safe", "suspicious", "potentially_fraudulent")
# Three classes only since 29 November 2026; a result that can't be called safe is Suspicious.
PREDICTED = CLASSES
SCAM = ("suspicious", "potentially_fraudulent")


def load_cases(path: Path = CASES_FILE) -> list[dict[str, Any]]:
    return json.loads(path.read_text(encoding="utf-8"))["cases"]


def _ratio(part: float, whole: float) -> float | None:
    return round(part / whole, 4) if whole else None


def _f1(precision: float | None, recall: float | None) -> float | None:
    if not precision or not recall:
        return 0.0 if precision is not None and recall is not None else None
    return round(2 * precision * recall / (precision + recall), 4)


def binary(rows: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Scam (expected suspicious or fraudulent) against caught (predicted anything but likely_safe)."""
    tp = fn = fp = tn = unsure = 0
    rows = list(rows)
    for row in rows:
        unsure += row["predicted"] == "inconclusive"
        scam, caught = row["expected"] in SCAM, row["predicted"] != "likely_safe"
        tp += scam and caught
        fn += scam and not caught
        fp += caught and not scam
        tn += not scam and not caught
    precision, recall = _ratio(tp, tp + fp), _ratio(tp, tp + fn)
    total = tp + fn + fp + tn
    return {
        "n": total, "matrix": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
        "precision": precision, "recall": recall, "f1": _f1(precision, recall), "accuracy": _ratio(tp + tn, total),
        "false_positive_rate": _ratio(fp, fp + tn), "false_negative_rate": _ratio(fn, tp + fn),
        # How often the app said it couldn't tell. Counted as caught above, so a high rate inflates false positives.
        "inconclusive_rate": _ratio(unsure, total),
    }


def three_way(rows: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows = list(rows)
    matrix = {expected: {predicted: 0 for predicted in PREDICTED} for expected in CLASSES}
    for row in rows:
        matrix[row["expected"]]["suspicious" if row["predicted"] == "inconclusive" else row["predicted"]] += 1
    per_class = {}
    for name in CLASSES:
        hits = matrix[name][name]
        predicted = sum(matrix[expected][name] for expected in CLASSES)
        actual = sum(matrix[name].values())
        precision, recall = _ratio(hits, predicted), _ratio(hits, actual)
        per_class[name] = {"support": actual, "precision": precision, "recall": recall, "f1": _f1(precision, recall)}
    present = [value for value in per_class.values() if value["support"]]
    macro = {key: (round(sum(item[key] or 0 for item in present) / len(present), 4) if present else None) for key in ("precision", "recall", "f1")}
    exact = sum(matrix[name][name] for name in CLASSES)
    return {"matrix": matrix, "per_class": per_class, "macro": macro, "accuracy": _ratio(exact, len(rows))}


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    groups: dict[str, dict[str, list[dict[str, Any]]]] = {"channel": defaultdict(list), "language": defaultdict(list)}
    for row in rows:
        groups["channel"][row["channel"]].append(row)
        groups["language"][row["language"]].append(row)
    breakdown = {
        kind: {name: {key: value for key, value in binary(part).items() if key != "matrix"} | {"exact": _ratio(sum(r["expected"] == r["predicted"] for r in part), len(part))}
               for name, part in sorted(found.items())}
        for kind, found in groups.items()
    }
    wrong = [row for row in rows if (row["expected"] in SCAM) != (row["predicted"] != "likely_safe")]
    return {"binary": binary(rows), "three_way": three_way(rows), "breakdown": breakdown,
            "errors": [{key: row[key] for key in ("id", "channel", "language", "expected", "predicted", "risk_level", "score", "why", "explanation", "steps")} for row in wrong],
            "near_misses": [row["id"] for row in rows if row["expected"] != row["predicted"] and row not in wrong]}


def run(
    analyse: Callable[[dict[str, Any]], Any], cases: list[dict[str, Any]] | None = None, *, workers: int = 1,
    progress: Callable[[int, int], None] | None = None,
) -> dict[str, Any]:
    """``analyse`` takes a case and returns its AnalysisResponse. Nothing here saves a case.

    ``workers`` above 1 checks cases side by side (the contextual AI spends most of its time waiting for the API). Each
    case runs in a copy of the caller's context, so per-run switches (main.EVALUATING, contextual.AI_OFF) hold in it.
    """
    import contextvars
    from concurrent.futures import ThreadPoolExecutor

    cases = cases if cases is not None else load_cases()
    started = time.perf_counter()
    done = 0

    def one(item: tuple[contextvars.Context, dict[str, Any]]) -> Any:
        nonlocal done
        context, case = item
        result = context.run(analyse, case)
        done += 1
        if progress:
            progress(done, len(cases))
        return result

    # Copied here, in the caller's thread: a worker thread has a context of its own, without the caller's switches.
    work = [(contextvars.copy_context(), case) for case in cases]
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        results = list(pool.map(one, work))
    rows = []
    for case, result in zip(cases, results, strict=True):
        final = result.final_assessment
        predicted = (result.classification or final.classification).value
        predicted = "suspicious" if predicted == "inconclusive" else predicted
        rows.append({
            "id": case["id"], "channel": case["channel"], "language": case["language"], "expected": case["expected"], "why": case.get("why", ""),
            "predicted": predicted, "risk_level": result.overall_risk.value,
            "score": final.risk_score if final else None, "explanation": final.explanation if final else result.summary,
            "steps": [f"{step.stage}: {step.outcome}" for step in final.steps] if final else [],
        })
    return {
        "run_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "seconds": round(time.perf_counter() - started, 1),
        "cases_file": CASES_FILE.name,
        "n": len(rows),
        "expected": dict(Counter(row["expected"] for row in rows)),
        **summarise(rows),
        "caveats": [
            "Invented cases written by the same AI assistant that wrote the rules, which favours the rules. A check that the app behaves as designed, not its accuracy on real traffic.",
            "Inconclusive counts as caught: it tells the user not to trust the message.",
            "Outside requests are off: links are read, never opened.",
        ],
    }


def public_summary(latest: dict[str, Any] | None) -> dict[str, Any] | None:
    """The headline figures of the latest run, for every user: no cases, no explanations."""
    if not latest:
        return None
    keys = ("precision", "recall", "f1", "accuracy", "false_positive_rate", "false_negative_rate")
    return {
        "run_at": latest.get("run_at"), "n": latest.get("n"), "contextual_ai": latest.get("contextual_ai"), "model": latest.get("model"),
        **{key: latest["binary"].get(key) for key in keys},
        "by_channel": {name: {key: item.get(key) for key in ("n", "precision", "recall", "false_positive_rate")} for name, item in latest["breakdown"]["channel"].items()},
        "note": "Measured on invented labelled cases that show how the app behaves, not its accuracy on real messages. Treat every result as a signal, not proof.",
    }


def verified_matrix(connection: sqlite3.Connection) -> dict[str, Any]:
    """The AI's original class against the class administrators verified, on disputed cases."""
    rows = connection.execute(
        "SELECT original_classification, verified_classification FROM user_feedback "
        "WHERE verified_classification IS NOT NULL AND status IN ('APPROVED', 'TRAINING_APPROVED', 'EVALUATION_LOCKED')"
    ).fetchall()
    matched = [{"expected": verified, "predicted": original} for original, verified in rows if verified in CLASSES and original in PREDICTED]
    return {
        "n": len(matched),
        "three_way": three_way(matched) if matched else None,
        "binary": binary(matched) if matched else None,
        "note": "Cases users disputed and administrators verified: where the app goes wrong, not how often.",
    }


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ai", action="store_true", help="let the contextual AI read each case too (one API call per case)")
    args = parser.parse_args()
    from backend.api.app.main import evaluate_cases

    result = evaluate_cases(use_ai=args.ai)
    print(json.dumps({key: result[key] for key in ("n", "binary", "three_way", "breakdown")}, indent=2))
    for row in result["errors"]:
        print(f"WRONG {row['id']}: expected {row['expected']}, got {row['predicted']} ({row['risk_level']})")


if __name__ == "__main__":
    main()
