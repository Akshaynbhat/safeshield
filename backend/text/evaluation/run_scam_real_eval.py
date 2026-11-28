"""The app's scam score on the final half of the real Indian messages. Prints totals only.

    python -m backend.text.evaluation.run_scam_real_eval --label before --write

Scores each message as the app does: the active model, the rules and the facts about the message, fused. The final
half takes no part in training, tuning, calibration or the choice of model. See collect_indian_messages.py for where
the messages come from and how they were labelled. ``--split dev`` is in-sample for a model trained on it.
"""

from __future__ import annotations

import argparse
import json
import time
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

from backend.text.evaluation.run_scam_crossval import summary
from backend.text.scam_classifier import (
    HuggingFaceScamClassifier,
    active_model,
    active_model_label,
)
from backend.text.scam_score import scam_score
from backend.text.scams import find_signs
from backend.text.train_scam_classifier import real_messages

RESULTS = Path(__file__).parent / "results" / "scam_real_eval.json"
CATEGORIES = ("scam", "service", "bank_alert", "promo", "chat")
LINES = {"moderate_or_above": 0.3, "half": 0.5, "high_or_above": 0.6, "critical": 0.8}


def wilson(share: float, size: int) -> list[float]:
    z = 1.96
    middle = (share + z * z / (2 * size)) / (1 + z * z / size)
    half = z * np.sqrt(share * (1 - share) / size + z * z / (4 * size * size)) / (1 + z * z / size)
    return [round(float(middle - half), 3), round(float(middle + half), 3)]


def describe(rows: list[dict], scores: np.ndarray) -> dict:
    category = np.array([row["category"] for row in rows])
    labels = np.array([row["label"] for row in rows])
    out: dict = {"n": len(rows), "by_category": {}}
    for name in CATEGORIES:
        pick = category == name
        size = int(pick.sum())
        out["by_category"][name] = {"n": size} | {key: round(float((scores[pick] >= line).mean()), 4) for key, line in LINES.items()}
        out["by_category"][name]["half_95"] = wilson(out["by_category"][name]["half"], size)
    hindi = np.array([sum("ऀ" <= ch <= "ॿ" for ch in row["text"]) > 10 for row in rows])
    for name, pick in (("scams in Devanagari", hindi & (labels == 1)), ("genuine or promo in Devanagari", hindi & (labels == 0)), ("scams in other scripts", ~hindi & (labels == 1))):
        if pick.any():
            out["by_category"][name] = {"n": int(pick.sum()), "half": round(float((scores[pick] >= 0.5).mean()), 4)}
    for name, pick in (("scam against everything", np.ones(len(rows), bool)), ("scam against service and bank alerts", np.isin(category, ("scam", "service", "bank_alert")))):
        part = summary(scores[pick].tolist(), labels[pick].tolist())
        hit, caught = int(((scores >= 0.5) & pick & (labels == 1)).sum()), int(((scores >= 0.5) & pick).sum())
        precision = hit / caught if caught else 0.0
        out[name] = {key: part[key] for key in ("recall", "fpr", "pr_auc", "brier", "ece")}
        out[name] |= {"precision": round(precision, 4), "f1": round(2 * precision * part["recall"] / max(1e-9, precision + part["recall"]), 4)}
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", required=True)
    parser.add_argument("--split", choices=("final", "dev"), default="final")
    parser.add_argument("--base", action="store_true", help="the base model, as when the fine-tuned weights are missing")
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    rows = real_messages(args.split)
    kind, path = ("base", None) if args.base else active_model()
    classifier = HuggingFaceScamClassifier(device=args.device, path=path)
    classifier.raw_scores(["warm up"])
    started = time.perf_counter()
    raw = [classifier.raw_scores([row["text"]])[0] for row in rows[:100]]
    single = 1000 * (time.perf_counter() - started) / 100
    raw += classifier.raw_scores([row["text"] for row in rows[100:]])
    scores = np.array([scam_score(row["text"], find_signs(row["text"]).assessment, value, kind).value for row, value in zip(rows, raw, strict=True)])
    entry = {
        "run_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "split": args.split,
        "model": active_model_label() if not args.base else "base model",
        "milliseconds_per_message": round(single, 1),
        "device": args.device,
        "model_alone": describe(rows, np.array(raw)),
        "app_score": describe(rows, scores),
    }
    if args.write:
        saved = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else {}
        saved[args.label] = entry
        RESULTS.write_text(json.dumps(saved, indent=2) + "\n", encoding="utf-8")
    for which in ("model_alone", "app_score"):
        print(which, {name: value for name, value in entry[which]["by_category"].items()})
        print("   ", entry[which]["scam against everything"], entry[which]["scam against service and bank alerts"])
    print(entry["milliseconds_per_message"], "ms per message on", args.device)


if __name__ == "__main__":
    main()
