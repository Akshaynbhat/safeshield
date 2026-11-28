"""What normalisation (normalise.for_reading, added 26 November 2026) changes for the model and for the rules.

    HF_HUB_OFFLINE=1 .venv312/Scripts/python -m backend.text.evaluation.run_normalisation_effect [--write]

The same deployed model scores every text twice, with and without for_reading inside its masking; nothing else
differs. The rules are compared the same way: find_signs on the text as sent and as normalised. No final-set message is
read.

Sets:
  unseen_generator  700 LLM-written Indian messages by a generator never trained on. Held out from the model.
  abroad            real messages from scam-shield's validation half that aren't Indian. Held out from the model.
  real_dev          the real Indian development half. The deployed model was TRAINED on it, so here only the size of
                    the change can be read, not accuracy.
  unseen_generator perturbed   the first set, disguised by each perturbation of the stress campaign (evaluation/stress/
                    eval_text.py). Normalisation was designed against these kinds of disguise, on other texts.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

from backend.text import scam_classifier
from backend.text.normalise import for_reading
from backend.text.scams import STRONG, find_signs
from backend.text.train_scam_classifier import (
    abroad_messages,
    indian_written,
    real_messages,
)

RESULTS = Path(__file__).parent / "results" / "normalisation_effect.json"
LINE = 0.5


def _auc(labels: np.ndarray, scores: np.ndarray) -> float | None:
    """Area under the ROC curve by ranks, ties shared."""
    positives, negatives = labels.sum(), len(labels) - labels.sum()
    if not positives or not negatives:
        return None
    order = scores.argsort(kind="mergesort")
    ranks = np.empty(len(scores))
    sorted_scores = scores[order]
    start = 0
    while start < len(scores):
        end = start
        while end + 1 < len(scores) and sorted_scores[end + 1] == sorted_scores[start]:
            end += 1
        ranks[order[start : end + 1]] = (start + end) / 2 + 1
        start = end + 1
    return round(float((ranks[labels == 1].sum() - positives * (positives + 1) / 2) / (positives * negatives)), 4)


def _model_scores(texts: list[str], normalise: bool) -> np.ndarray:
    original = scam_classifier.for_reading
    if not normalise:
        scam_classifier.for_reading = lambda text: text  # type: ignore[assignment]
    try:
        return np.array(scam_classifier.HuggingFaceScamClassifier().raw_scores(texts))
    finally:
        scam_classifier.for_reading = original


def _strong(text: str) -> bool:
    return any(sign.strength == STRONG for sign in find_signs(text).signs)


def _rates(labels: np.ndarray, scores: np.ndarray) -> dict:
    scams, genuine = labels == 1, labels == 0
    return {
        "scam_recall_at_0.5": round(float((scores[scams] >= LINE).mean()), 4) if scams.any() else None,
        "genuine_flagged_at_0.5": round(float((scores[genuine] >= LINE).mean()), 4) if genuine.any() else None,
        "roc_auc": _auc(labels, scores),
    }


def measure(name: str, rows: list[tuple[str, int]], *, model_trained_on_it: bool) -> dict:
    texts = [text for text, _ in rows]
    labels = np.array([label for _, label in rows])
    changed = np.array([for_reading(text) != text for text in texts])
    without, with_ = _model_scores(texts, False), _model_scores(texts, True)
    delta = with_ - without
    crossed = (without < LINE) != (with_ < LINE)
    rules_without = np.array([_strong(text) for text in texts])
    rules_with = np.array([_strong(for_reading(text)) for text in texts])
    scams = labels == 1
    return {
        "set": name,
        "n": len(rows),
        "scams": int(scams.sum()),
        "model_trained_on_it": model_trained_on_it,
        "texts_changed_by_normalisation": int(changed.sum()),
        "model": {
            "without": _rates(labels, without),
            "with": _rates(labels, with_),
            "mean_abs_change_on_changed_texts": round(float(np.abs(delta[changed]).mean()), 4) if changed.any() else 0.0,
            "max_abs_change": round(float(np.abs(delta).max()), 4),
            "crossed_0.5": {
                "scams_up": int((crossed & scams & (with_ >= LINE)).sum()),
                "scams_down": int((crossed & scams & (with_ < LINE)).sum()),
                "genuine_up": int((crossed & ~scams & (with_ >= LINE)).sum()),
                "genuine_down": int((crossed & ~scams & (with_ < LINE)).sum()),
            },
        },
        "rules_strong_sign": {
            "scams_without": round(float(rules_without[scams].mean()), 4) if scams.any() else None,
            "scams_with": round(float(rules_with[scams].mean()), 4) if scams.any() else None,
            "genuine_without": round(float(rules_without[~scams].mean()), 4) if (~scams).any() else None,
            "genuine_with": round(float(rules_with[~scams].mean()), 4) if (~scams).any() else None,
        },
    }


def main() -> None:
    from evaluation.stress.eval_text import PERTURBATIONS

    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    _, unseen = indian_written()
    out = [
        measure("unseen_generator", unseen, model_trained_on_it=False),
        measure("abroad", abroad_messages(), model_trained_on_it=False),
        measure("real_dev", [(row["text"], int(row["label"])) for row in real_messages("dev")], model_trained_on_it=True),
    ]
    out += [
        measure(f"unseen_generator perturbed: {name}", [(change(text), label) for text, label in unseen], model_trained_on_it=False)
        for name, change in PERTURBATIONS.items()
    ]
    report = {
        "run_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "model": scam_classifier.active_model_label(),
        "line": LINE,
        "results": out,
        "caveats": [
            "The real Indian development half was trained on, so its rows show how far scores move, not accuracy.",
            "Perturbed sets are synthetic. Normalisation was designed against these kinds of disguise (on the stress campaign's own texts), so they show what it can undo, not how often real scams are disguised.",
            "Raw model scores at 0.5, before scam_score.py and the app's caps. The app's levels are not measured here.",
        ],
    }
    print(json.dumps(report, indent=1, ensure_ascii=False))
    if args.write:
        RESULTS.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
