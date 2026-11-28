"""Fit the scam score's weights, and check them on a kind of message the fit never saw.

    python -m backend.text.train_scam_classifier --folds 3     (GPU, once: scores for messages the model never saw)
    python -m backend.text.train_scam_classifier --full
    python -m backend.text.fit_scam_fusion
    python -m backend.text.fit_scam_fusion --candidate NAME --tag -hf1     (a candidate's own fit, beside its weights)

Data, three groups with equal total weight, and inside each the two labels have equal weight:
  * real     - the dev half of the real Indian messages, scored by models that never saw them (folds)
  * written  - LLM-written Indian messages by a generator the model never trained on
  * abroad   - real messages from the scam-shield validation split that aren't Indian (never trained on). Their links
               and phones are masked, so only the model and the wording facts speak there

Every figure is leave-one-group-out, and the regularisation is the one with the best mean log loss over the three.

**Which facts.** The model and a strong rule, and nothing else. Until 25 November 2026 seven more facts about the message
were in the score (message_evidence.py), and the score ranked real messages worse than the model alone. The cause:
links and phones are masked in nearly all reported scams and whole in advertising, so "it has a link we don't know" and
"it gives a mobile number" counted against advertising only. Links have their own check. Both sets are fitted here, and
the one with the lower held-out log loss for the fine-tuned model is used (``compared`` in the results).
The final half of the real Indian messages, Test B and the 120 hand-written messages take no part.
Before 25 November 2026 the fit used only LLM-written Indian messages and the whole validation split, in which many
genuine Indian messages are labelled scams.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

from backend.text.evaluation.run_scam_crossval import summary
from backend.text.message_evidence import NAMES, evidence, vector
from backend.text.scam_classifier import FINETUNED_DIR, HuggingFaceScamClassifier
from backend.text.scam_score import RESULTS, logit, rule_points
from backend.text.scams import find_signs
from backend.text.train_scam_classifier import (
    CANDIDATES,
    OOF,
    abroad_messages,
    indian_written,
    real_messages,
)

HERE = Path(__file__).parent
FACT_SETS = {"strong_rule": ("strong_rule",), "all": NAMES}
REGULARISATION = (3.0, 1.0, 0.3, 0.1)
# Wording alone reads High only above the line that at most this share of genuine messages of every kind reach. Below it the
# wording reads Moderate at most. The score's own 0.6 is a fair chance only where half the messages are scams.
GENUINE_AT_HIGH = 0.10
GENUINE = ("service", "bank_alert", "promo", "chat")


def high_line(scores: np.ndarray, category: np.ndarray) -> float:
    for line in np.arange(0.6, 1.0, 0.005):
        if all((scores[category == kind] >= line).mean() <= GENUINE_AT_HIGH for kind in GENUINE):
            return round(float(line), 3)
    return 1.0


def _levels(p: np.ndarray, y: np.ndarray) -> dict:
    edges = {"low": (0, 0.3), "moderate": (0.3, 0.6), "high": (0.6, 0.8), "critical": (0.8, 1.01)}
    return {
        name: {level: round(float(((p[y == label] >= low) & (p[y == label] < high)).mean()), 3) for level, (low, high) in edges.items()}
        for name, label in (("safe", 0), ("scam", 1))
    }


def _fit(x: np.ndarray, y: np.ndarray, groups: np.ndarray, c: float):
    from sklearn.linear_model import LogisticRegression  # pyright: ignore[reportMissingImports]  # requirements-eval.txt

    weight = np.zeros(len(y))
    for name in np.unique(groups):
        for label in (0, 1):
            mask = (groups == name) & (y == label)
            weight[mask] = len(y) / (2 * len(np.unique(groups)) * mask.sum())
    return LogisticRegression(C=c, max_iter=5000).fit(x, y, sample_weight=weight)


def _cross(x: np.ndarray, y: np.ndarray, groups: np.ndarray, c: float) -> np.ndarray:
    out = np.zeros(len(y))
    for name in np.unique(groups):
        rest = groups != name
        out[~rest] = _fit(x[rest], y[rest], groups[rest], c).predict_proba(x[~rest])[:, 1]
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="muril", help="which folds file holds the fine-tuned model's scores")
    parser.add_argument("--tag", default="", help="the folds file's tag (train_scam_classifier --tag): folds/<model><tag>.json")
    parser.add_argument(
        "--candidate", default="",
        help="fit a candidate's score: its weights score the never-trained groups, and the fit is written to "
        "local_data/models/candidates/NAME/scam_fusion.json. The app's own fit is untouched",
    )
    parser.add_argument("--only-finetuned", action="store_true", help="skip the fit for the public fallback model (no 268 MB download); a candidate uses only its own")
    args = parser.parse_args()
    folder, out = fit_paths(args.candidate)
    real, (_, written) = real_messages("dev"), indian_written()
    abroad = abroad_messages()
    texts = [row["text"] for row in real] + [text for text, _ in written] + [text for text, _ in abroad]
    y = np.array([row["label"] for row in real] + [label for _, label in written] + [label for _, label in abroad])
    groups = np.array(["real"] * len(real) + ["written"] * len(written) + ["abroad"] * len(abroad))
    category = np.array([row["category"] for row in real])
    facts = np.array([vector(evidence(text)) for text in texts])
    hand = [json.loads(line) for line in (HERE / "evaluation" / "scam_examples.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    hand_y = np.array([int(row["label"] == "scam") for row in hand])
    hand_facts = np.array([vector(evidence(row["text"])) for row in hand])
    points = np.array([rule_points(find_signs(text).assessment) for text in texts])
    folds = json.loads((OOF / f"{args.model}{args.tag}.json").read_text(encoding="utf-8"))
    chosen = "strong_rule"
    report: dict = {
        "fitted_on": datetime.now(UTC).date().isoformat(),
        "model_folder": str(folder),
        "folds_file": f"{args.model}{args.tag}.json",
        "data": {"real": len(real), "written": len(written), "abroad": len(abroad), "scams": {name: int(y[groups == name].sum()) for name in np.unique(groups)}},
        "fits": {},
        "leave_one_group_out": {},
        "real_by_category_at_0.5": {},
        "handwritten_not_fitted": {},
        "caveats": [
            "The real group holds 54 scams, one per template, so its recall moves by 2 points for each one.",
            "Links and phones are masked in most real reports and whole in advertising, so facts about them can't be fitted fairly on real messages.",
            "Calibrated where half the messages are scams. At other mixes the same score means a different chance.",
            "The hand-written set has the same author as the rules, so it favours the rules.",
        ],
    }
    for kind in ("finetuned",) if args.only_finetuned else ("finetuned", "base"):
        classifier = HuggingFaceScamClassifier(device="cpu", path=folder if kind == "finetuned" else None)
        if kind == "finetuned":
            unseen = [folds["dev"][row["cid"]] for row in real] + folds["unseen_generator"]
        else:
            unseen = classifier.raw_scores([row["text"] for row in real] + [text for text, _ in written])
        raw = np.array(unseen + classifier.raw_scores([text for text, _ in abroad]))
        hand_raw = np.array(classifier.raw_scores([row["text"] for row in hand]))
        margin, hand_margin = [logit(value) for value in raw], [logit(value) for value in hand_raw]

        def columns(which: str, scores: list[float], table: np.ndarray) -> np.ndarray:
            return np.c_[scores, table[:, [NAMES.index(name) for name in FACT_SETS[which]]]]

        def held_out(which: str, c: float, scores=margin) -> dict:
            p = _cross(columns(which, scores, facts), y, groups, c)
            parts = {str(g): summary(list(map(float, p[groups == g])), list(map(int, y[groups == g]))) for g in np.unique(groups)}
            return {"log_loss": round(float(np.mean([part["log_loss"] for part in parts.values()])), 4), "pr_auc": {g: part["pr_auc"] for g, part in parts.items()}}

        every = {which: {str(c): held_out(which, c) for c in REGULARISATION} for which in FACT_SETS}
        best = {which: min(REGULARISATION, key=lambda c, rows=rows: rows[str(c)]["log_loss"]) for which, rows in every.items()}
        if kind == "finetuned":
            chosen = min(best, key=lambda which: every[which][str(best[which])]["log_loss"])
            report["compared"] = {which: {"regularisation_c": best[which], **every[which][str(best[which])]} for which in FACT_SETS}
            report["facts_used"] = list(FACT_SETS[chosen])
            print("compared", json.dumps(report["compared"]), "chosen", chosen)
        c, tried = best[chosen], {key: value["log_loss"] for key, value in every[chosen].items()}
        x, names, hand_x = columns(chosen, margin, facts), ("model", *FACT_SETS[chosen]), columns(chosen, hand_margin, hand_facts)
        model, crossed = _fit(x, y, groups, c), _cross(x, y, groups, c)
        fitted = model.predict_proba(x)[:, 1]
        report["fits"][kind] = {
            "intercept": round(float(model.intercept_[0]), 4),
            "weights": {name: round(float(value), 4) for name, value in zip(names, model.coef_[0], strict=True)},
            "regularisation_c": c,
            "wording_high_line": high_line(fitted[: len(real)], category),
        }
        pack = lambda p, labels: {**summary(list(map(float, p)), list(map(int, labels))), "levels": _levels(np.asarray(p), labels)}
        report["leave_one_group_out"][kind] = {
            "mean_log_loss_by_c": tried,
            "model_or_rules": {str(name): pack(np.maximum(raw, points)[groups == name], y[groups == name]) for name in np.unique(groups)},
            "fusion": {str(name): pack(crossed[groups == name], y[groups == name]) for name in np.unique(groups)},
        }
        for name, p in (("model", raw), ("fusion_left_out", crossed), ("fusion_fitted", fitted)):
            report["real_by_category_at_0.5"].setdefault(kind, {})[name] = {
                kind_of: round(float((p[: len(real)][category == kind_of] >= 0.5).mean()), 4) for kind_of in ("scam", *GENUINE)
            }
        line = report["fits"][kind]["wording_high_line"]
        report["real_by_category_at_0.5"][kind]["fusion_fitted_at_high_line"] = {
            kind_of: round(float((fitted[: len(real)][category == kind_of] >= line).mean()), 4) for kind_of in ("scam", *GENUINE)
        }
        report["handwritten_not_fitted"][kind] = pack(model.predict_proba(hand_x)[:, 1], hand_y)
        for name, part in [*report["leave_one_group_out"][kind]["fusion"].items(), ("hand", report["handwritten_not_fitted"][kind])]:
            print(kind, name, {key: part[key] for key in ("recall", "fpr", "pr_auc", "log_loss", "brier", "ece")}, "safe", part["levels"]["safe"])
        print("  real by category", json.dumps(report["real_by_category_at_0.5"][kind]))
        print("  weights", report["fits"][kind], tried)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Written to {out}")


def fit_paths(candidate: str) -> tuple[Path, Path]:
    """(the weights that score, where the fit goes). A candidate never writes the app's fit, and never overwrites its own."""
    if not candidate:
        return FINETUNED_DIR, RESULTS
    folder = CANDIDATES / candidate
    if not (folder / "model.safetensors").exists():
        raise SystemExit(f"{folder} has no weights. Train it first: train_scam_classifier --candidate {candidate}.")
    out = folder / "scam_fusion.json"
    if out.exists():
        raise SystemExit(f"{out} exists; a candidate's fit is never overwritten. Train a new candidate to refit.")
    return folder, out


if __name__ == "__main__":
    main()
