"""The scam risk score: the message model combined with evidence it can't see.

A logistic fit over the model's score and whether a strong rule fired. Seven more facts about the message were in it
until they were found to count against advertising only (see fit_scam_fusion.py). It replaced max(model, rule points),
which forced a message to High whenever a strong rule fired, although only 40% of such messages were scams when the
model was confident they were not. Every factor's effect is returned, so the score can be explained.

Fitted by backend/text/fit_scam_fusion.py, separately for the fine-tuned and the base model, so
losing the fine-tuned weights doesn't silently reuse the wrong fit. With no model, the rules' fixed
points are used, and the result can't read Low.

What the number means: it was calibrated on messages of which half were scams. It ranks risk, and
it is NOT the chance that a message a person receives is a scam, which depends on how common scams
are among the messages they check.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from backend.text.message_evidence import NAMES, evidence, vector
from backend.text.scams import NONE_FOUND, WARNING_SIGNS

RESULTS = Path(__file__).parent / "evaluation" / "results" / "scam_fusion.json"


def _fits_file() -> Path:
    """A deployed candidate brings its own fit (model_registry.py). Read only for scoring; fit_scam_fusion.py writes RESULTS."""
    from backend.text.scam_classifier import DEPLOYED

    return Path(DEPLOYED["folder"]) / "scam_fusion.json" if DEPLOYED else RESULTS
RESULTS_FILE = "backend/text/evaluation/results/scam_fusion.json"
FINETUNED, BASE, POINTS = "finetuned", "base", "rule_points"
STRONG_POINTS = 0.7
WEAK_POINTS = 0.3
CLIP = 1e-4

LABELS = {
    "model": "Wording, read by the scam-message model",
    # message_evidence.evidence sets it for one strong sign or two weaker ones.
    "strong_rule": "A strong scam warning sign, or two weaker ones, was found",
}


@dataclass(frozen=True)
class Factor:
    name: str
    label: str
    # Change in log-odds. Above 0 raises the score.
    effect: float


@dataclass(frozen=True)
class ScamScore:
    value: float
    # Which fit was used: finetuned, base or rule_points.
    basis: str
    factors: list[Factor] = field(default_factory=list)


def rule_points(assessment: str) -> float:
    return STRONG_POINTS if assessment == WARNING_SIGNS else 0.0 if assessment == NONE_FOUND else WEAK_POINTS


@lru_cache(maxsize=1)
def fits() -> dict:
    try:
        return json.loads(_fits_file().read_text(encoding="utf-8"))["fits"]
    except (OSError, ValueError, KeyError):
        return {}


def wording_high_line(basis: str) -> float:
    """The score at which wording alone reads High. Set from how many genuine messages reach it (fit_scam_fusion.py)."""
    return float(fits().get(basis, {}).get("wording_high_line", 1.0))


def logit(value: float) -> float:
    clipped = min(max(value, CLIP), 1 - CLIP)
    return math.log(clipped / (1 - clipped))


def scam_score(text: str, assessment: str, raw_model: float | None, model_kind: str = BASE) -> ScamScore:
    """Score one message. ``raw_model`` is the model's own uncalibrated score, or None when it didn't run."""
    basis = model_kind
    fit = fits().get(basis)
    if fit is None or raw_model is None:
        # Evidence alone left most genuine messages at Moderate, so without the model the rules' fixed points are used.
        return ScamScore(rule_points(assessment), POINTS)
    weights = fit["weights"]
    margin = fit["intercept"]
    factors = []
    effect = weights["model"] * logit(raw_model)
    margin += effect
    factors.append(Factor("model", LABELS["model"], round(effect, 2)))
    for name, value in zip(NAMES, vector(evidence(text)), strict=True):
        # Only the facts that were fitted count.
        if value and name in weights:
            margin += weights[name]
            factors.append(Factor(name, LABELS.get(name, name), round(weights[name], 2)))
    factors.sort(key=lambda item: -abs(item.effect))
    return ScamScore(round(1 / (1 + math.exp(-max(-30.0, min(30.0, margin)))), 4), basis, factors)
