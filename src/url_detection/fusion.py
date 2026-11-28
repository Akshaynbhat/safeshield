"""How the dedicated URL classifier's verdict becomes link risk in the app, under the app's own host rules.

The rules of backend/api/app/address.py are kept: a model alone never reads Critical (risk at most 0.79); a short link
or an ID on a shared platform can't be judged; a shared platform's address raises Moderate at most. Within those, the
rule chosen on validation (reports/url_pipeline/model_selection.md) combines the new classifier with the app's existing
URL model.
"""

from __future__ import annotations

from dataclasses import dataclass

from src.url_detection.inference import UrlVerdict

MODEL_CAP, HIGH_FLOOR, MODERATE_TOP, MODERATE_FLOOR = 0.79, 0.6, 0.59, 0.3


def in_band(value: float, line: float, top_line: float, floor: float, top: float) -> float:
    """Place a model score inside its level's band by how far it is past the level's line: ``floor`` at the line, ``top``
    at ``top_line``. The level a score reaches is unchanged; only the figure within it follows the model (29 November
    2026: until then every High read a flat 75)."""
    if top_line <= line:
        return top
    share = (value - line) / (top_line - line)
    return round(floor + max(0.0, min(1.0, share)) * (top - floor), 4)
# Chosen on validation (fusion_selection.json): on ordinary domains the higher of the two models counts. On popular and
# vetted domains, and on shared platforms, the existing model decides alone: there the new model reads the domain itself
# as a warning sign (".github.io/", "paypal.") and, on validation, raised Moderate on 13-19% of genuine popular-site login
# pages and 18% of genuine shared-platform pages.
RULE = "max_legacy_decides_popular_and_platforms"


@dataclass(frozen=True)
class Fused:
    risk: float
    source: str  # which model set the risk: classifier, legacy, both or none
    note: str | None = None


def classifier_risk(verdict: UrlVerdict, *, unjudgeable: bool, shared_platform: bool) -> float:
    if verdict.status != "complete" or unjudgeable or verdict.risk_score is None:
        return 0.0
    p, high, moderate = verdict.risk_score, verdict.high_line, verdict.moderate_line
    if verdict.level == "high" and not shared_platform:
        return in_band(p, high, 1.0, HIGH_FLOOR, MODEL_CAP) if high is not None else min(MODEL_CAP, max(HIGH_FLOOR, p))
    if verdict.level in ("high", "moderate"):
        if moderate is not None and high is not None:
            return in_band(min(p, high), moderate, high, MODERATE_FLOOR, MODERATE_TOP)
        return min(MODERATE_TOP, max(MODERATE_FLOOR, p))
    return 0.0


def fuse(legacy_risk: float, verdict: UrlVerdict, *, unjudgeable: bool, shared_platform: bool, popular: bool, rule: str = RULE) -> Fused:
    new = classifier_risk(verdict, unjudgeable=unjudgeable, shared_platform=shared_platform)
    if rule == "legacy_only":
        return Fused(legacy_risk, "legacy" if legacy_risk else "none")
    if rule == "new_only":
        return Fused(new, "classifier" if new else "none")
    if rule == "max_legacy_decides_popular" and popular or rule == RULE and (popular or shared_platform):
        new = 0.0
    risk = max(legacy_risk, new)
    source = "both" if legacy_risk and new and abs(legacy_risk - new) < 1e-9 else "classifier" if new > legacy_risk else "legacy" if legacy_risk else "none"
    return Fused(risk, source)
