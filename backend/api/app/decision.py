"""The intelligence and decision engine: from detection evidence to the result the user sees at once (28 November 2026).

    fused risk (risk.py, measured checks only)
      -> contextual reading (contextual.py)
      -> secondary analysis, only when the first pass is borderline, contradictory, thin or asks for something risky
      -> final assessment: classification, score, level, explanation, evidence, uncertainty, and every step taken

What the contextual and secondary findings may do: **add caution, never remove it.** A Low result becomes Inconclusive when
the message asks for credentials, money, personal data or remote access, addresses an automated reader, or the checks
contradict each other. Nothing here lowers a level or raises one above Inconclusive, because these findings haven't been
measured on labelled data; the measured fusion decides everything else. The effect on real development messages is in
docs/SAFESHIELD_FEEDBACK_ARCHITECTURE.md.

No step may claim that a sender, organisation or domain is genuine. A language model's statement that something is
verified or authentic is dropped unless a check here confirmed the domain's owner.
"""

from __future__ import annotations

import logging
import re

from backend.api.app.models import (
    Classification,
    ContextualAnalysis,
    DecisionStep,
    FinalAssessment,
    LinkAnalysis,
    RiskLevel,
    ScamAnalysis,
    SecondaryAnalysis,
    UnifiedRisk,
)

logger = logging.getLogger(__name__)

_LINES = (0.3, 0.6, 0.8)
BORDER = 0.05
RISKY_REQUESTS = {"credential_request", "payment_request", "personal_data_request", "remote_access"}
_NAMES = {
    Classification.LIKELY_SAFE: "Likely safe",
    Classification.SUSPICIOUS: "Suspicious",
    Classification.POTENTIALLY_FRAUDULENT: "Potentially fraudulent",
    Classification.INCONCLUSIVE: "Inconclusive",
}
# A claim of authenticity, which no check here can make.
_AUTHENTICITY = re.compile(r"\b(verified|authentic|confirmed|genuine|legitimate|official)\b.{0,40}\b(sender|domain|organi[sz]ation|source|company|bank)\b", re.IGNORECASE)


def classify(level: RiskLevel) -> Classification:
    if level is RiskLevel.LOW:
        return Classification.LIKELY_SAFE
    if level is RiskLevel.MODERATE:
        return Classification.SUSPICIOUS
    if level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
        return Classification.POTENTIALLY_FRAUDULENT
    return Classification.INCONCLUSIVE


def classification_name(value: Classification | str) -> str:
    return _NAMES[Classification(value)]


def _borderline(score: float | None) -> float | None:
    if score is None:
        return None
    return next((line for line in _LINES if abs(score - line) <= BORDER), None)


def _requests(context: ContextualAnalysis | None) -> set[str]:
    if context is None:
        return set()
    kinds = {item.kind for item in context.suspicious_indicators}
    return (kinds | {context.intent}) & RISKY_REQUESTS


def _disagreeing_components(unified: UnifiedRisk) -> str | None:
    scores = {part.name: part.score for part in unified.components if part.counted and part.score is not None}
    if "scam" in scores and "link" in scores:
        high, low = max(scores, key=lambda name: scores[name]), min(scores, key=lambda name: scores[name])
        if scores[high] >= 0.6 and scores[low] < 0.3:
            return f"The {high} checks score high while the {low} checks found little."
    return None


def strip_authenticity(context: ContextualAnalysis, link: LinkAnalysis | None) -> ContextualAnalysis:
    """Drop any claim that a sender, organisation or domain is genuine, unless the domain's owner was confirmed here."""
    if link is not None and link.lookalike.owned_by:
        return context
    kept = [item for item in context.legitimate_indicators if not _AUTHENTICITY.search(f"{item.kind} {item.detail}")]
    if len(kept) == len(context.legitimate_indicators):
        return context
    return context.model_copy(update={
        "legitimate_indicators": kept,
        "limitations": [*context.limitations, "A claim that the sender or domain is genuine was removed: nothing here verified it."],
    })


def secondary_analysis(
    text: str | None,
    scam: ScamAnalysis | None,
    link: LinkAnalysis | None,
    unified: UnifiedRisk,
    context: ContextualAnalysis | None,
    *,
    outside_allowed: bool,
) -> tuple[SecondaryAnalysis, ContextualAnalysis | None]:
    """Decide whether a closer look is needed, and take it. Returns the analysis and the (possibly richer) contextual reading."""
    triggers: list[str] = []
    line = _borderline(unified.score)
    if line is not None:
        triggers.append(f"The score {unified.score:.2f} is within {BORDER} of the line at {line}.")
    if context is not None and context.contradictions:
        triggers.append("The checks contradict each other.")
    asks = _requests(context)
    if asks and unified.level in (RiskLevel.LOW, RiskLevel.INCONCLUSIVE, RiskLevel.MODERATE):
        triggers.append(f"It asks for something risky ({', '.join(sorted(asks)).replace('_', ' ')}) but the level isn't High.")
    if context is not None and context.injection_suspected:
        triggers.append("It seems written to steer an automated check.")
    if context is not None and context.evidence_sufficiency == "insufficient":
        triggers.append("There is little to go on.")
    disagreement = _disagreeing_components(unified)
    if disagreement:
        triggers.append(disagreement)
    result = SecondaryAnalysis(triggered=bool(triggers), triggers=triggers)
    if not triggers:
        return result, context

    # 1. Which sentences drive the model's score.
    if scam is not None and scam.influences:
        result.checks.append("The model's reading of each sentence alone")
        for item in scam.influences[:3]:
            result.findings.append(f"Read alone, {item.quote[:120]!r} scores {item.alone * 100:.0f} out of 100.")
    elif scam is not None and text and scam.score_basis not in (None, "rule_points"):
        try:
            from backend.text import scam_classifier

            parts = scam_classifier.influences(text)
        except Exception as exc:  # noqa: BLE001 - A closer look is extra; it must never lose the case.
            logger.warning("Sentence reading failed: %s", type(exc).__name__)
            parts = []
        if parts:
            result.checks.append("The model's reading of each sentence alone")
            top = sorted(parts, key=lambda item: -item[1])[:2]
            result.findings += [f"Read alone, {quote[:120]!r} scores {score * 100:.0f} out of 100." for quote, score in top]
    # 2. A language model's second reading, only here, so it is paid for only when it can help.
    if text and context is not None:
        from backend.api.app import contextual

        richer = contextual.second_reading(text, contextual.Signals(scam, link, unified), context, outside_allowed=outside_allowed)
        if richer is not context:
            result.checks.append(f"A second reading by {richer.model or richer.provider}" + (f" ({richer.reason})" if richer.reason else ""))
            context = richer
    if link is not None and link.threat_lists.listed:
        result.checks.append("Threat lists")
        result.findings.append("The link is on a public threat list, which outweighs anything in the wording.")
    if not result.checks:
        result.checks.append("The first-pass evidence, re-read against the triggers")
    return result, context


def assess(
    text: str | None,
    scam: ScamAnalysis | None,
    link: LinkAnalysis | None,
    unified: UnifiedRisk,
    context: ContextualAnalysis | None,
    *,
    outside_allowed: bool,
    model_version: str | None = None,
) -> tuple[FinalAssessment, ContextualAnalysis | None]:
    fusion_level = unified.level
    steps = [DecisionStep(stage="Risk fusion", outcome=f"Measured checks give {fusion_level.value}" + (f", score {unified.score:.2f}" if unified.score is not None else ", no score") + ".")]
    if context is not None:
        context = strip_authenticity(context, link)
        steps.append(DecisionStep(
            stage="Contextual reading",
            outcome=f"Intent {context.intent.replace('_', ' ')}; {len(context.suspicious_indicators)} suspicious and {len(context.legitimate_indicators)} ordinary indicators; evidence {context.evidence_sufficiency}.",
        ))
    secondary, context = secondary_analysis(text, scam, link, unified, context, outside_allowed=outside_allowed)
    if context is not None:
        context = strip_authenticity(context, link)
    level = fusion_level
    reasons: list[str] = []
    if fusion_level is RiskLevel.LOW and context is not None:
        asks = _requests(context)
        if asks:
            reasons.append("it asks for " + ", ".join(sorted(asks)).replace("_", " "))
        if context.injection_suspected:
            reasons.append("it seems written to steer an automated check")
        if context.contradictions:
            reasons.append("the checks contradict each other")
    if reasons:
        level = RiskLevel.INCONCLUSIVE
        secondary.resolution = "escalated"
        steps.append(DecisionStep(stage="Caution", outcome=f"Low became Inconclusive because {'; '.join(reasons)}.", changed_level=True))
    elif secondary.triggered:
        secondary.resolution = "uncertain" if any("contradict" in item or "within" in item for item in secondary.triggers) else "confirmed"
        steps.append(DecisionStep(stage="Secondary analysis", outcome=f"Ran because: {' '.join(secondary.triggers)} The level stands ({secondary.resolution})."))
    else:
        steps.append(DecisionStep(stage="Secondary analysis", outcome="Not needed: the first pass was clear."))
    classification = classify(level)
    uncertainty = _uncertainty(scam, link, unified, context)
    evidence = _evidence(scam, link, context)
    return FinalAssessment(
        classification=classification,
        risk_level=level,
        risk_score=unified.score,
        fusion_level=fusion_level,
        explanation=_explain(classification, level, unified, reasons, evidence),
        evidence=evidence,
        uncertainty=uncertainty,
        steps=steps,
        secondary=secondary,
        model_version=model_version,
    ), context


def _evidence(scam: ScamAnalysis | None, link: LinkAnalysis | None, context: ContextualAnalysis | None) -> list[str]:
    out = [f"Rule ({item.strength}): {item.why} Found: {item.quote!r}" for item in (scam.signs if scam else [])][:5]
    out += [f"Link: {item.why}" for item in (link.signs if link else []) if item.strength != "context"][:4]
    if link is not None and link.threat_lists.listed:
        out.insert(0, "Link: listed on a public threat list.")
    if context is not None:
        out += [f"Context: {item.detail}" for item in context.suspicious_indicators][:4]
        out += [f"Ordinary: {item.detail}" for item in context.legitimate_indicators][:3]
    return out


def _uncertainty(scam: ScamAnalysis | None, link: LinkAnalysis | None, unified: UnifiedRisk, context: ContextualAnalysis | None) -> list[str]:
    out = []
    line = _borderline(unified.score)
    if line is not None:
        out.append(f"Borderline: the score is close to the line at {line}.")
    if scam is not None and scam.score_basis in (None, "rule_points"):
        out.append("The message model didn't run, so only rules read the wording.")
    if context is not None:
        out += context.unverified[:3]
        if context.contradictions:
            out.append("The checks disagree: " + " ".join(context.contradictions))
    if link is not None and link.redirects.status.value != "complete" and context is None:
        # The contextual reading already says so when it ran.
        out.append("The link wasn't opened, so where it leads is unknown.")
    out.append("The score ranks risk; it isn't the chance that this is a scam.")
    return out


def _explain(classification: Classification, level: RiskLevel, unified: UnifiedRisk, reasons: list[str], evidence: list[str]) -> str:
    name = classification_name(classification)
    if reasons:
        lead = f"{name}. The measured checks found little, but {'; '.join(reasons)}, so it can't be called safe."
    elif classification is Classification.POTENTIALLY_FRAUDULENT:
        lead = f"{name}: strong warning signs were found."
    elif classification is Classification.SUSPICIOUS:
        lead = f"{name}: some warning signs were found."
    elif classification is Classification.LIKELY_SAFE:
        lead = f"{name}: the checks found no warning sign. That isn't proof it is genuine."
    else:
        lead = f"{name}: the checks can't tell either way."
    top = next((item for item in evidence if not item.startswith("Ordinary")), None)
    return lead + (f" Main finding: {top}" if top else "") + " This is an automated signal, not a verdict."
