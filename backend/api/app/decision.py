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

Since 29 November 2026 two more steps learn from administrators (apply_verified, apply_model_verdict): an
administrator-verified exact or near-identical message decides the level, and a language model reading the closest
verified examples may add caution, or lower a level one step when those examples agree. Both are written in the steps.

No step may claim that a sender, organisation or domain is genuine. A language model's statement that something is
verified or authentic is dropped unless a check here confirmed the domain's owner.
"""

from __future__ import annotations

import logging
import re
from typing import Any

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
    Classification.LIKELY_SAFE: "Safe",
    Classification.SUSPICIOUS: "Suspicious",
    Classification.POTENTIALLY_FRAUDULENT: "Potentially fraudulent",
    # Only for cases saved before 29 November 2026; three_way() turns them into Suspicious when shown.
    Classification.INCONCLUSIVE: "Suspicious",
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
    # Three classes only (AI-PS01: Safe, Suspicious or Potentially Fraudulent, 29 November 2026). A result that can't be
    # called safe, because a check couldn't finish or needs a person, is Suspicious: never Safe (CLAUDE.md).
    return Classification.SUSPICIOUS


def three_way(final: FinalAssessment) -> FinalAssessment:
    """A final assessment in the brief's three classes: an Inconclusive level becomes Suspicious, with its reason kept."""
    if final.risk_level is not RiskLevel.INCONCLUSIVE and final.classification is not Classification.INCONCLUSIVE:
        return final
    step = DecisionStep(
        stage="Three classes",
        outcome="Not every check could reach a result, or one needs a person's review, so it counts as Suspicious rather than Safe.",
        changed_level=final.risk_level is RiskLevel.INCONCLUSIVE,
    )
    explanation = final.explanation.replace("Inconclusive", "Suspicious", 1)
    return final.model_copy(update={
        "risk_level": RiskLevel.MODERATE if final.risk_level is RiskLevel.INCONCLUSIVE else final.risk_level,
        "fusion_level": RiskLevel.MODERATE if final.fusion_level is RiskLevel.INCONCLUSIVE else final.fusion_level,
        "classification": Classification.SUSPICIOUS, "explanation": explanation, "steps": [*final.steps, step],
    })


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
    sender: Any = None,
    outside_allowed: bool,
    examples: list | None = None,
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

        richer = contextual.second_reading(text, contextual.Signals(scam, link, unified, sender), context, outside_allowed=outside_allowed, examples=examples)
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
    examples: list | None = None,
    link_alone: bool = False,
    sender: Any = None,
) -> tuple[FinalAssessment, ContextualAnalysis | None]:
    """``examples`` are administrator-verified samples like the message (contextual.Example), for the language model.
    ``link_alone`` is True when a link was submitted with no message text."""
    fusion_level = unified.level
    steps = [DecisionStep(stage="Risk fusion", outcome=f"Measured checks give {fusion_level.value}" + (f", score {unified.score:.2f}" if unified.score is not None else ", no score") + ".")]
    if context is not None:
        context = strip_authenticity(context, link)
        steps.append(DecisionStep(
            stage="Contextual reading",
            outcome=f"Intent {context.intent.replace('_', ' ')}; {len(context.suspicious_indicators)} suspicious and {len(context.legitimate_indicators)} ordinary indicators; evidence {context.evidence_sufficiency}.",
        ))
    from backend.api.app import contextual

    if text and context is not None and contextual.scope() == "all":
        context = contextual.second_reading(text, contextual.Signals(scam, link, unified, sender), context, outside_allowed=outside_allowed, examples=examples)
    secondary, context = secondary_analysis(text, scam, link, unified, context, sender=sender, outside_allowed=outside_allowed, examples=examples)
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
    final = FinalAssessment(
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
    )
    return apply_model_verdict(final, context, link, link_alone=link_alone, clean=clean_sender(sender, scam, link, unified)), context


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
        lead = f"{name}: the checks couldn't reach a result, so it can't be called safe."
    top = next((item for item in evidence if not item.startswith("Ordinary")), None)
    return lead + (f" Main finding: {top}" if top else "") + " This is an automated signal, not a verdict."


# --- Verified memory and the language model's verdict (29 November 2026) --------------------------------------------
# Where a level puts a score, as the app's own lines do (_LINES). A verified level shows the middle of its band; a change
# by the language model moves the measured score only as far as the edge of the new band.
BANDS = {RiskLevel.LOW: (0.0, 0.3), RiskLevel.MODERATE: (0.3, 0.6), RiskLevel.HIGH: (0.6, 0.8), RiskLevel.CRITICAL: (0.8, 1.0)}
VERIFIED_SCORE = {RiskLevel.LOW: 0.1, RiskLevel.MODERATE: 0.45, RiskLevel.HIGH: 0.7, RiskLevel.CRITICAL: 0.9}
_ORDER = (RiskLevel.LOW, RiskLevel.MODERATE, RiskLevel.HIGH, RiskLevel.CRITICAL)
VERDICT_LEVEL = {"likely_safe": RiskLevel.LOW, "suspicious": RiskLevel.MODERATE, "potentially_fraudulent": RiskLevel.HIGH}
# The language model may raise a level at this confidence, and lower one only with more, and only with support from
# administrator-verified examples like the message (contextual.py gives it the closest ones).
RAISE_CONFIDENCE = 0.6
LOWER_CONFIDENCE = 0.8
SUPPORT_SIMILARITY = 0.5


def _band_score(score: float | None, level: RiskLevel) -> float | None:
    if level not in BANDS:
        return score
    low, high = BANDS[level]
    if score is None:
        return round((low + high) / 2, 3)
    return round(min(max(score, low), high - 0.001 if high < 1 else high), 3)


def _rank(level: RiskLevel) -> int:
    return _ORDER.index(level) if level in _ORDER else 0


def _relabel(final: FinalAssessment, level: RiskLevel, score: float | None, step: DecisionStep, lead: str) -> FinalAssessment:
    classification = classify(level)
    return final.model_copy(update={
        "classification": classification, "risk_level": level, "risk_score": score, "steps": [*final.steps, step],
        "explanation": f"{classification_name(classification)}. {lead} The automated checks alone gave {final.risk_level.value}"
        + (f", score {final.risk_score:.2f}" if final.risk_score is not None else "") + ".",
    })


# What a near match masks away and so never compared: where the message sends its reader (1 December 2026).
_CONTACT_TAGS = ("<URL>", "<PHONE_NUMBER>", "<EMAIL_ADDRESS>")


def apply_verified(final: FinalAssessment, found, link: LinkAnalysis | None, masked: str | None = None) -> FinalAssessment:
    """An administrator-verified exact or near match decides the level (verified_memory.py). ``found`` is a Lookup.

    A near match ignores links, phone numbers and email addresses, so since 1 December 2026 it may raise a level but not
    lower one when the new message has any of them: a genuine template verified as Low, sent again with a scammer's link
    or number, read Low. An exact match (the same text and link) still decides either way. ``masked`` is the message as
    verified_memory compared it."""
    if found.conflict:
        levels = ", ".join(sorted({sample.risk.value for sample in found.conflict}))
        return final.model_copy(update={"steps": [*final.steps, DecisionStep(
            stage="Verified memory", outcome=f"Administrators verified matching messages differently ({levels}), so none was applied.")]})
    match = found.match
    if match is None:
        return final
    verified = match.sample.risk
    if link is not None and link.threat_lists.listed and _rank(verified) < _rank(final.risk_level):
        return final.model_copy(update={"steps": [*final.steps, DecisionStep(
            stage="Verified memory", outcome=f"A verified {verified.value} match was found, but the link is on a public threat list, which outweighs it.")]})
    contacts = link is not None or any(tag in (masked or "") for tag in _CONTACT_TAGS)
    # Inconclusive ranks with Low, but it reads as Suspicious, so Low is lower than it.
    lowers = _rank(verified) < _rank(final.risk_level) or (final.risk_level is RiskLevel.INCONCLUSIVE and verified is RiskLevel.LOW)
    if match.kind != "exact" and contacts and lowers:
        return final.model_copy(update={"steps": [*final.steps, DecisionStep(
            stage="Verified memory",
            outcome=f"An administrator verified a near-identical message ({match.similarity:.0%} the same once links and numbers are masked) as "
                    f"{verified.value}, but this one's links, phone numbers or email addresses weren't part of what was verified, "
                    "so it isn't used to lower the level.")]})
    how ="this exact message" if match.kind == "exact" else f"a near-identical message ({match.similarity:.0%} the same once links and numbers are masked)"
    date = match.sample.verified_at[:10]
    step = DecisionStep(stage="Verified memory", outcome=f"An administrator verified {how} as {verified.value} on {date}.", changed_level=verified is not final.risk_level)
    return _relabel(final, verified, VERIFIED_SCORE.get(verified, final.risk_score), step,
                    f"An administrator verified {how} on {date}, and that decides this result.")


# With a confirmed sender and nothing found, the model may lower Suspicious to Low at this confidence (see clean_sender).
CLEAN_SENDER_CONFIDENCE = 0.9


def clean_sender(sender: Any, scam: ScamAnalysis | None, link: LinkAnalysis | None, unified: UnifiedRisk) -> str | None:
    """Why an email may stand in for a verified example when the AI wants to lower it, or None.

    Added 29 November 2026 for genuine marketing mail (an Internshala listing read Suspicious 55 on its wording alone,
    with the AI 95% sure it was safe). It holds only when: the receiving mail server confirmed the sending domain (DMARC
    or DKIM aligned), the domain doesn't imitate anyone, no scam or link warning sign was found, and the only measured
    check that raised it is the wording model. A scammer with a domain of their own can pass all of this, so it lowers
    Suspicious to Low only, never High, and only with nothing asked or linked to act on.
    """
    if sender is None or not getattr(sender, "authenticated", False) or getattr(sender, "status", "") not in ("ordinary", "verified"):
        return None
    if scam is not None and any(sign.strength != "context" for sign in scam.signs):
        return None
    if _link_warning(link):
        return None
    raised = [item for item in unified.components if (item.counted and (item.score or 0.0) >= 0.3) or (item.name != "language" and item.evidence and item.blocks_low)]
    if any(item.name != "scam" for item in raised):
        return None
    return f"the mail server confirmed {sender.domain} sent it, and no warning sign, link or request was found"


def _why_not_vouched(clean: str | None, now: RiskLevel, confidence: float, context: ContextualAnalysis) -> str:
    """Why a confirmed sender didn't stand in for a verified example, so the steps say what held it."""
    if not clean:
        return ""
    reason = (
        "it was already above Suspicious" if now is not RiskLevel.MODERATE
        else f"a confirmed sender lowers it only at {CLEAN_SENDER_CONFIDENCE:.0%} confidence" if confidence < CLEAN_SENDER_CONFIDENCE
        else f"it asks for {', '.join(sorted(_requests(context))).replace('_', ' ')}"
    )
    return f", and the confirmed sender didn't count, as {reason}"


def _link_warning(link: LinkAnalysis | None) -> bool:
    """Whether a measured link check found something: a warning sign (not mere context), a threat-list hit, or a URL model
    that counted."""
    if link is None:
        return False
    classifier = link.url_classifier
    return (any(sign.strength != "context" for sign in link.signs) or link.threat_lists.listed or bool(link.url_model_counts)
            or (classifier is not None and classifier.counted))


def apply_model_verdict(
    final: FinalAssessment, context: ContextualAnalysis | None, link: LinkAnalysis | None, *, link_alone: bool = False, clean: str | None = None
) -> FinalAssessment:
    """The language model's verdict, read with the verified examples it was given. It may add caution freely, at
    RAISE_CONFIDENCE, up to High (Critical is left to the measured checks and threat lists). It may lower a level by one
    step only at LOWER_CONFIDENCE, when verified examples at SUPPORT_SIMILARITY or more agree, never below a threat-list
    hit and never from Critical.

    A link sent on its own, with no message, is never raised on the model's word alone when no link check found a warning
    sign (29 November 2026): with nothing to read but the address, the model judged the missing context, not the link, and
    read www.youtube.com as Suspicious. Its view is still recorded in the steps."""
    if context is None or not context.is_language_model or context.verdict not in VERDICT_LEVEL or context.verdict_confidence is None:
        return final
    wanted, now = VERDICT_LEVEL[context.verdict], final.risk_level
    confidence = context.verdict_confidence
    seen = f"{context.model or context.provider} read it as {context.verdict.replace('_', ' ')} ({confidence:.0%} confident"
    support = [item for item in context.examples if item.label_level == wanted.value and item.similarity >= SUPPORT_SIMILARITY]
    seen += f"; {len(support)} close verified example(s) agree)" if context.examples else "; no verified examples were close)"
    # Inconclusive ranks as Low here: it is a Low with a reason for caution, which a lower verdict doesn't remove.
    if _rank(wanted) > _rank(now):
        if link_alone and not _link_warning(link):
            return final.model_copy(update={"steps": [*final.steps, DecisionStep(
                stage="Contextual AI", outcome=f"{seen}. The level stays: a link sent on its own is raised only when a link check finds a warning sign, and none did.")]})
        if confidence < RAISE_CONFIDENCE:
            return final.model_copy(update={"steps": [*final.steps, DecisionStep(stage="Contextual AI", outcome=f"{seen}. Not confident enough to change the level.")]})
        step = DecisionStep(stage="Contextual AI", outcome=f"{seen}, so the level rises to {wanted.value}.", changed_level=True)
        return _relabel(final, wanted, _band_score(final.risk_score, wanted), step, f"The contextual AI raised it: {context.verdict_reason or seen}.")
    if _rank(wanted) == _rank(now) or now is RiskLevel.INCONCLUSIVE:
        return final.model_copy(update={"steps": [*final.steps, DecisionStep(stage="Contextual AI", outcome=f"{seen}, which agrees with the level.")]})
    # Text that tries to steer an automated reader mustn't be able to lower its own result through that reader
    # (1 December 2026). Raising, above, is still allowed.
    if context.injection_suspected:
        return final.model_copy(update={"steps": [*final.steps, DecisionStep(
            stage="Contextual AI", outcome=f"{seen}. The level stays, as the message seems written to steer an automated check.")]})
    # A confirmed sender with nothing found stands in for a verified example: Suspicious to Low only, at higher confidence.
    # Mild observations (eager wording, big numbers) don't stop it, as the model weighed them and still judged it safe.
    # A risky request does: payment, sign-in details, personal data or remote access.
    vouched = bool(clean) and now is RiskLevel.MODERATE and confidence >= CLEAN_SENDER_CONFIDENCE and not _requests(context)
    blocked = (
        "the link is on a public threat list" if link is not None and link.threat_lists.listed
        else "a Critical result is left to the measured checks" if now is RiskLevel.CRITICAL
        else f"it is {confidence:.0%} confident and lowering needs {LOWER_CONFIDENCE:.0%}" if confidence < LOWER_CONFIDENCE
        else "no close administrator-verified example agrees" + _why_not_vouched(clean, now, confidence, context) if not support and not vouched
        else None
    )
    if blocked:
        return final.model_copy(update={"steps": [*final.steps, DecisionStep(stage="Contextual AI", outcome=f"{seen}. The level stays, as {blocked}.")]})
    lower = _ORDER[_rank(now) - 1]
    step = DecisionStep(stage="Contextual AI", outcome=f"{seen}, so the level goes down one step to {lower.value}.", changed_level=True)
    if not support:
        step = DecisionStep(stage="Contextual AI", outcome=f"{seen}, and {clean}, so the level goes down one step to {lower.value}.", changed_level=True)
        return _relabel(final, lower, _band_score(final.risk_score, lower), step, f"The contextual AI lowered it, as {clean}: {context.verdict_reason or seen}.")
    return _relabel(final, lower, _band_score(final.risk_score, lower), step, f"The contextual AI, backed by verified examples, lowered it: {context.verdict_reason or seen}.")
