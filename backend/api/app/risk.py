"""Unified risk: separate components, each with its evidence, and only measured signals scored.

What counts: the scam message checks (model and rules) and the link checks, as each has a results file.
Language rules, claim verdicts, inconsistencies and live link signs have none, so they are shown but never
scored. If any of them raises
concern while the score stays low, the level is Inconclusive rather than Low.

This is a triage signal and never a verdict. No check can show content is genuine, so the
trust score stays at or below 50, unless a link has positive evidence behind it.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from typing import Any

from backend.api.app.models import (
    ClaimAnalysis,
    LinkAnalysis,
    ModuleResult,
    ModuleStatus,
    RiskComponent,
    RiskLevel,
    ScamAnalysis,
    UnifiedRisk,
)
from backend.text.scam_score import BASE, POINTS, rule_points, wording_high_line

DEFAULT_WEIGHTS = {"scam": 1.0, "link": 1.0}
# Where each component was measured as it now works. Until 26 November 2026 these named the hand-written examples of
# 6 and 23 November, which measured an older link check and the phishing-email model the app no longer uses.
SCAM_RESULTS = "backend/text/evaluation/results/app_real_eval.json"
LINK_RESULTS = "backend/text/evaluation/results/url_real_eval.json"
NEUTRAL_TRUST = 50
_ESTABLISHED_DAYS = 5 * 365
_YEAR_DAYS = 365
_STRONG = 0.7
_WEAK = 0.3
# One uncalibrated model never reaches critical alone.
_MODEL_ALONE_CAP = 0.75
_BASE_MODEL_CAP = 0.55
_WORDING_MODERATE_CAP = 0.59
# Just under Moderate, so that a result which can't read Low becomes Inconclusive.
_UNREAD_CAP = 0.29
_LISTED = 0.95
_RULES_CAP = 0.55
_EXACT_LISTINGS = {"threat_listed", "listed_on_threat_list"}
_CRITICAL_FLOOR, _HIGH_FLOOR = 0.8, 0.6
_THRESHOLDS = ((_CRITICAL_FLOOR, RiskLevel.CRITICAL), (_HIGH_FLOOR, RiskLevel.HIGH), (_WEAK, RiskLevel.MODERATE))
_TRUST_CAPS = {RiskLevel.MODERATE: 40, RiskLevel.HIGH: 25, RiskLevel.CRITICAL: 25}
# How far the host model's score lowers trust, where nothing else carries it (_host_model_for_trust). The media score is
# left out, as trust already uses it exactly. A text model weight was here for a score no caller has passed since the
# scam-message model became part of the scam component.
_MODEL_WEIGHTS = {"link": 0.25}
# On held-out domains this line caught 61.8% of phishing hosts and flagged 0.77% of ordinary ones.
LINK_MODEL_LINE = 0.8
# Hosts where the page's author isn't the domain's owner.
_OTHERS_CONTENT = ("user_content", "shortener")
_KIND_WORDS = {"popular": "popular domains", "vetted": "vetted registries", "user_content": "pages on shared platforms", "ordinary": "ordinary domains"}
_NOT_MEASURED = "Not scored, because this has not been measured on labelled data."


def load_weights(raw: str | None = None) -> dict[str, float]:
    """Read ``RISK_WEIGHTS``, set by whoever runs the server. Anything invalid keeps the default."""
    raw = os.getenv("RISK_WEIGHTS", "") if raw is None else raw
    weights = dict(DEFAULT_WEIGHTS)
    try:
        given = json.loads(raw) if raw else {}
    except ValueError:
        return weights
    if isinstance(given, dict):
        for name, value in given.items():
            if name in weights and isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= 1:
                weights[name] = float(value)
    return weights


def _combine(scores: list[float]) -> float:
    """The overall score from each check's own.

    Until 25 November 2026 every check added its score, whatever it was: an advert read 0.2 by its wording with a short
    link at 0.5 came out at 0.6, High, and 30 of 631 real adverts came out Critical (results/app_real_eval.json). So:
      * a check below the Moderate line found nothing, and nothing is added for it
      * checks that each found something agree, and raise each other
      * Critical needs one check that is sure by itself (a threat list, or a strong warning sign the wording agrees
        with: only these are scored that high), or two checks that each say High
    """
    found = [value for value in scores if value >= _WEAK]
    if not found:
        return round(max(scores, default=0.0), 3)
    remaining = 1.0
    for value in found:
        remaining *= 1 - value
    score = 1 - remaining
    if max(found) < _CRITICAL_FLOOR and sum(value >= _HIGH_FLOOR for value in found) < 2:
        score = min(score, _CRITICAL_FLOOR - 0.01)
    return round(score, 3)


def _level(score: float) -> RiskLevel:
    return next((level for floor, level in _THRESHOLDS if score >= floor), RiskLevel.LOW)


# Used only if text read from a picture is ever passed in. This project takes typed text and links.
SHORT_IMAGE_TEXT_CHARS = 40
_IMAGE_TEXT_SOURCES = {"screenshot_ocr", "video_ocr"}


def _short_image_text(analysis: ScamAnalysis) -> bool:
    """True when all the message text was read from a picture, and it is short."""
    sources = analysis.sources
    return bool(sources) and all(item.source in _IMAGE_TEXT_SOURCES for item in sources) and sum(
        item.characters for item in sources
    ) < SHORT_IMAGE_TEXT_CHARS


def _scam(analysis: ScamAnalysis | None, weights: Mapping[str, float]) -> RiskComponent:
    base = {"name": "scam", "label": "Scam message checks", "weight": weights["scam"], "results_file": SCAM_RESULTS}
    if analysis is None:
        return RiskComponent(status=ModuleStatus.NOT_APPLICABLE, counted=False, note="No text was submitted.", **base)
    evidence = [f"{item.why} Found: {item.quote!r}" for item in analysis.signs]
    score = analysis.scam_score if analysis.scam_score is not None else rule_points(analysis.assessment)
    if analysis.score_basis in (None, POINTS):
        # The main check didn't run, so finding little here must not read as a low risk. Rules alone weren't measured on
        # real messages, so no results file is named.
        note = f"Rules only, as the scam-message model did not run: {analysis.model_reason or 'unavailable'} {analysis.score_meaning or 'Rule points are fixed values, not a probability.'}"
        return RiskComponent(status=ModuleStatus.COMPLETE, counted=True, blocks_low=True, score=score, evidence=evidence, note=note, **{**base, "results_file": None})
    evidence += [f"{'Raises' if item.effect > 0 else 'Lowers'} the score: {item.label}." for item in analysis.factors if abs(item.effect) >= 0.1]
    evidence += [f"Read alone, this part scores {item.alone * 100:.0f} out of 100 with the model: {item.quote!r}" for item in analysis.influences]
    # Garbled text can look harmless, so a picture that couldn't be read well must not read as a low risk.
    unread = any(item.uncertain for item in analysis.sources)
    base["results_file"] = analysis.model_results_file or base["results_file"]
    note = analysis.score_meaning
    # Adverts carry links and phone numbers too, so only a strong warning sign backs the wording to Critical here. A link
    # that the link checks flag raises the level through its own component.
    backed = any(item.name == "strong_rule" for item in analysis.factors)
    # The public model flags most genuine service messages, so on its own it says Moderate at most.
    line = wording_high_line(analysis.score_basis)
    cap = _BASE_MODEL_CAP if analysis.score_basis == BASE else _MODEL_ALONE_CAP if score >= line else _WORDING_MODERATE_CAP
    # Wording alone reads High only when the message holds something to act on. Until 26 November 2026 "Your payment is
    # pending. Kindly do the needful." read High on its wording (evaluation/stress/reports/EVAL-A_text.md).
    vague = cap == _MODEL_ALONE_CAP and not analysis.has_specifics
    # A few words read from a picture (under the screenshot line) are too little for wording alone to read High. Until
    # 27 November 2026 a chart captioned "SAMPLE: Flood relief, 3 March 2024" read High. Only a cap: it can still read
    # Low, a strong warning sign is unaffected, and a link counts through its own component.
    short_image_text = cap == _MODEL_ALONE_CAP and _short_image_text(analysis)
    if vague or short_image_text:
        cap = _WORDING_MODERATE_CAP
    if score > cap and not backed:
        why = (
            "as one model must not decide the top level alone"
            if cap == _MODEL_ALONE_CAP
            else "as the public model flags most genuine service messages"
            if cap == _BASE_MODEL_CAP
            else f"as only {sum(item.characters for item in analysis.sources)} characters were read from the picture"
            if short_image_text
            else "as the message has no link, number, amount or request for a code to back it"
            if vague
            else f"as too many genuine messages score below {line * 100:.0f}"
        )
        note = f"The score was {score * 100:.1f} out of 100 from the wording alone. With no strong warning sign, or two weaker ones, behind it, it counts as {cap * 100:.0f}, {why}. {note or ''}".strip()
        score = cap
    if backed and score < _WEAK:
        # A strong rule fires on about 1 in 90 genuine service messages and no chats, so a message with one never reads Low.
        note = f"The wording scored {score * 100:.1f} out of 100, but a strong warning sign, or two weaker ones, was found, so it counts as {_WEAK * 100:.0f}. {note or ''}".strip()
        score = _WEAK
    if analysis.too_little_text and not backed:
        # A bare link, a number or one word: what the model scores is the gap where they were.
        if analysis.has_link:
            return RiskComponent(status=ModuleStatus.COMPLETE, counted=False, note="There are too few words to judge, so the link checks decide.", **base)
        score = min(score, _UNREAD_CAP)
        return RiskComponent(status=ModuleStatus.COMPLETE, counted=True, blocks_low=True, score=round(score, 4), evidence=[], note="There are too few words to judge.", **base)
    held = False
    if analysis.nothing_asked and not backed and score > _UNREAD_CAP:
        note = (
            f"The wording scored {score * 100:.1f} out of 100, but it has no link, number, money, account, prize, threat or request in it, "
            f"so it isn't counted. {note or ''}"
        ).strip()
        score = _UNREAD_CAP
        # A score set aside is unknown, not low. Until 26 November 2026 this read Low, so a hidden request could make a 0.95 Low.
        held = True
    if unread:
        note = f"The text in the picture could not be read reliably. {note or ''}".strip()
        if not backed and not any(item.source == "user_text" for item in analysis.sources):
            # The model scores gibberish high. Misread wording says nothing either way, and a strong warning sign still counts.
            note = f"{note} Its wording score of {score * 100:.1f} isn't counted.".strip()
            score = min(score, _UNREAD_CAP)
    return RiskComponent(status=ModuleStatus.COMPLETE, counted=True, blocks_low=unread or held, score=round(score, 4), evidence=evidence, note=note, **base)


def _link(analysis: LinkAnalysis | None, url: ModuleResult | None, weights: Mapping[str, float]) -> RiskComponent:
    base = {"name": "link", "label": "Link checks", "weight": weights["link"], "results_file": LINK_RESULTS}
    if analysis is None:
        return RiskComponent(status=ModuleStatus.NOT_APPLICABLE, counted=False, note="No link was submitted.", **base)
    # url_real_eval.json measures how the URL model reads addresses. Without that model no results file describes the score.
    if analysis.url_model_score is None:
        base["results_file"] = None
    names = {item.sign for item in analysis.signs}
    scored = [item for item in analysis.signs if item.strength != "context"]
    strong = any(item.strength == "strong" for item in scored)
    score = _LISTED if names & _EXACT_LISTINGS else _STRONG if strong else _WEAK if scored else 0.0
    rules = url.score if url and url.score else 0.0
    # The fixed link rules, such as a bare IP address or a hidden destination, count up to Moderate.
    score = max(score, min(_RULES_CAP, rules) if rules >= _WEAK else 0.0)
    evidence = [item.why for item in analysis.signs]
    # A brand owns its platform, not the pages strangers publish on it.
    owned = bool(analysis.lookalike.owned_by) and analysis.host_kind not in _OTHERS_CONTENT
    if analysis.url_model_score is not None:
        # The whole-address model replaces the host-only model in the score.
        if analysis.url_model_counts and not owned:
            score = max(score, analysis.url_model_risk)
            evidence.append(
                f"The URL model scored this address {analysis.url_model_score * 100:.1f} out of 100, set for "
                f"{_KIND_WORDS.get(analysis.host_kind or '', 'this kind of domain')}. It was calibrated where half the links are phishing, so it isn't the chance that this one is."
            )
        elif analysis.url_model_counts:
            evidence.append(f"The URL model flagged the address, but it isn't counted, as the domain belongs to {analysis.lookalike.owned_by}.")
    classifier = analysis.url_classifier
    if classifier is not None and classifier.counted and not owned:
        # The dedicated URL classifier, measured in reports/url_pipeline/independent_evaluation.md. Never above High.
        score = max(score, classifier.link_risk)
        evidence.append(
            f"The dedicated URL model ({classifier.model_version}) rated this address {(classifier.risk_score or 0) * 100:.1f} out of 100"
            f" ({classifier.prediction}). " + " ".join(classifier.evidence[:2])
        )
    # Two independent kinds of evidence agreeing (29 November 2026): a strong address rule (a lookalike of a listed brand, or
    # a domain built from bait words) and a URL model at its High line. On the URL validation split 0 of 75,741 genuine
    # links met both (reports/url_pipeline/strong_link_validation.json), so together they may read Critical. The figure
    # combines the two: 1 - (1 - rule) * (1 - model), 0.88 to 0.94, below a threat-list hit.
    strong_address = any(item.strength == "strong" and (item.sign.startswith("lookalike_") or item.sign == "bait_domain") for item in analysis.signs)
    model_high = max(
        analysis.url_model_risk if analysis.url_model_counts and not owned else 0.0,
        classifier.link_risk if classifier is not None and classifier.counted and not owned else 0.0,
    )
    if strong_address and model_high >= _HIGH_FLOOR and not owned:
        agreed = round(1 - (1 - _STRONG) * (1 - model_high), 3)
        if agreed > score:
            score = agreed
            evidence.append(f"A strong address rule and a URL model agree ({_STRONG * 100:.0f} and {model_high * 100:.0f} out of 100, two independent checks), "
                            f"so together they count {agreed * 100:.0f}. On validation data no genuine link met both.")
    if analysis.url_model_score is None and analysis.model_score is not None and analysis.model_score >= LINK_MODEL_LINE and not analysis.lookalike.owned_by:
        score = max(score, _WEAK)
        evidence.append(f"The link model scored this host {analysis.model_score * 100:.2f} out of 100, above its line of {LINK_MODEL_LINE * 100:.0f}.")
    evidence += [line for line in (url.evidence if url else []) if not line.startswith("Link warning sign:")] if rules >= _WEAK else []
    if analysis.address_unjudgeable and not names & _EXACT_LISTINGS and analysis.note_read:
        # A notes site's address is only an ID, but its note was read and checked as a message: the content decides.
        note = (f"The address is an ID on {analysis.host_operator or 'a notes site'}, a notes site, so it says nothing by itself. The note it opens "
                "was read and checked like a message, and that decides the result.")
        return RiskComponent(status=ModuleStatus.COMPLETE, counted=True, score=score, evidence=evidence, note=note, **base)
    if analysis.address_unjudgeable and not names & _EXACT_LISTINGS:
        where = f"{analysis.host_operator or 'this service'}"
        note = (
            f"The address looks like a short link on {where}, which hides where it goes. That says nothing either way."
            if analysis.host_kind == "shortener"
            else f"The address is an ID on {where}, where anyone can publish. It says nothing about what the page asks for."
        )
        return RiskComponent(status=ModuleStatus.COMPLETE, counted=True, blocks_low=True, score=score, evidence=evidence, note=note, **base)
    if analysis.live_failed:
        # The user asked for the live checks, so an address alone can't read as a clean result.
        failed = [
            label
            for label, part in (("redirects", analysis.redirects), ("domain age", analysis.domain), ("page", analysis.page))
            if part.status is ModuleStatus.UNAVAILABLE
        ]
        note = f"Could not finish: {', '.join(failed)}. Only the address was scored."
        return RiskComponent(status=ModuleStatus.COMPLETE, counted=True, blocks_low=True, score=score, evidence=evidence, note=note, **base)
    return RiskComponent(status=ModuleStatus.COMPLETE, counted=True, score=score, evidence=evidence, **base)


def language_evidence(text: ModuleResult | None) -> list[str]:
    """The phrase-list hits in the text module. The module also carries scam signs and other lines, added to be shown."""
    return [line for line in (text.evidence if text else []) if " rule" not in line and not line.startswith(("Scam warning sign", "Possible inconsistency"))]


def _host_model_for_trust(link: LinkAnalysis | None) -> float | None:
    """The host model's score where it adds to trust and nothing else, or None."""
    if link is None or link.model_score is None or link.url_model_score is not None:
        return None
    in_link_score = link.model_score >= LINK_MODEL_LINE and not link.lookalike.owned_by
    return None if in_link_score else link.model_score


def _shown_only(
    name: str, label: str, evidence: list[str], *, status: ModuleStatus = ModuleStatus.COMPLETE, note: str = _NOT_MEASURED
) -> RiskComponent:
    return RiskComponent(name=name, label=label, status=status, counted=False, blocks_low=bool(evidence), weight=0.0, evidence=evidence, note=note)


_CONTENT_MODEL_NOTE = ("Shown, not scored: measured on public datasets (reports/email_pipeline, reports/html_pipeline), not on this app's "
                       "own submissions. A flag holds the result above Low for a person to review; it doesn't raise the level.")


_EMAIL_MODEL_NOTE = ("Shown as a note only. Trained on American and European email, it hasn't seen Indian bank, UPI, job or shopping "
                     "mail and often reads it as phishing, so it doesn't hold the result.")


def _content_model(name: str, label: str, reading: Any) -> RiskComponent:
    """The email or website HTML model, shown beside the scored checks. Only a Moderate or High reading is evidence."""
    if reading.status != "complete":
        return RiskComponent(name=name, label=label, status=ModuleStatus.UNAVAILABLE if reading.status == "unavailable" else ModuleStatus.NOT_APPLICABLE,
                             counted=False, weight=0.0, evidence=[], note=reading.reason or "Not run.")
    evidence = []
    if reading.level in ("high", "moderate"):
        evidence.append(f"The {label.lower()} ({reading.model_version}) read this as {reading.prediction}: {round(100 * (reading.risk_score or 0))} out of 100.")
        evidence += list(reading.indicators[:3])
    if name == "email_model":
        # Shown, never held (29 November 2026): it learned from American and European mail only (Enron, SpamAssassin,
        # Nazario) and reads genuine Indian mail as phishing. An HDFC e-statement and an Internshala digest both read High.
        # The sender check, the wording checks and the contextual AI judge emails; this reading is a note beside them.
        return RiskComponent(name=name, label=label, status=ModuleStatus.COMPLETE, counted=False, blocks_low=False, weight=0.0,
                             evidence=evidence, note=_EMAIL_MODEL_NOTE)
    return _shown_only(name, label, evidence, note=_CONTENT_MODEL_NOTE)


_VERIFIED_WORDING = 0.05


def _sender(check: Any) -> RiskComponent:
    """Who sent an email (sender_check.py). A forged or imitated official sender is a strong sign by itself."""
    base = {"name": "sender", "label": "Email sender", "weight": 1.0, "results_file": None}
    if check.status in ("spoofed", "impersonation"):
        return RiskComponent(status=ModuleStatus.COMPLETE, counted=True, score=_STRONG, evidence=[check.why], **base)
    if check.status == "verified":
        return RiskComponent(status=ModuleStatus.COMPLETE, counted=True, score=0.0, evidence=[check.why],
                             note="Confirmed from the receiving mail server's records. A strong warning sign in the email still counts.", **base)
    if check.status == "unconfirmed":
        return _shown_only("sender", "Email sender", [check.why], note="An official address that couldn't be confirmed is held above Low.")
    return _shown_only("sender", "Email sender", [], note=check.why)


def _trust_verified_sender(components: list[RiskComponent], scam: ScamAnalysis | None) -> list[RiskComponent]:
    """A confirmed official sender: its ordinary wording isn't held against it.

    Genuine bank and government mail says "account", "KYC" and "update" as often as scams do, so with the sender
    confirmed the wording model alone counts for almost nothing. A strong warning sign (an OTP, PIN or password asked
    for) still counts in full: an official account can be broken into, and none of them ask for those.
    """
    strong = bool(scam and any(sign.strength == "strong" for sign in scam.signs))
    out = []
    for item in components:
        if item.name == "scam" and item.counted and not strong and (item.score or 0.0) > _VERIFIED_WORDING:
            note = (f"The wording scored {(item.score or 0.0) * 100:.0f} out of 100, but the sender is confirmed and no strong warning sign "
                    f"was found, so it counts as {_VERIFIED_WORDING * 100:.0f}. {item.note or ''}").strip()
            item = item.model_copy(update={"score": _VERIFIED_WORDING, "blocks_low": False, "note": note})
        elif item.name == "email_model" and item.blocks_low and not strong:
            item = item.model_copy(update={"blocks_low": False, "note": f"{item.note or ''} Not held, as the sender is confirmed.".strip()})
        out.append(item)
    return out


_LINK_AI_NOTE = ("Shown, not scored: a language model's reading of the opened page, not yet measured on labelled pages "
                 "(src/url_detection/training/measure_link_ai.py). A confident warning holds the result above Low for a person to review.")


def _link_ai(reading: Any) -> RiskComponent:
    """The AI's reading of an opened link (link_ai.py), beside the scored checks. Only a checked, confident warning is evidence."""
    if reading.status != "complete":
        return RiskComponent(name="link_ai", label="AI reading of the page", status=ModuleStatus.UNAVAILABLE, counted=False, weight=0.0,
                             evidence=[], note=reading.reason or "Not run.")
    evidence = []
    if reading.holds_low:
        brand = f" imitating {reading.impersonated_brand}" if reading.impersonated_brand else ""
        evidence.append(f"The AI ({reading.model}) read the page as {reading.verdict}{brand}, {round(100 * (reading.confidence or 0))}% confident.")
        evidence += list(reading.reasons[:2])
    return _shown_only("link_ai", "AI reading of the page", evidence, note=reading.note or _LINK_AI_NOTE)


def _link_trust(link: LinkAnalysis | None, url: ModuleResult | None) -> tuple[int, str] | None:
    """Positive evidence about a clean link, which is the one way to score above 50. Never proof."""
    if link is None or any(item.strength != "context" for item in link.signs) or link.live_failed or (url and url.score):
        return None
    if link.model_score is not None and link.model_score >= LINK_MODEL_LINE:
        return None
    if link.url_model_counts or link.host_kind in _OTHERS_CONTENT or (link.url_classifier is not None and link.url_classifier.counted):
        return None
    threats = link.threat_lists
    clean = threats.status is ModuleStatus.COMPLETE and not threats.listed
    age = link.domain.age_days
    if link.lookalike.owned_by:
        return 90, f"This domain belongs to {link.lookalike.owned_by}, and no warning sign was found."
    if clean and age is not None and age >= _ESTABLISHED_DAYS:
        return 85, f"The domain is {age // 365} years old, isn't on the threat feeds, and showed no warning sign."
    if clean and age is not None and age >= _YEAR_DAYS:
        return 70, f"The domain is {age // 365} year(s) old, isn't on the threat feeds, and showed no warning sign."
    if clean:
        return 60, "It isn't on the threat feeds and showed no warning sign. Tick the search box to also check the domain's age."
    return None


def build_unified_risk(
    *,
    text: ModuleResult | None,
    url: ModuleResult | None,
    claims: list | None,
    claim_analysis: ClaimAnalysis | None,
    scam_analysis: ScamAnalysis | None,
    link_analysis: LinkAnalysis | None,
    email_analysis: Any = None,
    page_analysis: Any = None,
    sender_check: Any = None,
    link_ai: Any = None,
) -> UnifiedRisk:
    weights = load_weights()
    # Real model scores set the final figure, so it isn't only a table of fixed points. The host model counts here only where
    # nothing else carries it: the URL model replaces it in the link score, and above its line it is in the link score
    # already. Until 26 November 2026 it lowered trust in both cases as well, so one link counted twice.
    model_scores = {
        "link": _host_model_for_trust(link_analysis),
    }
    factor = 1.0
    for name, value in model_scores.items():
        if value is not None:
            factor *= 1 - _MODEL_WEIGHTS[name] * value
    used = ", ".join(f"{name} {value * 100:.2f} out of 100" for name, value in model_scores.items() if value is not None)
    how = f" Adjusted by model scores: {used}." if used else ""
    language = language_evidence(text)
    refuted = [record.text for record in claims or [] if getattr(record.verdict, "value", None) == "contradicted"]
    conflicts = [item.explanation for item in (claim_analysis.inconsistencies if claim_analysis else []) if item.severity == "conflict"]
    components = [
        _scam(scam_analysis, weights),
        _link(link_analysis, url, weights),
        _shown_only("language", "Language rules", language),
        _shown_only("claims", "Claims contradicted by sources", refuted),
        _shown_only("inconsistency", "Inconsistent statements", conflicts),
    ]
    for name, label, reading in (("email_model", "Email model", email_analysis), ("page_model", "Website HTML model", page_analysis)):
        if reading is not None:
            components.append(_content_model(name, label, reading))
    if link_ai is not None:
        components.append(_link_ai(link_ai))
    if sender_check is not None:
        components.append(_sender(sender_check))
    verified = sender_check is not None and sender_check.status == "verified"
    if verified:
        components = _trust_verified_sender(components, scam_analysis)
    counted = [item for item in components if item.counted]
    if not counted:
        return UnifiedRisk(
            level=RiskLevel.INCONCLUSIVE,
            trust_score=round(NEUTRAL_TRUST * factor, 2) if used else None,
            components=components,
            weights=weights,
            trust_note=f"Starts from a neutral 50.{how}" if used else "No trust score, because nothing measured reached a result.",
            reason="No measured check reached a result.",
        )
    score = _combine([item.weight * (item.score or 0.0) for item in counted])
    level = _level(score)
    # A zero deployment weight must never turn evidence into a "Low" result. We
    # support weights of zero so an operator can remove a component from the
    # numeric fusion while evaluating it, but silently treating a component that
    # found Moderate-or-higher evidence as safe would be a fail-open policy.
    # Keep the numeric score configurable and require review instead.
    holding = [
        item.label
        for item in components
        if item.blocks_low or (item.counted and item.weight == 0 and (item.score or 0.0) >= _WEAK)
    ]
    reason = None
    if level is RiskLevel.LOW and holding:
        level = RiskLevel.INCONCLUSIVE
        reason = f"The measured checks stayed low, but this needs a person's review: {', '.join(holding)}."
    # Rule checks give only a few fixed scores, so they keep the level's cap.
    exact = 1.0
    for item in counted:
        exact *= 1 - item.weight * (item.score or 0.0)
    trust = round(min(_TRUST_CAPS.get(level, NEUTRAL_TRUST), 100 * exact), 2)
    positive = _link_trust(link_analysis, url) if level is RiskLevel.LOW else None
    if verified and level is RiskLevel.LOW:
        positive = (95, sender_check.why if sender_check is not None else "")
    if positive:
        return UnifiedRisk(
            level=level,
            score=score,
            trust_score=round(positive[0] * factor, 2),
            trust_note=f"{positive[1]}{how} This is a signal, not a guarantee.",
            components=components,
            weights=weights,
        )
    return UnifiedRisk(
        level=level,
        score=score,
        trust_score=round(trust * factor, 2),
        trust_note=f"At most 50, because no check here can show that content is genuine.{how}",
        components=components,
        weights=weights,
        reason=reason,
    )


def component_levels(risk: UnifiedRisk) -> dict[str, RiskLevel]:
    """The level each scored component reached alone, by the name a person reads. Components that aren't scored are left out."""
    return {f"the {item.label[0].lower()}{item.label[1:]}": _level(item.weight * item.score) for item in risk.components if item.counted and item.score is not None}


def scoring_note(scam: ScamAnalysis | None, link: LinkAnalysis | None) -> str | None:
    """What produced the scores, in one line: a trained model, fixed rules, or both. None when neither ran."""
    parts = []
    if scam is not None:
        if scam.score_basis in (None, POINTS):
            parts.append("The message was scored by fixed rules only, as the scam-message model didn't run")
        else:
            parts.append("The message score combines a trained model with fixed rules")
    if link is not None:
        parts.append("the link score combines a URL model with fixed rules" if link.url_model_score is not None else "the link was scored by fixed rules only")
    if not parts:
        return None
    joined = "; ".join(parts)
    return f"{joined[0].upper()}{joined[1:]}. These scores rank risk. They aren't the chance that something is a scam."


def summary_for(risk: UnifiedRisk) -> str:
    if risk.level is RiskLevel.INCONCLUSIVE:
        return f"Inconclusive. {risk.reason} This is a triage signal, not a factual verdict."
    return f"Measured signals suggest {risk.level.value} risk. This is a triage signal, not a factual verdict."
