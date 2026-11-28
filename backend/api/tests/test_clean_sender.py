"""A confirmed sender with nothing found lets a very sure AI lower Suspicious to Low (29 November 2026)."""

from backend.api.app import decision
from backend.api.app.models import (
    ContextualAnalysis,
    ContextualFinding,
    FinalAssessment,
    ModuleStatus,
    RiskComponent,
    RiskLevel,
    SenderCheck,
    UnifiedRisk,
)


def _final(level=RiskLevel.MODERATE):
    return FinalAssessment(classification=decision.classify(level), risk_level=level, risk_score=0.55, fusion_level=level, explanation="x")


def _reading(confidence=0.95, suspicious=()):
    return ContextualAnalysis(status=ModuleStatus.COMPLETE, provider="openai", model="m", is_language_model=True, verdict="likely_safe",
                              verdict_confidence=confidence, verdict_reason="An internship listing.", intent="marketing",
                              suspicious_indicators=[ContextualFinding(kind=kind, detail=kind) for kind in suspicious])


def _sender(authenticated=True, status="ordinary"):
    return SenderCheck(status=status, domain="jobs-board.example", address="news@jobs-board.example", authenticated=authenticated)


def _unified(*components):
    scam = RiskComponent(name="scam", label="Scam message checks", status=ModuleStatus.COMPLETE, counted=True, score=0.55, weight=1.0)
    return UnifiedRisk(level=RiskLevel.MODERATE, score=0.55, components=[scam, *components], trust_note="")


def test_confirmed_sender_and_nothing_found_lowers_suspicious_to_low() -> None:
    clean = decision.clean_sender(_sender(), None, None, _unified())
    assert clean
    lowered = decision.apply_model_verdict(_final(), _reading(), None, clean=clean)
    assert lowered.risk_level is RiskLevel.LOW and lowered.steps[-1].changed_level


def test_it_needs_the_sender_confirmed_by_the_mail_server() -> None:
    assert decision.clean_sender(_sender(authenticated=False), None, None, _unified()) is None


def test_a_fake_sender_never_counts() -> None:
    assert decision.clean_sender(_sender(status="impersonation"), None, None, _unified()) is None


def test_another_check_that_found_something_stops_it() -> None:
    sender = RiskComponent(name="sender", label="Email sender", status=ModuleStatus.COMPLETE, counted=True, score=0.7, weight=1.0)
    assert decision.clean_sender(_sender(), None, None, _unified(sender)) is None


def test_it_needs_ninety_percent_and_nothing_asked() -> None:
    clean = decision.clean_sender(_sender(), None, None, _unified())
    assert decision.apply_model_verdict(_final(), _reading(0.85), None, clean=clean).risk_level is RiskLevel.MODERATE
    asked = _reading(suspicious=("payment_request",))
    assert decision.apply_model_verdict(_final(), asked, None, clean=clean).risk_level is RiskLevel.MODERATE


def test_it_never_lowers_high() -> None:
    clean = decision.clean_sender(_sender(), None, None, _unified())
    assert decision.apply_model_verdict(_final(RiskLevel.HIGH), _reading(0.99), None, clean=clean).risk_level is RiskLevel.HIGH


def test_mild_observations_the_model_weighed_do_not_stop_it() -> None:
    clean = decision.clean_sender(_sender(), None, None, _unified())
    eager = _reading(suspicious=("high_stipend_claims", "urgency_language"))
    assert decision.apply_model_verdict(_final(), eager, None, clean=clean).risk_level is RiskLevel.LOW


def test_the_steps_say_what_held_a_confirmed_sender_back() -> None:
    clean = decision.clean_sender(_sender(), None, None, _unified())
    kept = decision.apply_model_verdict(_final(), _reading(0.85), None, clean=clean)
    assert "confirmed sender didn't count" in kept.steps[-1].outcome
