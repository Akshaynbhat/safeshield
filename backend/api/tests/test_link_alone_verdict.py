"""A link sent on its own isn't raised on the contextual AI's word alone unless a link check found a warning sign
(29 November 2026: www.youtube.com read Suspicious because the model judged the missing message, not the link).
No real model or API runs."""

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from backend.api.app import decision, main
from backend.api.app.main import CASE_STORE, CASES, app
from backend.api.app.models import (
    Classification,
    ContextualAnalysis,
    FinalAssessment,
    ModuleStatus,
    RiskLevel,
)

client = TestClient(app)


def _final(level=RiskLevel.LOW, score=0.1):
    return FinalAssessment(classification=decision.classify(level), risk_level=level, risk_score=score, fusion_level=level, explanation="x")


def _reading(verdict="suspicious", confidence=0.9):
    return ContextualAnalysis(status=ModuleStatus.COMPLETE, provider="openai", model="m", is_language_model=True, verdict=verdict,
                              verdict_confidence=confidence, verdict_reason="A bare link with no context is a common lure.")


def _link(*, signs=(), listed=False, url_model_counts=False, classifier_counted=False):
    return SimpleNamespace(signs=[SimpleNamespace(strength=s) for s in signs], threat_lists=SimpleNamespace(listed=listed),
                           url_model_counts=url_model_counts, url_classifier=SimpleNamespace(counted=classifier_counted))


def test_a_clean_link_sent_alone_is_not_raised_by_the_model():
    kept = decision.apply_model_verdict(_final(), _reading("suspicious", 0.95), _link(), link_alone=True)
    assert kept.risk_level is RiskLevel.LOW and kept.classification is Classification.LIKELY_SAFE
    assert "link sent on its own" in kept.steps[-1].outcome and not kept.steps[-1].changed_level
    context_only = decision.apply_model_verdict(_final(), _reading(), _link(signs=["context"]), link_alone=True)
    assert context_only.risk_level is RiskLevel.LOW


@pytest.mark.parametrize("link", [_link(signs=["weak"]), _link(signs=["strong"]), _link(listed=True), _link(url_model_counts=True), _link(classifier_counted=True)])
def test_a_link_alone_with_a_warning_sign_can_still_be_raised(link):
    raised = decision.apply_model_verdict(_final(), _reading("suspicious", 0.9), link, link_alone=True)
    assert raised.risk_level is RiskLevel.MODERATE and raised.steps[-1].changed_level


def test_a_message_can_still_be_raised_as_before():
    raised = decision.apply_model_verdict(_final(), _reading("potentially_fraudulent", 0.9), _link(), link_alone=False)
    assert raised.risk_level is RiskLevel.HIGH
    default = decision.apply_model_verdict(_final(), _reading("suspicious", 0.9), None)
    assert default.risk_level is RiskLevel.MODERATE


def test_lowering_is_unchanged_for_a_link_alone():
    alone = decision.apply_model_verdict(_final(RiskLevel.HIGH, 0.7), _reading("likely_safe", 0.95), _link(), link_alone=True)
    assert alone.risk_level is RiskLevel.HIGH and "no close" in alone.steps[-1].outcome


@pytest.fixture
def clean_store():
    CASES.clear()
    CASE_STORE.clear()


def test_youtube_sent_alone_no_longer_reads_suspicious(monkeypatch, clean_store):
    seen = []

    def fake_contextual(text, signals):
        seen.append(text)
        return _reading("suspicious", 0.9)

    monkeypatch.setattr(main, "contextual_analyse", fake_contextual)
    response = client.post("/api/cases/analyze", json={"url": "www.youtube.com"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert seen and "link was sent on its own" in seen[0]  # the AI still reads it
    assert body["classification"] != Classification.SUSPICIOUS.value and body["overall_risk"] in ("low", "inconclusive")
    assert any("link sent on its own" in step["outcome"] for step in body["final_assessment"]["steps"])


def test_a_message_with_the_same_link_is_still_raised(monkeypatch, clean_store):
    monkeypatch.setattr(main, "contextual_analyse", lambda text, signals: _reading("suspicious", 0.9))
    body = client.post("/api/cases/analyze", json={"text": "Watch this now, your account will be closed: www.youtube.com"}).json()
    assert body["overall_risk"] not in ("low", "inconclusive")
