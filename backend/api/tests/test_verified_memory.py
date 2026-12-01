"""Administrator-verified feedback taking effect on the next check, and the contextual AI learning from verified examples
(verified_memory.py, decision.apply_verified and apply_model_verdict, contextual.openai_analysis). No real model or API runs."""

import json
import sqlite3
import urllib.error
from uuid import uuid4

import pytest

from backend.api.app import contextual, decision, verified_memory
from backend.api.app.contextual import Example, Signals
from backend.api.app.main import CASE_STORE
from backend.api.app.models import (
    Classification,
    ContextualAnalysis,
    ContextualExample,
    FinalAssessment,
    ModuleStatus,
    RiskLevel,
    UnifiedRisk,
)
from backend.api.tests.test_review import SCAM, account, decide, fresh, give, submit  # noqa: F401 - fresh is a fixture

# --- End to end: user feedback, administrator approval, the next check ------------------------------------------------


def _verify(text, classification="likely_safe", action="approve"):
    user, admin = account(), account(admin=True)
    case = submit(user, text=text)
    feedback_id = give(user, case["case_id"], verdict="incorrect", suggested_classification=classification,
                       explanation="My bank sent it.").json()["feedback"]["id"]
    assert decide(admin, feedback_id, action=action, explanation="Checked with the bank.").status_code == 200
    return user, case


def _steps(result):
    return [step["stage"] for step in result["final_assessment"]["steps"]]


def test_an_approved_correction_decides_the_next_check_of_the_same_message():
    user, before = _verify(SCAM)
    after = submit(user, text=SCAM)
    assert before["classification"] != "likely_safe"
    assert after["classification"] == "likely_safe" and after["overall_risk"] == "low"
    assert after["final_assessment"]["risk_score"] == decision.VERIFIED_SCORE[RiskLevel.LOW]
    assert "Verified memory" in _steps(after)
    # The AI's own measured score is kept beside it, and the first case is unchanged.
    assert after["unified_risk"]["score"] == before["unified_risk"]["score"]
    assert user.get(f"/api/cases/{before['case_id']}").json()["classification"] == before["classification"]


def test_the_same_message_with_another_number_matches_but_isnt_lowered():
    """Since 1 December 2026 (security assessment C1): a near match ignores phone numbers and links, so it may no longer
    lower a message that has its own. Until then a verified message sent again with a scammer's number read Safe."""
    user, _ = _verify(SCAM.replace("today", "today, call 9876501234"))
    again = submit(user, text=SCAM.replace("today", "today, call 9123409876"))
    assert again["classification"] != "likely_safe"
    step = next(item for item in again["final_assessment"]["steps"] if item["stage"] == "Verified memory")
    assert "near-identical" in step["outcome"] and "isn't used to lower the level" in step["outcome"]
    assert submit(user, text=SCAM.replace("today", "today, call 9876501234"))["classification"] == "likely_safe", "the exact message still is"


def test_rejected_feedback_changes_nothing():
    user, before = _verify(SCAM, action="reject")
    after = submit(user, text=SCAM)
    assert after["classification"] == before["classification"] and "Verified memory" not in _steps(after)


def test_a_users_mark_alone_changes_nothing():
    user = account()
    case = submit(user, text=SCAM)
    give(user, case["case_id"], verdict="incorrect", suggested_classification="likely_safe", explanation="Mine.")
    assert submit(user, text=SCAM)["classification"] == case["classification"]


# --- The memory itself ---------------------------------------------------------------------------------------------


def _row(connection, text, risk, state="reviewed", digest=None):
    connection.execute(
        "INSERT INTO feedback (id, case_id, review_event_id, input_hash, sample_text, original_risk, final_risk, final_label, data_state, "
        "reviewer_id, review_status, evidence_json, quality_flags, created_at) "
        "VALUES (?, ?, ?, ?, ?, 'moderate', ?, 'x', ?, 'r', 'corrected', '{}', '[]', datetime('now'))",
        (str(uuid4()), str(uuid4()), str(uuid4()), digest or uuid4().hex, text, risk, state),
    )


def _columns():
    with sqlite3.connect(CASE_STORE.path) as connection:
        return {row[1] for row in connection.execute("PRAGMA table_info(feedback)")}


@pytest.fixture
def store():
    memory = verified_memory.Memory(CASE_STORE.path)
    assert {"evidence_json", "quality_flags", "data_state"} <= _columns()
    return memory


def test_only_verified_states_count_and_new_approvals_count_at_once(store):
    text = "Your electricity will be cut tonight. Call the officer at <PHONE_NUMBER> now."
    with sqlite3.connect(CASE_STORE.path) as connection:
        _row(connection, text, "high", state="rejected")
        _row(connection, text, "high", state="withdrawn")
    assert store.lookup("none", text).match is None
    with sqlite3.connect(CASE_STORE.path) as connection:
        _row(connection, text, "high", state="training_approved")
    found = store.lookup("none", text).match
    assert found is not None and found.kind == "near" and found.sample.risk is RiskLevel.HIGH


def test_disagreeing_verified_samples_are_not_applied(store):
    text = "Your parcel is held at customs. Pay the fee at <URL> today."
    with sqlite3.connect(CASE_STORE.path) as connection:
        _row(connection, text, "high")
        _row(connection, text, "low")
    found = store.lookup("none", text)
    assert found.match is None and len(found.conflict) == 2


def test_similar_ranks_the_closest_verified_samples_first(store):
    with sqlite3.connect(CASE_STORE.path) as connection:
        _row(connection, "Your KYC is pending, your account will be blocked. Update at <URL>.", "high")
        _row(connection, "Rs 500 credited to your account XX12 by UPI. Balance Rs 9,000.", "low")
    ranked = store.similar("Dear user your KYC is pending and the account will be blocked, update at <URL>")
    assert ranked and ranked[0][0].risk is RiskLevel.HIGH and ranked[0][1] > ranked[-1][1] - 1e-9


# --- The decision rules --------------------------------------------------------------------------------------------


def _final(level=RiskLevel.MODERATE, score=0.45):
    return FinalAssessment(classification=decision.classify(level), risk_level=level, risk_score=score, fusion_level=level, explanation="x")


def _reading(verdict, confidence, examples=()):
    return ContextualAnalysis(status=ModuleStatus.COMPLETE, provider="openai", model="m", is_language_model=True, verdict=verdict,
                              verdict_confidence=confidence, verdict_reason="r",
                              examples=[ContextualExample(label_level=level, similarity=score) for level, score in examples])


def test_the_model_may_raise_caution_when_confident():
    raised = decision.apply_model_verdict(_final(RiskLevel.LOW, 0.2), _reading("potentially_fraudulent", 0.9), None)
    assert raised.risk_level is RiskLevel.HIGH and raised.classification is Classification.POTENTIALLY_FRAUDULENT
    assert 0.6 <= raised.risk_score < 0.8 and raised.steps[-1].changed_level
    kept = decision.apply_model_verdict(_final(RiskLevel.LOW, 0.2), _reading("potentially_fraudulent", 0.4), None)
    assert kept.risk_level is RiskLevel.LOW


def test_the_model_lowers_only_one_step_with_close_verified_examples_that_agree():
    alone = decision.apply_model_verdict(_final(RiskLevel.HIGH, 0.7), _reading("likely_safe", 0.95), None)
    assert alone.risk_level is RiskLevel.HIGH and "no close" in alone.steps[-1].outcome
    backed = decision.apply_model_verdict(_final(RiskLevel.HIGH, 0.7), _reading("likely_safe", 0.95, [("low", 0.8)]), None)
    # Wants Low, but goes down one step only.
    assert backed.risk_level is RiskLevel.MODERATE and 0.3 <= backed.risk_score < 0.6
    unsure = decision.apply_model_verdict(_final(RiskLevel.HIGH, 0.7), _reading("likely_safe", 0.7, [("low", 0.8)]), None)
    assert unsure.risk_level is RiskLevel.HIGH


def test_critical_and_inconclusive_are_never_lowered_by_the_model():
    critical = decision.apply_model_verdict(_final(RiskLevel.CRITICAL, 0.9), _reading("likely_safe", 0.99, [("low", 0.95)]), None)
    assert critical.risk_level is RiskLevel.CRITICAL
    cautious = _final(RiskLevel.INCONCLUSIVE, 0.2).model_copy(update={"classification": Classification.INCONCLUSIVE})
    assert decision.apply_model_verdict(cautious, _reading("likely_safe", 0.99, [("low", 0.95)]), None).risk_level is RiskLevel.INCONCLUSIVE


def test_the_local_rules_never_change_the_level():
    local = ContextualAnalysis(status=ModuleStatus.COMPLETE, provider="local_rules")
    assert decision.apply_model_verdict(_final(), local, None) == _final()


# --- The OpenAI-compatible provider, with a stand-in for the API ---------------------------------------------------


def _signals():
    return Signals(None, None, UnifiedRisk(level=RiskLevel.MODERATE, score=0.45, trust_note="x"))


def _local():
    return ContextualAnalysis(status=ModuleStatus.COMPLETE, provider="local_rules")


ANSWER = {
    "verdict": "potentially_fraudulent", "confidence": 0.86, "reason": "Asks for the OTP, like the verified KYC scams.",
    "intent": "credential_request", "suspicious_indicators": [{"kind": "otp", "detail": "Asks for the OTP."}],
    "legitimate_indicators": [], "contradictions": [], "unverified": ["The sender."], "admin_attention": [],
    "evidence_sufficiency": "sufficient", "uncertainty": "low", "injection_suspected": False,
}


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setenv("CONTEXTUAL_AI_PROVIDER", "openai")
    monkeypatch.setenv("CONTEXTUAL_AI_API_KEY", "test-key-not-real")
    monkeypatch.setenv("CONTEXTUAL_AI_RETRIES", "1")
    monkeypatch.setattr(contextual.time, "sleep", lambda seconds: None)
    sent = []

    def answer(reply):
        def post(url, key, body, timeout):
            sent.append(body)
            if isinstance(reply, Exception):
                raise reply
            return {"choices": [{"message": {"content": reply}}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}
        monkeypatch.setattr(contextual, "_post", post)
        return sent
    return answer


def test_the_model_reads_verified_examples_and_its_verdict_is_kept(configured):
    sent = configured("<think>hmm</think>```json\n" + json.dumps(ANSWER) + "\n```")
    examples = [Example("Share the OTP to keep your account open.", "high", 0.81)]
    result = contextual.second_reading("Share your OTP now or your SBI account closes.", _signals(), _local(), outside_allowed=True, examples=examples)
    assert result.is_language_model and result.verdict == "potentially_fraudulent" and result.verdict_confidence == 0.86
    assert result.examples[0].label_level == "high"
    prompt = sent[0]["messages"][1]["content"]
    assert 'label="potentially_fraudulent" similarity="0.81"' in prompt and "<message>" in prompt
    assert sent[0]["model"] == contextual.DEFAULT_OPENAI_MODEL


def test_a_bad_answer_or_no_key_leaves_the_local_reading(configured, monkeypatch):
    configured("not json at all")
    bad = contextual.second_reading("Share your OTP", _signals(), _local(), outside_allowed=True)
    assert not bad.is_language_model and "schema" in (bad.reason or "")
    monkeypatch.setenv("CONTEXTUAL_AI_API_KEY", "")
    assert "No CONTEXTUAL_AI_API_KEY" in (contextual.second_reading("x", _signals(), _local(), outside_allowed=True).reason or "")


def test_an_unreachable_api_leaves_the_local_reading(configured):
    sent = configured(urllib.error.URLError("down"))
    result = contextual.second_reading("Share your OTP", _signals(), _local(), outside_allowed=True)
    assert not result.is_language_model and len(sent) == 2


def test_outside_requests_need_consent_or_the_servers_setting(configured, monkeypatch):
    configured(json.dumps(ANSWER))
    assert not contextual.second_reading("x", _signals(), _local(), outside_allowed=False).is_language_model
    monkeypatch.setenv("CONTEXTUAL_AI_OUTSIDE", "always")
    assert contextual.second_reading("x", _signals(), _local(), outside_allowed=False).is_language_model
