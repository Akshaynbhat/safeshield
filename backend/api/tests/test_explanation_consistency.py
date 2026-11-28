"""Every part of a report describes the checks that set the level, and they don't contradict each other.

Until 26 November 2026 the uncertainty notes and the explanation tab were built from the phrase list and address rules
that came before the scam-message model. A Critical scam could be told its "text check" said Low, scored 0.00.
"""

import pytest
from fastapi.testclient import TestClient

from backend.api.app.main import app
from backend.api.app.risk import LINK_RESULTS, SCAM_RESULTS, _link, load_weights
from backend.api.app.scam_records import APP_RESULTS
from backend.text import scam_classifier
from backend.text.analysis import analyze_url
from backend.text.links import investigate_link
from backend.text.scam_model import PhishingOutcome

client = TestClient(app)
BANK_SCAM = "Dear SBI user your YONO account will be blocked today. Update PAN at http://sbi-yono-pan.xyz/login"
OTP_SCAM = "Sir I am from bank, please tell me the OTP you just received to stop the block."
HARMLESS = "A community meeting is on Friday."


@pytest.fixture
def model(monkeypatch):
    """The fine-tuned model, giving a set score. Its weights aren't loaded in tests."""

    def use(score: float) -> None:
        monkeypatch.setattr(scam_classifier, "classify", lambda text: PhishingOutcome("complete", score=score))
        monkeypatch.setattr(scam_classifier, "active_model", lambda: ("finetuned", None))
        monkeypatch.setattr(scam_classifier, "active_model_label", lambda: "test fine-tune")
        monkeypatch.setattr(scam_classifier, "influences", lambda text: [])

    return use


def analyse(**body):
    response = client.post("/api/cases/analyze", json=body)
    assert response.status_code == 200, response.text
    return response.json()


def explanation(case):
    return client.get(f"/api/cases/{case['case_id']}/explanation").json()


def test_a_flagged_scam_is_never_told_its_message_check_said_low(model):
    model(0.999)
    case = analyse(text=BANK_SCAM)
    assert case["overall_risk"] == "critical"
    joined = " ".join(case["uncertainties"])
    assert "the text check" not in joined
    assert "found low" not in joined


def test_disagreement_names_the_components_that_set_the_level(model):
    model(0.01)
    case = analyse(text=HARMLESS, url="http://secure-paypal.com.account-verify.example/login")
    note = next(line for line in case["uncertainties"] if "checks disagree" in line)
    assert "the scam message checks found low" in note
    assert "the link checks found" in note
    assert "at least as high as the stronger one" in note


def test_uncertainties_say_what_produced_the_scores(model):
    rules = analyse(text=OTP_SCAM)
    assert rules["uncertainties"][0].startswith("The message was scored by fixed rules only")
    model(0.96)
    scored = analyse(text=OTP_SCAM)
    assert scored["uncertainties"][0].startswith("The message score combines a trained model with fixed rules")
    for case in (rules, scored):
        assert not any("deterministic heuristics" in line for line in case["uncertainties"])


def test_explanation_leads_with_the_scam_check_that_decided(model):
    model(0.96)
    case = analyse(text=OTP_SCAM)
    assert case["overall_risk"] == "critical"
    body = explanation(case)
    first = body["checks"][0]
    assert first["check_id"] == "text.scam"
    assert f"Scored {case['scam_analysis']['scam_score'] * 100:.1f} out of 100, from the fine-tuned model" in first["result"]
    assert first["benchmark"]["results_file"] == APP_RESULTS
    assert "real Indian messages" in first["benchmark"]["summary"]
    phrase = next(check for check in body["checks"] if check["check_id"] == "text.rules")
    assert "score 0.00" not in phrase["result"]
    assert "not scored" in phrase["result"]
    assert any(line.startswith("Scam message checks counted") for line in body["supports"])
    assert body["refutes"] == []


def test_found_nothing_lists_scored_checks_only(model):
    model(0.01)
    body = explanation(analyse(text="Hi bro, dinner at 8 tonight? Bring the charger."))
    assert body["refutes"] and all(line.startswith("Scam message checks found nothing") for line in body["refutes"])


def test_rules_only_scoring_is_named_and_cites_no_real_measurement():
    case = analyse(text=OTP_SCAM)
    check = explanation(case)["checks"][0]
    assert "from the rules alone" in check["result"]
    assert "hand-written" in check["benchmark"]["summary"]
    component = next(item for item in case["unified_risk"]["components"] if item["name"] == "scam")
    assert component["results_file"] is None
    assert case["scam_analysis"]["model_results_file"] is None


def test_components_cite_the_measurement_of_how_they_now_work(model):
    model(0.96)
    case = analyse(text=OTP_SCAM)
    component = next(item for item in case["unified_risk"]["components"] if item["name"] == "scam")
    assert component["results_file"] == SCAM_RESULTS == APP_RESULTS
    assert case["scam_analysis"]["model_results_file"] == APP_RESULTS
    # Address read by the URL model, as the app does when trust models are on.
    from backend.api.app.address import score_address

    url = "http://sbi-yono-pan.xyz/login"
    analysis = investigate_link(url, offline_reason="test")
    score_address(analysis, url)
    assert _link(analysis, analyze_url(url), load_weights()).results_file == LINK_RESULTS
    assert LINK_RESULTS.endswith("url_real_eval.json")
    # Without the URL model, no results file describes the score.
    bare = investigate_link(url, offline_reason="test")
    assert _link(bare, analyze_url(url), load_weights()).results_file is None


def test_report_arithmetic_follows_the_combining_rule(model):
    # Two Moderate checks: adding them reaches Critical, but without one sure check or two Highs the score stays below it.
    model(0.5)
    case = analyse(text="Please check the details of the account update.", url="http://sbi-yono-pan.xyz/login")
    scores = {item["name"]: item["score"] for item in case["unified_risk"]["components"] if item["counted"]}
    assert all(0.3 <= value < 0.6 for value in scores.values()) and len(scores) == 2
    assert 1 - (1 - scores["scam"]) * (1 - scores["link"]) >= 0.8
    stored = case["unified_risk"]["score"]
    assert stored == 0.79
    text = str(client.get(f"/api/cases/{case['case_id']}/report").json())
    assert f"Arithmetic: {stored:.3f} by the formula above. Stored score: {stored}" in text
    assert "unexplained" not in text
    assert "_combine" in text
