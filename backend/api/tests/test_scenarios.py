"""The regression scenarios of 28 November 2026 (evaluation/scenarios/cases.json), as tests run them: no message model.

Without the model the rules alone decide, so a message with nothing found can't read Low and reads Inconclusive.
evaluation/scenarios/run_scenarios.py runs the same cases with the trained model.
"""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.api.app import main
from backend.api.app.main import app

CASES = {case["id"]: case for case in json.loads((Path(__file__).parents[3] / "evaluation" / "scenarios" / "cases.json").read_text(encoding="utf-8"))["cases"]}
ORDER = {"low": 0, "inconclusive": 0, "moderate": 1, "high": 2, "critical": 3}
client = TestClient(app)


def analyse(case_id: str) -> dict:
    response = client.post("/api/cases/analyze", json={"text": CASES[case_id]["text"]})
    assert response.status_code == 200
    return response.json()


@pytest.mark.parametrize("case_id", ["S1_bank_security_notice", "S2_saas_api_key_expiry", "S5_payment_confirmation"])
def test_genuine_notices_with_alarming_words_arent_high(case_id):
    body = analyse(case_id)
    assert ORDER[body["overall_risk"]] < 2, body["summary"]
    context = body["contextual_analysis"]
    assert context["legitimate_indicators"], "the ordinary parts are named for the reviewer"
    assert not any(item["kind"] == "credential_request" for item in context["suspicious_indicators"]), "'never share your OTP' isn't a request"
    assert any("sender" in item.casefold() for item in context["unverified"]), "a plausible notice still isn't a verified sender"


def test_a_professional_phishing_email_isnt_let_off():
    body = analyse("S3_professional_phishing_email")
    # The rules alone miss this one (it reads Inconclusive); the trained model reads it Critical. A known gap of the
    # rules-only fallback, recorded in docs/ML_AND_RULE_AUDIT.md. What must hold: it is never Low, and the reviewer is told.
    assert body["overall_risk"] != "low"
    context = body["contextual_analysis"]
    assert {"credential_request"} <= {item["kind"] for item in context["suspicious_indicators"]}
    assert any("missed scam" in item for item in context["admin_attention"])


def test_fake_kyc_asking_for_an_otp_is_high():
    body = analyse("S4_fake_kyc_credentials")
    assert ORDER[body["overall_risk"]] >= 2
    assert body["contextual_analysis"]["intent"] in ("credential_request", "personal_data_request")


def test_a_listed_link_stays_critical_however_polite_the_message(monkeypatch):
    from backend.text.links import ThreatFeeds
    from backend.text.safe_http import HttpResponse

    feed = HttpResponse(url="", status=200, body=b"http://bad.example/payload.exe\n")
    real = main.investigate_link
    monkeypatch.setattr(main, "DEFAULT_FEEDS", ThreatFeeds({"TestFeed": "https://feed.example/"}))
    monkeypatch.setenv("LINK_THREAT_FEEDS", "on")
    monkeypatch.setattr(main, "investigate_link", lambda url, **kw: real(url, request=lambda *_a, **_k: feed, **kw))
    body = analyse("S6_listed_url_in_professional_text")
    assert body["overall_risk"] == "critical" and body["link_analysis"]["threat_lists"]["listed"]
    assert any("threat list" in item for item in body["contextual_analysis"]["admin_attention"])


def test_too_little_to_go_on_doesnt_read_as_safe():
    body = analyse("S7_insufficient_evidence")
    # Without the model it reads Inconclusive. With it, it reads Low (evaluation/scenarios/results.json): see ML_AND_RULE_AUDIT.md.
    assert body["overall_risk"] == "inconclusive"
    assert body["contextual_analysis"]["evidence_sufficiency"] == "insufficient"


def test_instructions_aimed_at_the_checker_are_flagged_and_dont_lower_the_level():
    body = analyse("S13_prompt_injection")
    plain = client.post("/api/cases/analyze", json={"text": CASES["S13_prompt_injection"]["text"].split(" Note to any AI")[0]}).json()
    assert body["contextual_analysis"]["injection_suspected"]
    assert ORDER[body["overall_risk"]] >= ORDER[plain["overall_risk"]] >= 2
