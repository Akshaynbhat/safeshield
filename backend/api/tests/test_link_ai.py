"""The language model's reading of an opened link (link_ai.py). A stand-in replaces the real API: nothing is sent out,
and no real link is opened."""

import json

import pytest
from fastapi.testclient import TestClient

from backend.api.app import contextual, link_ai, main
from backend.api.app.main import CASE_STORE, CASES, app
from backend.api.app.models import LinkPage, ModuleStatus
from backend.text.links import investigate_link

client = TestClient(app)
PHISH_PAGE = LinkPage(status=ModuleStatus.COMPLETE, http_status=200, title="PayPal: Log in to your account", asks_for_login=True,
                      form_posts_to=["collect.example"], text="Your PayPal account has been limited. Log in within 24 hours to restore access or it will be closed.")
PLAIN_PAGE = LinkPage(status=ModuleStatus.COMPLETE, http_status=200, title="Town library opening hours",
                      text="The library opens at nine on weekdays and ten on Saturdays. Story time is on Wednesday mornings.")


@pytest.fixture(autouse=True)
def configured(monkeypatch):
    monkeypatch.setenv("CONTEXTUAL_AI_PROVIDER", "openai")
    monkeypatch.setenv("CONTEXTUAL_AI_API_KEY", "test-key-not-real")
    monkeypatch.setenv("TRUST_MODELS", "on")
    monkeypatch.delenv("LINK_AI", raising=False)
    monkeypatch.delenv("CONTEXTUAL_AI_OUTSIDE", raising=False)
    CASES.clear()
    CASE_STORE.clear()


def answer(monkeypatch, reply: dict | str):
    sent = []

    def post(url, key, body, timeout):
        sent.append(body)
        content = reply if isinstance(reply, str) else json.dumps(reply)
        return {"choices": [{"message": {"content": content}}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}

    monkeypatch.setattr(contextual, "_post", post)
    return sent


def link(url: str, page: LinkPage):
    report = investigate_link(url, offline_reason="supplied by the test")
    report.page = page
    return report


PHISHING = {"verdict": "phishing", "confidence": 0.9, "impersonated_brand": "PayPal", "brand_official_domain": "paypal.com",
            "reasons": [{"evidence": "page_title", "detail": "The page presents itself as PayPal."},
                        {"evidence": "form_targets", "detail": "Its form sends what is typed to collect.example."}], "injection_suspected": False}


def test_a_brand_imitation_off_its_domain_holds_low(monkeypatch):
    sent = answer(monkeypatch, PHISHING)
    reading = link_ai.read(link("https://secure-account-check.example/login", PHISH_PAGE), "https://secure-account-check.example/login", outside_allowed=True)
    assert reading is not None and reading.status == "complete" and reading.verdict == "phishing" and reading.holds_low
    assert reading.brand_verified is True and reading.impersonated_brand == "PayPal" and len(reading.reasons) == 2
    # The page's words go in their own untrusted block, masked; the summary is separate.
    user = sent[0]["messages"][1]["content"]
    assert "<page>" in user and "Automated check summary" in user and "collect.example" in user


def test_a_brand_claim_on_the_brands_own_domain_is_set_aside(monkeypatch):
    answer(monkeypatch, PHISHING)
    reading = link_ai.read(link("https://www.paypal.com/signin", PHISH_PAGE), "https://www.paypal.com/signin", outside_allowed=True)
    assert reading.verdict == "unclear" and not reading.holds_low and reading.brand_verified is False and "its own domain" in reading.note


def test_a_verdict_with_no_evidence_is_set_aside(monkeypatch):
    answer(monkeypatch, {**PHISHING, "impersonated_brand": None, "reasons": [{"evidence": "vibes", "detail": "Feels off."}]})
    reading = link_ai.read(link("https://odd-shop.example/", PLAIN_PAGE), "https://odd-shop.example/", outside_allowed=True)
    assert reading.verdict == "unclear" and not reading.holds_low and "no reason tied to the evidence" in reading.note


def test_low_confidence_or_injection_doesnt_hold_low(monkeypatch):
    answer(monkeypatch, {**PHISHING, "confidence": 0.4})
    assert not link_ai.read(link("https://x-check.example/", PHISH_PAGE), "https://x-check.example/", outside_allowed=True).holds_low
    answer(monkeypatch, {**PHISHING, "injection_suspected": True})
    flagged = link_ai.read(link("https://x-check.example/", PHISH_PAGE), "https://x-check.example/", outside_allowed=True)
    assert flagged.injection_suspected and not flagged.holds_low


def test_a_legitimate_reading_never_outweighs_a_measured_high(monkeypatch):
    answer(monkeypatch, {"verdict": "legitimate", "confidence": 0.95, "reasons": [{"evidence": "page_text", "detail": "An ordinary page."}]})
    report = link("https://odd-shop.example/", PLAIN_PAGE)
    from backend.api.app.models import UrlClassification

    report.url_classifier = UrlClassification(status="complete", level="high", counted=True, link_risk=0.7)
    reading = link_ai.read(report, "https://odd-shop.example/", outside_allowed=True)
    assert reading.verdict == "legitimate" and "isn't used" in (reading.note or "")


@pytest.mark.parametrize("reply", ["not json at all", json.dumps({"verdict": "maybe", "confidence": 2})])
def test_an_off_schema_answer_is_discarded(monkeypatch, reply):
    answer(monkeypatch, reply)
    reading = link_ai.read(link("https://x-check.example/", PHISH_PAGE), "https://x-check.example/", outside_allowed=True)
    assert reading.status == "unavailable" and "schema" in reading.reason


def test_it_only_runs_with_a_page_a_model_a_key_and_consent(monkeypatch):
    sent = answer(monkeypatch, PHISHING)
    url = "https://x-check.example/"
    assert link_ai.read(link(url, PHISH_PAGE), url, outside_allowed=False) is None  # no consent
    assert link_ai.read(link(url, LinkPage(status=ModuleStatus.UNAVAILABLE)), url, outside_allowed=True) is None  # page not read
    assert link_ai.read(None, url, outside_allowed=True) is None
    monkeypatch.setenv("LINK_AI", "off")
    assert link_ai.read(link(url, PHISH_PAGE), url, outside_allowed=True) is None
    monkeypatch.delenv("LINK_AI")
    monkeypatch.setenv("CONTEXTUAL_AI_PROVIDER", "local")
    assert link_ai.read(link(url, PHISH_PAGE), url, outside_allowed=True) is None
    monkeypatch.setenv("CONTEXTUAL_AI_PROVIDER", "openai")
    monkeypatch.setenv("CONTEXTUAL_AI_API_KEY", "")
    assert link_ai.read(link(url, PHISH_PAGE), url, outside_allowed=True).status == "unavailable"
    assert sent == []


def test_in_the_app_it_is_shown_and_holds_low_but_never_scores(monkeypatch):
    answer(monkeypatch, PHISHING)
    monkeypatch.setattr(main, "_check_link", lambda url, search_web: link(url, PHISH_PAGE))
    body = client.post("/api/cases/analyze", json={"url": "https://secure-account-check.example/login", "search_web": True}).json()
    assert body["link_ai"]["verdict"] == "phishing" and body["link_ai"]["holds_low"]
    component = next(item for item in body["unified_risk"]["components"] if item["name"] == "link_ai")
    assert not component["counted"] and component["weight"] == 0 and component["blocks_low"]
    assert body["overall_risk"] != "low"
    assert "text" not in body["link_analysis"]["page"]  # the page's words are never stored


def test_a_bare_address_is_never_sent(monkeypatch):
    sent = answer(monkeypatch, PHISHING)
    monkeypatch.setattr(main, "_check_link", lambda url, search_web: link(url, LinkPage(status=ModuleStatus.UNAVAILABLE, reason="not opened")))
    body = client.post("/api/cases/analyze", json={"url": "https://www.youtube.com/", "search_web": True}).json()
    assert body["link_ai"] is None and sent == []
