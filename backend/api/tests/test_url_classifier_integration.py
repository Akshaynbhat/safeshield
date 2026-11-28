"""The dedicated URL classifier inside the app: counted under the app's host rules, never Critical alone, safe when absent."""

import pytest
from fastapi.testclient import TestClient

from backend.api.app.main import CASE_STORE, CASES, app
from src.url_detection import inference
from src.url_detection.inference import UrlVerdict

client = TestClient(app)
ORDINARY = "http://paypal.com.secure-login.verify-account.example/webscr?cmd=_login"


@pytest.fixture(autouse=True)
def models_on(monkeypatch):
    monkeypatch.setenv("TRUST_MODELS", "on")
    monkeypatch.delenv("URL_CLASSIFIER", raising=False)
    CASES.clear()
    CASE_STORE.clear()


def fake(monkeypatch, level="high", score=0.99, status="complete"):
    calls = []

    def classify(url, *, popular=False):
        calls.append((url, popular))
        return UrlVerdict(status, "malicious" if level == "high" else "suspicious" if level == "moderate" else "benign", score if status == "complete" else None,
                          2.0, "high", level, ["The model weighs 'secure-login' as typical of malicious addresses."], {"url_length": 60.0},
                          "test-version", ["The score reads the address only."], None if status == "complete" else "missing")

    monkeypatch.setattr(inference, "classify", classify)
    return calls


def analyse(url):
    response = client.post("/api/cases/analyze", json={"url": url})
    assert response.status_code == 200, response.text
    return response.json()


def link_component(body):
    return next(item for item in body["unified_risk"]["components"] if item["name"] == "link")


def test_a_high_verdict_on_an_ordinary_domain_raises_the_link_to_high_but_never_critical(monkeypatch):
    fake(monkeypatch)
    body = analyse(ORDINARY)
    verdict = body["link_analysis"]["url_classifier"]
    assert verdict["counted"] and 0.6 <= verdict["link_risk"] <= 0.79 and verdict["model_version"] == "test-version"  # a model alone stays below Critical
    component = link_component(body)
    assert component["score"] >= 0.6 and any("dedicated URL model" in line for line in component["evidence"])
    assert body["overall_risk"] in ("high", "critical")
    if body["overall_risk"] == "critical":
        # Critical needs evidence beyond the address (a threat list or a second High component), never the classifier alone.
        assert component["score"] >= 0.8 or sum(item["score"] >= 0.6 for item in body["unified_risk"]["components"] if item["counted"] and item["score"]) >= 2


@pytest.mark.parametrize("url", ["https://www.paypal.com/signin", "https://accounts.google.com/signin"])
def test_on_popular_domains_the_older_model_decides(monkeypatch, url):
    fake(monkeypatch)
    verdict = analyse(url)["link_analysis"]["url_classifier"]
    assert not verdict["counted"] and verdict["link_risk"] == 0 and "popular" in verdict["note"]


def test_a_page_on_a_shared_platform_is_not_flagged_for_being_there(monkeypatch):
    fake(monkeypatch)
    body = analyse("https://pytorch.github.io/vision/stable/index.html")
    assert not body["link_analysis"]["url_classifier"]["counted"]
    assert body["overall_risk"] in ("low", "inconclusive")


def test_short_links_cant_be_judged(monkeypatch):
    fake(monkeypatch)
    verdict = analyse("https://bit.ly/3xYzAbC")["link_analysis"]["url_classifier"]
    assert not verdict["counted"] and "short link" in verdict["note"]


def test_a_missing_model_is_reported_and_changes_nothing(monkeypatch):
    fake(monkeypatch, status="unavailable")
    body = analyse(ORDINARY)
    verdict = body["link_analysis"]["url_classifier"]
    assert verdict["status"] == "unavailable" and not verdict["counted"]
    assert not any("dedicated URL model" in line for line in link_component(body)["evidence"])


def test_the_classifier_can_be_turned_off(monkeypatch):
    calls = fake(monkeypatch)
    monkeypatch.setenv("URL_CLASSIFIER", "off")
    verdict = analyse(ORDINARY)["link_analysis"]["url_classifier"]
    assert verdict["status"] == "unavailable" and "turned off" in verdict["reason"] and calls == []


def test_a_low_verdict_adds_nothing(monkeypatch):
    fake(monkeypatch, level="none", score=0.05)
    verdict = analyse(ORDINARY)["link_analysis"]["url_classifier"]
    assert not verdict["counted"] and verdict["link_risk"] == 0 and "Below its lines" in verdict["note"]


def test_models_off_means_no_classifier_either(monkeypatch):
    calls = fake(monkeypatch)
    monkeypatch.setenv("TRUST_MODELS", "off")
    assert analyse(ORDINARY)["link_analysis"]["url_classifier"] is None and calls == []


def test_the_real_model_when_it_is_on_this_machine():
    model, reason = inference.classifier()
    if model is None:
        pytest.skip(reason or "no model")
    body = analyse(ORDINARY)
    verdict = body["link_analysis"]["url_classifier"]
    assert verdict["status"] == "complete" and verdict["prediction"] == "malicious" and verdict["counted"]
    assert verdict["evidence"] and verdict["features"]["subdomain_count"] >= 2 and verdict["model_version"] == model.version
    genuine = analyse("https://pytorch.github.io/vision/stable/index.html")
    assert not genuine["link_analysis"]["url_classifier"]["counted"]


# --- Two independent kinds of evidence (29 November 2026) ----------------------------------------------------------------


def test_a_lookalike_that_a_model_also_flags_reads_critical_with_a_combined_score(monkeypatch):
    fake(monkeypatch)
    body = analyse(ORDINARY)
    component = link_component(body)
    assert any(sign["strength"] == "strong" and sign["sign"].startswith("lookalike_") for sign in body["link_analysis"]["signs"])
    assert 0.88 <= component["score"] <= 0.94 and any("agree" in line for line in component["evidence"])
    assert body["overall_risk"] == "critical"


def test_a_link_only_a_model_flags_stays_high_with_a_real_figure(monkeypatch):
    fake(monkeypatch)
    body = analyse("http://kitchen-garden-supplies.example/shop/item")
    component = link_component(body)
    assert not any(sign["strength"] == "strong" for sign in body["link_analysis"]["signs"])
    assert 0.6 <= component["score"] <= 0.79 and body["overall_risk"] == "high"


def test_a_popular_domain_gets_no_agreement_bonus(monkeypatch):
    fake(monkeypatch)
    body = analyse("https://www.paypal.com/signin")
    assert link_component(body)["score"] < 0.8 and body["overall_risk"] != "critical"
