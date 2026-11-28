"""The email and website HTML models inside the app: shown with the result, holding it above Low when they flag, never
scored into it. Fake readings, so these don't depend on the weights being present."""

import pytest
from fastapi.testclient import TestClient

from backend.api.app.content_models import looks_like_email
from backend.api.app.main import CASE_STORE, CASES, app
from src.email_detection import inference as email_inference
from src.email_detection.inference import EmailVerdict
from src.html_detection import inference as html_inference
from src.html_detection.inference import PageVerdict

client = TestClient(app)
EMAIL = "From: Service <service@secure-pp.example>\nSubject: Your account is suspended\nTo: you@mail.example\n\nPlease verify your password now."
PAGE = "<html><head><title>Sign in</title></head><body><form action='https://c.example/p.php'><input type=password></form></body></html>"


@pytest.fixture(autouse=True)
def models_on(monkeypatch):
    monkeypatch.setenv("TRUST_MODELS", "on")
    CASES.clear()
    CASE_STORE.clear()


def fake(monkeypatch, level="high"):
    calls = {"email": [], "page": []}
    prediction = {"high": "phishing", "moderate": "suspicious", "none": "not_phishing"}[level]

    def email(raw):
        calls["email"].append(raw)
        return EmailVerdict("complete", prediction, 0.97 if level == "high" else 0.01, level, ["The model weighs 'verify' as typical of phishing."],
                            ["Replies go to a different domain from the sender's."], {"n_links": 0.0}, "Your account", "service@secure-pp.example", [], "email-test")

    def page(html, url=None):
        calls["page"].append((html, url))
        return PageVerdict("complete", prediction, 0.95 if level == "high" else 0.02, level, [], ["The page asks for a password."], {}, url, "Sign in", "html-test")

    monkeypatch.setattr(email_inference, "classify", email)
    monkeypatch.setattr(html_inference, "classify", page)
    return calls


def analyse(body):
    response = client.post("/api/cases/analyze", json=body)
    assert response.status_code == 200, response.text
    return response.json()


def component(body, name):
    return next(item for item in body["unified_risk"]["components"] if item["name"] == name)


def test_an_email_is_read_by_the_email_model_and_by_the_scam_checks(monkeypatch):
    calls = fake(monkeypatch)
    body = analyse({"email": EMAIL})
    assert calls["email"] == [EMAIL]
    assert body["email_analysis"]["prediction"] == "phishing" and body["email_analysis"]["model_version"] == "email-test"
    assert body["scam_analysis"] is not None  # the subject and body went through the scam-message checks too
    shown = component(body, "email_model")
    # Shown, not held, since 29 November 2026: on genuine Indian mail it reads phishing (risk._EMAIL_MODEL_NOTE).
    assert not shown["counted"] and shown["weight"] == 0 and not shown["blocks_low"] and any("email model" in line for line in shown["evidence"])
    assert body["overall_risk"] != "low"


def test_a_flag_never_raises_the_level_by_itself(monkeypatch):
    fake(monkeypatch)
    body = analyse({"html": PAGE})
    assert body["page_analysis"]["level"] == "high"
    # Nothing scored ran, so the level can't be more than Inconclusive however sure the page model is.
    assert body["overall_risk"] == "inconclusive"
    assert not component(body, "page_model")["counted"]


def test_a_quiet_reading_adds_no_evidence(monkeypatch):
    fake(monkeypatch, level="none")
    body = analyse({"email": EMAIL})
    shown = component(body, "email_model")
    assert shown["evidence"] == [] and not shown["blocks_low"]


def test_text_that_starts_with_email_headers_is_read_as_an_email(monkeypatch):
    calls = fake(monkeypatch)
    analyse({"text": EMAIL})
    assert calls["email"] == [EMAIL]
    assert looks_like_email(EMAIL) and not looks_like_email("From: me\nhello") and not looks_like_email("Your OTP is 1234, don't share it.")


def test_the_page_address_is_passed_with_the_html(monkeypatch):
    calls = fake(monkeypatch)
    body = analyse({"html": PAGE, "url": "https://secure-login.example/signin"})
    assert calls["page"][0][1] == "https://secure-login.example/signin"
    assert body["link_analysis"] is not None and body["link_analysis"]["url_classifier"] is not None  # the URL checks still run


def test_models_off_means_neither_runs(monkeypatch):
    calls = fake(monkeypatch)
    monkeypatch.setenv("TRUST_MODELS", "off")
    body = analyse({"email": EMAIL, "html": PAGE})
    assert body["email_analysis"] is None and body["page_analysis"] is None and calls == {"email": [], "page": []}


def test_a_missing_model_is_shown_as_unavailable(monkeypatch):
    monkeypatch.setattr(email_inference, "classify", lambda raw: EmailVerdict("unavailable", reason="The email model isn't on this server."))
    body = analyse({"email": EMAIL})
    shown = component(body, "email_model")
    assert body["email_analysis"]["status"] == "unavailable" and shown["status"] == "unavailable" and not shown["blocks_low"]


@pytest.mark.parametrize("request_body", [{}, {"email": "   "}, {"html": ""}, {"text": "  "}])
def test_empty_requests_are_refused(request_body):
    assert client.post("/api/cases/analyze", json=request_body).status_code == 422


def test_oversized_inputs_are_refused():
    assert client.post("/api/cases/analyze", json={"html": "a" * 2_000_001}).status_code in (413, 422)


def test_existing_requests_are_unchanged(monkeypatch):
    calls = fake(monkeypatch)
    body = analyse({"text": "The library opens at nine on weekdays."})
    assert body["email_analysis"] is None and body["page_analysis"] is None and calls == {"email": [], "page": []}
    assert {item["name"] for item in body["unified_risk"]["components"]} == {"scam", "link", "language", "claims", "inconsistency"}


def test_gmail_show_original_is_an_email_however_many_delivery_headers_come_first():
    delivery = "".join(f"Received: by relay{n}.mail.example with SMTP id x{n};\n        Sat, 28 Nov 2026 06:13:06 -0800\n" for n in range(60))
    raw = "Delivered-To: you@mail.example\n" + delivery + "ARC-Seal: i=1; a=rsa-sha256; t=1\nFrom: Bank <alerts@bank.example>\nSubject: Statement\n\nYour statement is ready."
    assert looks_like_email(raw)
    assert not looks_like_email("Note: call me\nhello there")


def test_invisible_preview_padding_is_removed_from_the_body():
    from backend.api.app.content_models import clean_body

    padded = "Hi there\n&nbsp;&zwnj;&nb\nsp;&zwnj;&nbsp;\n‌‌\nYour order shipped."
    assert clean_body(padded) == "Hi there\n\nYour order shipped."
