"""Fixes for what the stress campaign of 26 November 2026 found (evaluation/stress/REPORT.md). Each test failed before."""

import pytest
from fastapi.testclient import TestClient

from backend.api.app.main import app
from backend.text import scam_classifier
from backend.text.message import inner_link, run_together
from backend.text.normalise import for_reading
from backend.text.scam_model import PhishingOutcome

client = TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def model(monkeypatch):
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


# Crashes


@pytest.mark.parametrize("text", ["Open [https://www.sbi.co.in](http://sbi-kyc-update.xyz/login)", "Details at http://[2001:db8::1/ and http://sbi-kyc-update.xyz/login"])
def test_a_bracket_in_a_message_doesnt_fail_the_request(text):
    body = analyse(text=text)
    assert body["link_analysis"]["requested_host"] == "sbi-kyc-update.xyz"


# Disguised words


@pytest.mark.parametrize(
    ("disguised", "plain"),
    [
        ("Your ассоunt will be blосkеd", "Your account will be blocked"),
        ("Ｓｈａｒｅ ｔｈｅ ＯＴＰ", "Share the OTP"),
        ("Plea\u200bse sh\u200bare the O\u200bTP", "Please share the OTP"),
        ("𝐒𝐁𝐈 𝐚𝐜𝐜𝐨𝐮𝐧𝐭", "SBI account"),
        ("S.e.n.d y.o.u.r O.T.P", "Send your OTP"),
        ("Y o u r   a c c o u n t", "Your   account"),
        ("acc0unt ver1fy", "account verify"),
    ],
)
def test_disguises_are_undone_for_reading(disguised, plain):
    assert for_reading(disguised) == plain


@pytest.mark.parametrize(
    "text",
    ["Pay to refundhelp@ybl", "Rs 2,340.00 debited from A/c XX1234 on 24-11-26", "ನಿಮ್ಮ ಖಾತೆ ಅಪ್‌ಡೇಟ್", "привет мир", "4G B2B covid19 1-800-123"],
)
def test_ordinary_text_is_left_alone(text):
    assert for_reading(text) == text


def test_a_hidden_request_no_longer_reads_low(model):
    model(0.97)
    body = analyse(text="Plea\u200bse sh\u200bare the O\u200bTP you rec\u200beived to stop your acc\u200bount blo\u200bck.")
    assert body["overall_risk"] in ("moderate", "high", "critical")
    assert any(sign["sign"] == "credential_request" for sign in body["scam_analysis"]["signs"])


def test_a_lookalike_domain_is_still_judged_as_written(model):
    model(0.02)
    body = analyse(text="Login at https://аmazon.in/signin")
    assert body["link_analysis"]["requested_host"].startswith("xn--") or "а" in body["link_analysis"]["requested_host"]
    assert body["overall_risk"] in ("high", "critical")


# Scores that can't be trusted


def test_a_score_set_aside_reads_inconclusive_not_low(model):
    model(0.81)
    body = analyse(text="We tried to reach you about your application.")
    scam = next(item for item in body["unified_risk"]["components"] if item["name"] == "scam")
    assert scam["score"] == 0.29 and scam["blocks_low"]
    assert body["overall_risk"] == "inconclusive"


@pytest.mark.parametrize("text", ["Your payment is pending. Kindly do the needful.", "Please call me back regarding your account as soon as possible."])
def test_vague_wording_alone_stays_moderate(model, text):
    model(0.97)
    body = analyse(text=text)
    assert body["overall_risk"] == "moderate"
    assert not body["scam_analysis"]["has_specifics"]


def test_wording_with_something_to_act_on_can_still_read_high(model):
    model(0.97)
    body = analyse(text="Your payment is pending. Pay Rs 500 today to keep the service.")
    assert body["scam_analysis"]["has_specifics"] and body["overall_risk"] in ("high", "critical")


# Links


@pytest.mark.parametrize(
    ("wrapped", "inner"),
    [
        ("https://www.google.com/url?q=http://sbi-kyc-update.xyz/login", "http://sbi-kyc-update.xyz/login"),
        ("https://l.facebook.com/l.php?u=https%3A%2F%2Fhdfc-kyc.top%2Flogin", "https://hdfc-kyc.top/login"),
        ("https://example.com/redirect?to=https://paypa1.com/signin", "https://paypa1.com/signin"),
    ],
)
def test_a_forwarding_address_is_judged_by_the_riskier_of_the_two(monkeypatch, wrapped, inner):
    # The URL model ranks the two addresses, as it does whenever the app runs with its models.
    monkeypatch.setenv("TRUST_MODELS", "on")
    assert inner_link(wrapped) == inner
    body = analyse(url=wrapped)
    judged = body["link_analysis"]["requested_host"]
    assert judged in (wrapped.split("/")[2], inner.split("/")[2])
    assert body["overall_risk"] in ("high", "critical")
    assert (judged == inner.split("/")[2]) == any("forwards to" in line for line in body["link_analysis"]["limitations"])


def test_a_phishing_page_naming_the_real_bank_as_its_next_stop_is_judged_itself(monkeypatch):
    monkeypatch.setenv("TRUST_MODELS", "on")
    body = analyse(url="https://secure-verify.in/login?redirect=https://hdfcbank.com&token=abc")
    assert body["link_analysis"]["requested_host"] == "secure-verify.in"
    assert body["overall_risk"] in ("high", "critical")


def test_a_search_address_isnt_unwrapped():
    assert inner_link("https://www.google.com/search?q=train+timings") is None


# Pictures


def test_ocr_that_lost_its_spaces_is_unreliable():
    assert run_together("Rs2,340.00debitedfromA/cXX1234on 24-11-26toVPAswiggy@icici.Notyou Call18001234-HDFCBank")
    assert not run_together("Rs 2,340.00 debited from A/c XX1234 on 24-11-26 to VPA swiggy@icici. Not you? Call 18001234 -HDFC Bank")


# Explanations


def test_a_repeated_sentence_is_quoted_once(monkeypatch, model):
    model(0.97)
    sentence = "Your SBI account will be blocked today, share the OTP now."
    monkeypatch.setattr(scam_classifier, "influences", lambda text: [(sentence, 0.95), (sentence, 0.95), ("Hello there friend.", 0.6)])
    body = analyse(text=" ".join([sentence] * 5 + ["Hello there friend."]))
    quotes = [item["quote"] for item in body["scam_analysis"]["influences"]]
    assert len(quotes) == len(set(quotes))
