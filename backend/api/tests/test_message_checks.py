"""Screenshot and in-message link analysis through the same HTTP route the dashboard uses.

The audit's P0-01 acceptance test: a screenshot holding only a scam message, with no typed text,
must produce OCR lines, scam findings from those lines marked as OCR-derived, a check of the
link written in it, and specific safety advice. A legitimate screenshot is the counterexample.
"""

import io

import pytest
from fastapi.testclient import TestClient

from backend.api.app.main import app
from backend.text import scam_classifier
from backend.text.scam_model import PhishingOutcome

client = TestClient(app)

KYC_SCAM = [
    ("Dear SBI customer, your account will be blocked today.", 93.0),
    ("Update KYC now at sbi-kyc-update.xyz/login", 88.0),
    ("Share the OTP you received to verify.", 91.0),
]
LEGIT = [
    ("Your OTP for login is 482913. Do not share it with anyone.", 95.0),
    ("SBI will never ask for your OTP or PIN.", 94.0),
]


class _QuietModel:
    def run(self, text):
        return PhishingOutcome("complete", score=0.01)


def _png() -> bytes:
    from PIL import Image

    buffer = io.BytesIO()
    Image.new("RGB", (64, 64), "white").save(buffer, "PNG")
    return buffer.getvalue()


def test_link_written_in_a_typed_message_is_checked():
    body = client.post(
        "/api/cases/analyze", json={"text": "Your parcel is held. Pay the re-delivery fee at http://india-post-track.top/pay now."}
    ).json()
    assert body["extracted_urls"] == ["http://india-post-track.top/pay"]
    assert body["link_analysis"]["requested_host"] == "india-post-track.top"
    assert body["modules"]["url"]["status"] == "complete"
    assert any("found written in the text you entered" in line for line in body["link_analysis"]["limitations"])


def test_a_submitted_link_wins_over_one_in_the_text():
    body = client.post(
        "/api/cases/analyze", json={"text": "See www.example.org for details.", "url": "https://example.com/a"}
    ).json()
    assert body["link_analysis"]["requested_host"] == "example.com"
    assert body["extracted_urls"] == ["http://www.example.org"]


def test_plain_text_without_links_extracts_nothing():
    body = client.post("/api/cases/analyze", json={"text": "Meeting moved to 3 p.m., e.g. after lunch. Rs.500 for snacks."}).json()
    assert body["extracted_urls"] == []
    assert body["link_analysis"] is None


# Lines exactly as RapidOCR read the rendered demo screenshot data/demo/screenshots/kyc_scam.png.
WRAPPED_KYC = [
    ("Dear SBl customer, your account", 99.1),
    ("will be blocked today due to", 99.1),
    ("pending KYC. Update now at sbi-", 99.6),
    ("kyc-update.xyz/login and share the", 99.2),
    ("OTP you received to verify.", 99.8),
]


def test_a_genuine_otp_message_is_low_not_inconclusive(monkeypatch):
    monkeypatch.setattr(scam_classifier, "_default_runner", _QuietModel())
    body = client.post("/api/cases/analyze", json={"text": "482913 is your OTP for HDFC Bank NetBanking login. Do not share it with anyone."}).json()
    assert body["scam_analysis"]["assessment"] == "none_found"
    assert body["overall_risk"] == "low"
    assert not any("otp" in line.casefold() for line in body["modules"]["text"]["evidence"])


@pytest.mark.parametrize("first", ["https://www.hdfcbank.com/", "https://www.flipkart.com/help", "https://uidai.gov.in/"])
def test_a_genuine_link_put_first_does_not_hide_a_risky_one(first):
    body = client.post("/api/cases/analyze", json={"text": f"See {first} then verify at http://sbi-kyc-update.xyz/login today."}).json()
    assert len(body["extracted_urls"]) == 2
    assert body["link_analysis"]["requested_host"] == "sbi-kyc-update.xyz"
    assert any("1 more link" in line for line in body["link_analysis"]["limitations"])


def test_a_form_is_chosen_over_a_clean_link():
    body = client.post("/api/cases/analyze", json={"text": "From https://www.hdfcbank.com/ : fill https://forms.gle/Ab12Cd"}).json()
    assert body["link_analysis"]["requested_host"] == "forms.gle"


@pytest.mark.parametrize(("confidence", "blocks"), [(58.0, True), (90.4, True), (91.3, False), (99.2, False)])
def test_a_picture_that_could_not_be_read_never_counts_as_low(confidence, blocks):
    """Hindi screenshots come out as Latin garbage, which looks harmless to the model."""
    from backend.api.app.models import MessageSource
    from backend.api.app.risk import _scam, load_weights
    from backend.api.app.scam_records import build_scam_analysis
    from backend.text.message import SCREENSHOT_OCR, Segment

    segment = Segment(SCREENSHOT_OCR, "q9I 3I R ID 9G7H2J8K", confidence)
    analysis = build_scam_analysis("Please pay the pending bill at the office today.").model_copy(
        update={"score_basis": "finetuned", "scam_score": 0.02, "sources": [MessageSource(source=segment.source, characters=20, confidence=confidence, uncertain=segment.uncertain)]}
    )
    assert _scam(analysis, load_weights()).blocks_low is blocks


def test_lost_spaces_mark_a_picture_unreliable_however_sure_the_reader_is():
    from backend.text.message import SCREENSHOT_OCR, USER_TEXT, Segment

    run = "Railwayjobsavailablewithoutwrittentest. Send5.oo0fordocumentverificalionand you will getyour appointment letterby post."
    assert Segment(SCREENSHOT_OCR, run, 97.0).uncertain
    assert not Segment(USER_TEXT, run).uncertain, "typed text is read exactly"
    clean = "Railway jobs available without written test. Pay at https://averyveryveryverylongaddress.example.com/with/a/longer/path today."
    assert not Segment(SCREENSHOT_OCR, clean, 97.0).uncertain
