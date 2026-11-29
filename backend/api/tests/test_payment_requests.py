"""UPI payment requests in the app's answer (scam_records.py). Invented IDs; no link is opened and nothing is sent out."""

import pytest
from fastapi.testclient import TestClient

from backend.api.app.main import CASE_STORE, CASES, app
from backend.api.app.scam_records import build_scam_analysis

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    monkeypatch.setenv("CONTEXTUAL_AI_PROVIDER", "local")
    CASES.clear()
    CASE_STORE.clear()


def test_a_qr_refund_request_is_read_and_warned_about():
    analysis = build_scam_analysis("Scan to get your refund: upi://pay?pa=9876543210@ybl&pn=SBI%20Refund%20Dept&am=4999&tn=KYC%20refund%20credit")
    [request] = analysis.payment_requests
    assert (request.kind, request.payee_id, request.payee_name, request.amount, request.personal) == ("pay_link", "9876543210@ybl", "SBI Refund Dept", "4999", True)
    assert {"upi_organisation_name"} <= {item.sign for item in analysis.signs}
    assert analysis.assessment == "warning_signs_found"


def test_points_to_check_go_with_the_request_and_dont_count():
    analysis = build_scam_analysis("Pay Rs 300 to ravi@oddhandle on UPI for the concert ticket.")
    [request] = analysis.payment_requests
    assert request.known_handle is False and any("handle isn't one of" in note for note in request.notes)
    assert not any(item.sign == "upi_unknown_handle" for item in analysis.signs)


def test_the_answer_carries_payment_requests():
    body = client.post("/api/cases/analyze", json={"text": "This is CBI. Transfer the security deposit to safe.account@ybl or you will be arrested."}).json()
    requests = body["scam_analysis"]["payment_requests"]
    assert requests and requests[0]["payee_id"] == "safe.account@ybl"
    assert any(item["sign"] == "upi_authority_payment" for item in body["scam_analysis"]["signs"])
    assert body["overall_risk"] != "low"


def test_a_message_with_no_request_has_none():
    assert build_scam_analysis("See you at the library at nine tomorrow.").payment_requests == []
