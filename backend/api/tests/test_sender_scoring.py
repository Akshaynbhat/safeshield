"""A confirmed official sender reads near zero; a forged one reads High; a strong warning sign still counts.

Every email here is invented. Official domains appear only as the claimed sender; nothing is fetched or opened.
"""

from fastapi.testclient import TestClient

from backend.api.app.main import app

client = TestClient(app, raise_server_exceptions=False)
VERIFIED = "Authentication-Results: mx.mail.example; dkim=pass header.d=rbi.org.in; spf=pass smtp.mailfrom=rbi.org.in; dmarc=pass header.from=rbi.org.in\n"
FORGED = "Authentication-Results: mx.mail.example; spf=fail smtp.mailfrom=rbi.org.in; dmarc=fail header.from=rbi.org.in\n"
HEAD = "From: Reserve Bank of India <notices@rbi.org.in>\nTo: someone@mail.example\nSubject: {subject}\n\n"


def check(email: str) -> dict:
    response = client.post("/api/cases/analyze", json={"email": email})
    assert response.status_code in (200, 201), response.text
    return response.json()


def test_confirmed_rbi_email_with_ordinary_wording_reads_near_zero() -> None:
    body = HEAD.format(subject="Updated KYC master direction") + "Dear Sir/Madam,\nPlease find the updated Master Direction on KYC on our website.\nRegards,\nRBI\n"
    result = check(VERIFIED + body)
    assert result["sender_check"]["status"] == "verified"
    final = result["final_assessment"]
    assert final["risk_score"] <= 0.1, final
    # Low where the scam-message model runs. In these tests it isn't downloaded, so the wording went unread, and an
    # unfinished check never reads Low: then it is Inconclusive, still at a score near zero.
    assert final["risk_level"] in ("low", "inconclusive"), final
    assert final["classification"] in ("likely_safe", "inconclusive"), final


def test_forged_rbi_address_reads_high() -> None:
    result = check(FORGED + HEAD.format(subject="Notice") + "Please read the attached notice.\n")
    assert result["sender_check"]["status"] == "spoofed"
    assert result["final_assessment"]["risk_level"] in ("high", "critical")


def test_lookalike_sender_reads_high() -> None:
    email = "From: RBI Alerts <alerts@rbi-kyc-update.example>\nTo: someone@mail.example\nSubject: KYC\n\nUpdate your KYC today.\n"
    result = check(email)
    assert result["sender_check"]["status"] == "impersonation"
    assert result["final_assessment"]["risk_level"] in ("high", "critical")


def test_confirmed_sender_asking_for_an_otp_is_still_flagged() -> None:
    body = HEAD.format(subject="Urgent: account blocked") + "Your account will be blocked today. Share the OTP sent to your mobile to keep it active.\n"
    result = check(VERIFIED + body)
    assert result["sender_check"]["status"] == "verified"
    assert result["final_assessment"]["risk_level"] != "low"


def test_official_address_without_records_is_not_low() -> None:
    result = check(HEAD.format(subject="Circular") + "Please find the circular on our website.\n")
    assert result["sender_check"]["status"] == "unconfirmed"
    assert result["final_assessment"]["risk_level"] != "low"
