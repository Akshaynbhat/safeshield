"""Who really sent an email (sender_check.py). Every message here is invented; nothing is fetched or opened."""

from backend.api.app.sender_check import check_sender


def status(raw: str) -> str | None:
    check = check_sender(raw)
    return check.status if check else None

BODY = "\n\nDear customer,\nThe revised circular on payment systems is attached for your reference.\n"


def mail(sender: str, auth: str | None = None, reply_to: str | None = None) -> str:
    lines = [f"From: {sender}", "To: someone@mail.example", "Subject: Circular"]
    if auth:
        lines.insert(0, f"Authentication-Results: mx.mail.example; {auth}")
    if reply_to:
        lines.append(f"Reply-To: {reply_to}")
    return "\n".join(lines) + BODY


def test_official_sender_confirmed_by_dmarc_is_verified() -> None:
    check = check_sender(mail("Reserve Bank of India <notices@rbi.org.in>", "dkim=pass header.d=rbi.org.in; spf=pass smtp.mailfrom=rbi.org.in; dmarc=pass header.from=rbi.org.in"))
    assert check and check.status == "verified" and check.official == "Reserve Bank of India" and check.method == "DMARC"


def test_dkim_signed_by_the_senders_own_domain_also_verifies() -> None:
    check = check_sender(mail("SBI <alerts@alerts.sbi.co.in>", "dkim=pass header.d=sbi.co.in"))
    assert check and check.status == "verified" and check.method == "DKIM"


def test_dkim_signed_by_another_domain_does_not_verify() -> None:
    check = check_sender(mail("RBI <notices@rbi.org.in>", "dkim=pass header.d=bulk-mailer.example"))
    assert check and check.status == "unconfirmed"


def test_official_address_that_failed_dmarc_is_forged() -> None:
    check = check_sender(mail("RBI <notices@rbi.org.in>", "spf=fail smtp.mailfrom=rbi.org.in; dmarc=fail header.from=rbi.org.in"))
    assert check and check.status == "spoofed" and check.strength == "strong"


def test_official_address_with_no_record_is_unconfirmed_not_safe() -> None:
    check = check_sender(mail("Reserve Bank of India <notices@rbi.org.in>"))
    assert check and check.status == "unconfirmed" and ".eml" in check.why


def test_lookalike_domains_are_impersonation() -> None:
    for sender in ("RBI <kyc@rbi-kyc-update.example>", "Support <help@reservebank-india.example>", "Alerts <x@hdfcbamk.com>", "Care <x@sbionline-kyc.example>"):
        check = check_sender(mail(sender))
        assert check and check.status == "impersonation", sender


def test_display_name_borrowing_an_official_name_is_impersonation() -> None:
    check = check_sender(mail("Reserve Bank of India <rbi.office@gmail.example>"))
    assert check and check.status == "impersonation" and check.official == "Reserve Bank of India"


def test_replies_sent_elsewhere_from_an_official_address_are_impersonation() -> None:
    check = check_sender(mail("HDFC Bank <alerts@hdfcbank.net>", "dmarc=pass header.from=hdfcbank.net", reply_to="claims@refund-desk.example"))
    assert check and check.status == "impersonation"


def test_government_and_bank_registries_count_as_vetted() -> None:
    assert status(mail("Office <desk@health.gov.in>", "dmarc=pass header.from=health.gov.in")) == "verified"
    assert status(mail("A Bank <alerts@somebank.bank.in>", "dmarc=pass header.from=somebank.bank.in")) == "verified"


def test_ordinary_senders_claim_nothing() -> None:
    check = check_sender(mail("Asha <asha@family.example>"))
    assert check and check.status == "ordinary"


def test_subsidiaries_are_not_imitations() -> None:
    assert status(mail("SBI Card <offers@sbicard.com>")) == "unconfirmed"


def test_no_from_address_is_no_check() -> None:
    assert check_sender("Subject: hi\n\nhello") is None


def test_spf_for_a_mail_service_is_not_credited_to_the_sender() -> None:
    check = check_sender(mail("News <news@shop.example>", "spf=pass smtp.mailfrom=bounce@mailer-service.example; dmarc=pass header.from=shop.example"))
    assert check and "DMARC pass" in check.server_verdict and "SPF" not in check.server_verdict


def test_the_ai_gets_where_replies_and_links_go() -> None:
    raw = mail("News <news@shop.example>", "dmarc=pass header.from=shop.example", reply_to="help@shop.example")
    raw += 'Visit <a href="https://www.shop.example/deals">deals</a> or https://track.shop.example/x and https://other.example/y\n'
    check = check_sender(raw)
    assert check and check.reply_to == ["shop.example"] and check.link_domains[:2] == ["shop.example", "other.example"]
