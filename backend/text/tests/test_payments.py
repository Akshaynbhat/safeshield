"""UPI payment-request rules (backend/text/payments.py), on invented messages. Every ID is made up; no request is sent."""

import pytest

from backend.text.normalise import for_reading
from backend.text.payments import check, parse_requests
from backend.text.scams import NONE_FOUND, WARNING_SIGNS, find_signs


def signs(text: str) -> dict[str, str]:
    return {item.sign: item.strength for item in check(text).signs}


def test_a_upi_link_is_read_into_what_paying_it_does():
    [item] = parse_requests("Scan: upi://pay?pa=9876543210@ybl&pn=SBI%20Refund%20Dept&am=4999&tn=KYC%20refund&cu=INR")
    assert (item.kind, item.payee_id, item.handle, item.payee_name, item.amount, item.note) == (
        "pay_link", "9876543210@ybl", "ybl", "SBI Refund Dept", "4999", "KYC refund")
    assert item.personal is True and item.known_handle is True and not item.signed


def test_a_merchant_link_and_a_written_id_are_read():
    [link] = parse_requests("upi://pay?pa=shop.example@okaxis&pn=Corner%20Shop&mc=5411&am=250")
    assert link.merchant_code == "5411" and link.personal is False
    [written] = parse_requests("Please send Rs 1,500 to ravi.k@okaxis today")
    assert (written.kind, written.payee_id, written.amount) == ("upi_id", "ravi.k@okaxis", "1500")


def test_an_email_address_or_mention_is_not_a_upi_id():
    assert parse_requests("Write to help@shop.example or ping @ravi") == []
    assert parse_requests("Mail ravi@gmail about it") == []  # unknown handle, no UPI words nearby


@pytest.mark.parametrize(("text", "sign", "strength"), [
    ("Scan to get your refund: upi://pay?pa=9876543210@ybl&pn=SBI%20Refund%20Dept&am=4999&tn=KYC%20refund%20credit", "upi_organisation_name", "strong"),
    ("Scan to get your refund: upi://pay?pa=9876543210@ybl&pn=SBI%20Refund%20Dept&am=4999&tn=KYC%20refund%20credit", "upi_pay_to_receive", "strong"),
    ("Enter your UPI PIN to receive the cashback of Rs 2,000.", "upi_pay_to_receive", "strong"),
    ("Pay Rs 10 to sbi.kyc.update@ybl for KYC verification today.", "upi_organisation_handle", "strong"),
    ("Pay Rs 10 to sbi.kyc.update@ybl for KYC verification today.", "upi_token_payment", "weak"),
    ("Pay the registration fee of Rs 499 on GPay to confirm your part-time job.", "upi_token_payment", "weak"),
    ("upi://collect?pa=9876543210@ybl&pn=Ravi&am=2000", "upi_collect_link", "strong"),
    ("Ravi Kumar has requested ₹2,000 on PhonePe.", "upi_collect_request", "weak"),
    ("This is CBI. Transfer the security deposit to the safe account or you will be arrested.", "upi_authority_payment", "strong"),
    ("Your Aadhaar is linked to a case. Pay Rs 25,000 to the RBI account today.", "upi_authority_payment", "strong"),
    ("I sent Rs 5000 to your account by mistake, please return it on GPay.", "upi_accidental_credit", "strong"),
    ("Payment done successfully. UPI Ref No: TXN#88@12 please ship.", "upi_fake_reference", "strong"),
    ("Your electricity connection will be disconnected tonight at 9:30 pm. Pay the bill now.", "upi_disconnection", "strong"),
])
def test_each_rule_finds_its_pattern(text, sign, strength):
    assert signs(text).get(sign) == strength


@pytest.mark.parametrize("text", [
    "Rs 500 credited to your account. UPI Ref No 412345678901.",  # a real 12-digit reference
    "Rs 5000 credited. UTR:IDFBXX90280/NEFT/GXCO",  # a NEFT reference, not UPI
    "HDFC Bank: TVS Credit Services Limited has requested Rs. 1724.00 from you through UPI.",  # merchants may still collect
    "Police advisory: never transfer money to a safe account. The CBI does not arrest anyone on a video call.",
    "The court fined the company Rs 5 lakh, which it must pay to the RBI fund next month.",
    "NPCI: you never need to enter your UPI PIN to receive money.",
    "Never pay to sbi.refund@ybl, it is a scam.",
    "upi://pay?pa=swiggy.example@icici&pn=Swiggy&mc=5812&am=349",
    "Thanks for dinner, here's my ID if you want to split: ravi.k@okaxis",
    "Police warned that scammers are asking people to pay a registration fee for fake jobs.",
    "The registration fee for the city marathon is Rs 500, payable at the counter.",
])
def test_genuine_and_warning_messages_raise_no_counted_sign(text):
    assert [item for item in check(text).signs if item.strength != "context"] == []


def test_points_to_check_are_shown_not_counted():
    found = check("Pay Rs 300 to ravi@oddhandle on UPI. Call our SBI desk at 98765 43210.")
    kinds = {item.sign: item.strength for item in found.signs}
    assert kinds == {"upi_unknown_handle": "context", "upi_bank_mobile": "context"}
    assert find_signs(found.requests[0].raw).assessment == NONE_FOUND


def test_find_signs_carries_the_payment_rules():
    report = find_signs(for_reading("This is CBI. Transfer the security deposit to the safe account or you will be arrested."))
    assert report.assessment == WARNING_SIGNS and "payment_request" in report.categories
    assert any(item.sign == "upi_authority_payment" for item in report.signs)
    # The phrase rule and the UPI rule for paying to receive aren't both listed.
    both = find_signs(for_reading("To get your refund, scan the QR and enter your PIN to receive the money."))
    assert sum(item.sign in ("pay_to_receive", "upi_pay_to_receive") for item in both.signs) == 1


def test_payment_handle_rule_knows_more_handles_but_not_email_domains():
    assert any(item.sign == "payment_handle" for item in find_signs("Pay Rs 500 to ravi.k@naviaxis now").signs)
    assert not any(item.sign == "payment_handle" for item in find_signs("Pay your bill and mail the receipt to help@paytm.com").signs)
