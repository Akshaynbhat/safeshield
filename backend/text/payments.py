"""UPI payment requests: read them, and check them against RBI and NPCI rules and the scam patterns they warn about.

Added 29 November 2026. Each check below names the guidance it rests on; docs/PAYMENT_RULES.md lists them with sources.
These are rules, not a trained model: there is no labelled set of UPI payment scams here to measure them on, so they are
tested on invented examples only. Nothing can verify who owns a UPI ID from outside the UPI system, so a check can say a
name and an ID don't fit together, never that a payee is proven fraudulent.

What is read:
  * upi://pay, upi://collect and upi://mandate links and QR text (NPCI UPI linking specification: pa payee address,
    pn payee name, am amount, tn note, mc merchant code, sign for a signed QR);
  * UPI IDs written in a message (name@handle), with any amount near them;
  * "has requested ₹500" / "approve the request" collect-request notices.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote_plus, urlsplit

# UPI handles of the main apps and banks, curated from public app and bank documentation (non-exhaustive: NPCI adds
# handles often). An ID on another handle is still read; it only gets a note to check what the UPI app shows.
KNOWN_HANDLES = frozenset({
    # PhonePe
    "ybl", "ibl", "axl",
    # Google Pay
    "okaxis", "okhdfcbank", "okicici", "oksbi", "okbizaxis",
    # Paytm and its bank handles
    "paytm", "pthdfc", "ptsbi", "ptyes", "ptaxis",
    # Amazon Pay, WhatsApp Pay, BHIM, CRED, MobiKwik, Navi, Jupiter, slice, super.money, Airtel, Jio, Freecharge
    "apl", "yapl", "rapl", "waaxis", "wahdfcbank", "waicici", "wasbi", "upi", "axisb", "ikwik", "naviaxis", "jupiteraxis",
    "slc", "sliceaxis", "superyes", "airtel", "jio", "freecharge", "fam", "timecosmos", "abfspay", "pingpay",
    # Banks' own handles
    "sbi", "axisbank", "icici", "hdfcbank", "payzapp", "kotak", "kmbl", "yesbank", "yesg", "idfcbank", "idfcfirst", "indus",
    "federal", "fbl", "aubank", "citi", "citigold", "hsbc", "sc", "dbs", "pnb", "barodampay", "cnrb", "unionbank", "uboi",
    "mahb", "centralbank", "cbin", "iob", "indianbk", "indianbank", "ucobank", "jkb", "kvb", "cub", "tjsb", "rbl", "equitas",
    "ujjivan", "fino", "dlb", "idbi", "csbpay", "esaf", "suryoday", "utkarsh", "bandhan", "kbl", "sib", "tmb", "pockets",
})
# A payee name or ID that presents itself as a bank, regulator, government body, company or "refund desk".
_ORGANISATION = re.compile(
    r"\b(?:sbi|state bank|hdfc|icici|axis|kotak|pnb|punjab national|bank of baroda|bob|canara|union bank|idfc|indusind|yes bank|"
    r"rbi|reserve bank|npci|sebi|irdai|trai|uidai|aadhaar|epfo|income ?tax|incometax|gst|govt|government|police|cyber ?cell|cbi|"
    r"customs|court|enforcement directorate|electricity|bses|msedcl|bescom|tneb|mseb|paytm|phonepe|google ?pay|gpay|amazon|"
    r"flipkart|airtel|jio|vodafone|vi\b|bsnl|fedex|dhl|blue ?dart|india post|lic|refund|cash ?back|kyc|customer ?care|"
    r"help ?desk|support|helpline|reward|lottery|prize|claim)\w*",
    re.IGNORECASE,
)
_PHONE_ID = re.compile(r"^(?:\+?91)?[6-9]\d{9}$")
_VPA = re.compile(r"(?<![\w.@/])([A-Za-z0-9][A-Za-z0-9._-]{1,255})@([A-Za-z][A-Za-z0-9]{1,63})(?![\w@]|\.[A-Za-z])")
_UPI_LINK = re.compile(r"upi://(?:pay|collect|mandate)\?[^\s\"'<>]+", re.IGNORECASE)
_UPI_CONTEXT = re.compile(r"\b(?:upi|vpa|bhim|gpay|google pay|phonepe|paytm|pay(?:ing)? to|send (?:it |money )?to|transfer to|scan|qr)\b", re.IGNORECASE)
_AMOUNT = re.compile(r"(?:₹|rs\.?|inr|rupees?)\s*([\d,]+(?:\.\d{1,2})?)|([\d,]+(?:\.\d{1,2})?)\s*(?:/-|rupees?|rs\b)", re.IGNORECASE)

# What each check says, and the guidance it rests on (docs/PAYMENT_RULES.md has the sources).
_WHY = {
    "upi_pay_to_receive": ("Asks you to pay, scan or enter your UPI PIN in order to receive money. NPCI: the UPI PIN is only for "
                           "sending money and is never needed to receive it."),
    "upi_collect_request": ("A money request. NPCI stopped person-to-person collect requests on UPI from 1 October 2025, so a "
                            "request from a person shouldn't reach you; approving any request sends your money out."),
    "upi_collect_link": ("A collect request from a personal UPI ID. NPCI stopped person-to-person collect requests from "
                         "1 October 2025, and approving one sends your money out, it never brings money in."),
    "upi_merchant_collect": "A payment request from a merchant. Approve it only if you started this purchase yourself.",
    "upi_organisation_name": ("The payee calls itself a bank, government body or company, but the UPI ID is a personal one. "
                              "Since June 2025 your UPI app must show the payee's bank-registered name: if it isn't that "
                              "organisation, stop."),
    "upi_organisation_handle": ("The UPI ID is dressed up with official words (bank, refund, KYC, support) on an ordinary personal "
                                "handle. Banks and government bodies don't collect money through IDs like this."),
    "upi_authority_payment": ("Asks for money for the RBI, police, CBI, customs or a court. They never take payments over UPI or "
                              "a call, and never arrest anyone over video (I4C)."),
    "upi_token_payment": ("Asks for a small 'verification', 'registration' or 'activation' payment before you get a job, loan, "
                          "prize or refund. Real ones don't charge to release money."),
    "upi_accidental_credit": ("Says money was sent to you by mistake and asks you to send it back. Check your bank app, not a "
                              "screenshot or SMS; a real wrong transfer is reversed by the bank."),
    "upi_fake_reference": ("Shows a UPI reference number that can't be real: UPI reference numbers are 12 digits, and NPCI "
                           "doesn't allow special characters in transaction IDs."),
    "upi_bank_mobile": ("Says it's from a bank or the RBI but gives a personal mobile number. RBI: banks call customers only "
                        "from numbers starting 1600 (service) or 140 (promotions)."),
    "upi_disconnection": ("Threatens to cut off electricity, gas or a connection today and asks for payment or a call. "
                          "Real disconnections come with written notice, not a UPI request."),
    "upi_unknown_handle": "The UPI ID's handle isn't one of the main apps' or banks'. Check what your UPI app shows before paying.",
}
_STRONG_SIGNS = {"upi_pay_to_receive", "upi_collect_link", "upi_organisation_name", "upi_organisation_handle", "upi_authority_payment",
                 "upi_accidental_credit", "upi_fake_reference", "upi_disconnection"}
# Shown, not counted. On the development messages (1,679 genuine) a mobile number in a bank's message was usually its own
# missed-call or balance number (7 of 7), so RBI's 1600-series rule (about who calls you) can't be read from an SMS.
_CONTEXT_SIGNS = {"upi_unknown_handle", "upi_merchant_collect", "upi_bank_mobile"}

_RECEIVE_WORDS = "receive|get|claim|collect|credit(?:ed)?|unlock|release"
_RECEIVE = rf"(?:{_RECEIVE_WORDS})\w*"
_FEE_FOR = r"jobs?|loan|prize|reward|refund|lottery|kyc|salary|work from home|part[- ]time|cashback|account"
_TEXT_CHECKS: dict[str, re.Pattern[str]] = {
    "upi_pay_to_receive": re.compile(
        rf"\b(?:enter|put|type)\b[^.!?\n]{{0,25}}\b(?:upi )?(?:pin|mpin)\b[^.!?\n]{{0,40}}\b(?:to|for)\b[^.!?\n]{{0,15}}\b{_RECEIVE}"
        rf"|\bscan\b[^.!?\n]{{0,30}}\b(?:qr|code)\b[^.!?\n]{{0,40}}\bto\b[^.!?\n]{{0,15}}\b{_RECEIVE}"
        rf"|\b(?:approve|accept)\b[^.!?\n]{{0,30}}\b(?:request|payment)\b[^.!?\n]{{0,40}}\bto\b[^.!?\n]{{0,15}}\b{_RECEIVE}"
        rf"|\bpay\b[^.!?\n]{{0,30}}\bto\b[^.!?\n]{{0,10}}\b(?:receive|get|claim)\b[^.!?\n]{{0,30}}\b(?:refund|cash ?back|prize|reward|money|amount)",
        re.IGNORECASE),
    "upi_collect_request": re.compile(
        r"\b(?:has|have)\s+requested\b[^.!?\n]{0,20}(?:₹|rs\.?|inr)|\brequest(?:ed)?\s+(?:money|payment)\s+(?:of|for)\b[^.!?\n]{0,15}(?:₹|rs\.?|inr)"
        r"|\b(?:approve|accept)\s+(?:the\s+|this\s+|my\s+)?(?:collect|payment|money|upi)\s+request\b",
        re.IGNORECASE),
    "upi_token_payment": re.compile(
        r"\b(?:pay|send|transfer)\b[^.!?\n]{0,25}(?:₹|rs\.?|inr)\s*(?:1|2|5|9|10|11|20|49|99)\b(?![\d,])[^.!?\n]{0,60}\b(?:verif|activat|registr|token|"
        r"refundable|unlock|confirm|kyc)\w*"
        # A named fee counts only beside what it claims to release: a marathon's registration fee is ordinary.
        rf"|\b(?:{_FEE_FOR})\b[^.!?\n]{{0,80}}\b(?:verification|activation|registration|token)\s+(?:fee|amount|charge|payment)\b"
        rf"|\b(?:verification|activation|registration|token)\s+(?:fee|amount|charge|payment)\b[^.!?\n]{{0,80}}\b(?:{_FEE_FOR})\b",
        re.IGNORECASE),
    "upi_accidental_credit": re.compile(
        r"\b(?:sent|transferred|credited|paid)\b[^.!?\n]{0,30}\b(?:by mistake|wrongly|accidentally|in error|galti se)\b"
        r"[^\n]{0,120}\b(?:return|refund|send (?:it )?back|pay (?:it )?back|wapas|vapas)\b"
        r"|\b(?:by mistake|wrongly|accidentally|galti se)\b[^.!?\n]{0,40}\b(?:sent|transferred|credited)\b",
        re.IGNORECASE),
    "upi_disconnection": re.compile(
        r"\b(?:electricity|power|light|gas|connection)\b[^.!?\n]{0,60}\b(?:disconnect\w*|cut (?:off)?|will be (?:cut|stopped|blocked))\b"
        r"[^\n]{0,80}\b(?:today|tonight|9:30|immediately|within)\b",
        re.IGNORECASE),
}
# Money demanded in the name of an authority: the agency is named, and money is asked for "safe keeping", a fine or bail.
_AUTHORITY = re.compile(r"\b(?:rbi|reserve bank|npci|police|cbi|enforcement directorate|customs|court|judge|cyber ?cell|narcotics|ncb|trai)\b", re.IGNORECASE)
_AUTHORITY_MONEY = re.compile(
    r"\b(?:pay|send|transfer|deposit|move)\b[^!?\n]{0,80}\b(?:safe account|security deposit|bail|clearance (?:fee|charge)|verification (?:fee|amount))\b"
    # Told to the reader ("Pay Rs 25,000 to the RBI account", "you must transfer it to the police"), not news ("it must pay to the RBI fund").
    r"|(?:^|\b(?:you|please|kindly)\b[^\n]{0,20}?)\s*\b(?:pay|send|transfer|deposit)\b[^!?\n]{0,30}\b(?:to|into|in)\s+(?:the\s+)?"
    r"(?:rbi|reserve bank|npci|police|cbi|customs|court|cyber ?cell)\b"
    r"|\b(?:safe account|security deposit|bail)\b[^!?\n]{0,60}\b(?:pay|send|transfer|deposit)\b",
    re.IGNORECASE | re.MULTILINE)
_COMPANY = re.compile(r"\b(?:ltd|limited|pvt|private|llp|inc|corp(?:oration)?|services|technologies|industries|enterprises|stores?|mart)\b\.?\s*$",
                      re.IGNORECASE)
_BANK_CLAIM = re.compile(r"\b(?:bank|rbi|reserve bank|npci|sbi|hdfc|icici|axis|kotak|customer care)\b", re.IGNORECASE)
_MOBILE = re.compile(r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")
_REFERENCE = re.compile(r"\b(?:upi\s*(?:ref(?:erence)?\.?\s*(?:no\.?|number|id)?|transaction\s*id|txn\s*id)|rrn)\s*[:-]?\s*([A-Za-z0-9#@$&*_/-]{6,40})",
                        re.IGNORECASE)
_DENIED = re.compile(r"\b(?:never|don'?t|do not|not required|no need|isn'?t needed|is not needed|beware|warn\w*|alert:|fraud\w*|scam\w*)\b",
                     re.IGNORECASE)


@dataclass
class PaymentRequest:
    """One payment request found in the text: what paying it would do."""

    kind: str  # pay_link, collect_link, mandate_link, upi_id, collect_notice
    payee_id: str | None = None
    handle: str | None = None
    payee_name: str | None = None
    amount: str | None = None
    note: str | None = None
    merchant_code: str | None = None
    signed: bool = False
    personal: bool | None = None  # True: a phone-number ID, or no merchant code on a person-to-person request
    known_handle: bool | None = None
    raw: str = ""


@dataclass
class PaymentSign:
    sign: str
    strength: str
    why: str
    quote: str


@dataclass
class PaymentReport:
    requests: list[PaymentRequest] = field(default_factory=list)
    signs: list[PaymentSign] = field(default_factory=list)


def _clean(value: str | None, limit: int = 120) -> str | None:
    if not value:
        return None
    text = " ".join(unquote_plus(value).split())
    return text[:limit] or None


def _amount_near(text: str, start: int, end: int) -> str | None:
    window = text[max(0, start - 80): end + 80]
    found = _AMOUNT.search(window)
    if not found:
        return None
    return (found.group(1) or found.group(2) or "").replace(",", "") or None


def parse_requests(text: str) -> list[PaymentRequest]:
    """Every payment request in the text, links first, then UPI IDs and collect notices not already covered."""
    found: list[PaymentRequest] = []
    seen_ids: set[str] = set()
    for match in _UPI_LINK.finditer(text):
        raw = match.group(0).rstrip(".,;:!?)")
        parts = urlsplit(raw)
        query = {key.casefold(): values[0] for key, values in parse_qs(parts.query, keep_blank_values=False).items()}
        payee = (query.get("pa") or "").strip().casefold() or None
        handle = payee.split("@", 1)[1] if payee and "@" in payee else None
        kind = {"pay": "pay_link", "collect": "collect_link", "mandate": "mandate_link"}.get(parts.netloc.casefold() or parts.path.strip("/").casefold(), "pay_link")
        merchant = (query.get("mc") or "").strip() or None
        local = payee.split("@", 1)[0] if payee else ""
        found.append(PaymentRequest(
            kind, payee, handle, _clean(query.get("pn")), _clean(query.get("am"), 20), _clean(query.get("tn")), merchant, bool(query.get("sign")),
            personal=bool(_PHONE_ID.match(local)) or (merchant in (None, "0000") if payee else None),
            known_handle=(handle in KNOWN_HANDLES) if handle else None, raw=raw[:300],
        ))
        if payee:
            seen_ids.add(payee)
    for match in _VPA.finditer(text):
        local, handle = match.group(1), match.group(2).casefold()
        payee = f"{local.casefold()}@{handle}"
        if payee in seen_ids:
            continue
        known = handle in KNOWN_HANDLES
        context = text[max(0, match.start() - 80): match.end() + 40]
        if not known and not _UPI_CONTEXT.search(context):
            continue  # Probably an @mention or a broken email address, not a UPI ID.
        seen_ids.add(payee)
        found.append(PaymentRequest("upi_id", payee, handle, None, _amount_near(text, match.start(), match.end()), None, None, False,
                                    personal=bool(_PHONE_ID.match(local)) or None, known_handle=known, raw=match.group(0)))
    if not any(item.kind in ("collect_link", "collect_notice") for item in found):
        notice = _TEXT_CHECKS["upi_collect_request"].search(text)
        if notice:
            found.append(PaymentRequest("collect_notice", amount=_amount_near(text, notice.start(), notice.end()), raw=notice.group(0)[:120]))
    return found[:10]


def _warned_about(text: str, raw: str) -> bool:
    """True when an ID is only named in a warning ("Never pay to sbi.refund@ybl, it is a scam")."""
    places = [match.start() for match in re.finditer(re.escape(raw), text)]
    for start in places:
        before = re.split(r"[.!?]\s|\n", text[max(0, start - 160):start])[-1]
        after = re.split(r"[.!?](?:\s|$)|\n", text[start + len(raw):start + len(raw) + 120])[0]
        if not _DENIED.search(f"{before} {after}"):
            return False
    return bool(places)


def _sentences(text: str) -> list[str]:
    return [part for part in re.split(r"(?<=[.!?])\s+|\n+", text) if part.strip()]


def check(text: str, requests: list[PaymentRequest] | None = None) -> PaymentReport:
    """The payment requests in ``text`` and the signs they show. A sentence that only warns about scams is not read as one."""
    requests = parse_requests(text) if requests is None else requests
    signs: dict[str, PaymentSign] = {}

    def add(sign: str, quote: str) -> None:
        if sign not in signs:
            strength = "strong" if sign in _STRONG_SIGNS else "context" if sign in _CONTEXT_SIGNS else "weak"
            signs[sign] = PaymentSign(sign, strength, _WHY[sign], " ".join(quote.split())[:120])

    # Requests themselves.
    for item in requests:
        if item.kind == "upi_id" and _warned_about(text, item.raw):
            continue
        local = (item.payee_id or "").split("@", 1)[0]
        named = item.payee_name or ""
        if item.kind == "collect_link":
            add("upi_merchant_collect" if item.merchant_code and item.merchant_code != "0000" else "upi_collect_link", item.raw)
        if item.note and re.search(rf"\b(?:refund|cash ?back|prize|reward|lottery|{_RECEIVE_WORDS})", item.note, re.IGNORECASE) and item.kind in ("pay_link", "collect_link"):
            add("upi_pay_to_receive", f"note: {item.note}")
        if named and _ORGANISATION.search(named) and item.personal:
            add("upi_organisation_name", f"{named} ({item.payee_id})")
        if local and _ORGANISATION.search(local.replace(".", " ").replace("_", " ").replace("-", " ")) and item.personal is not False and not item.merchant_code:
            add("upi_organisation_handle", item.payee_id or local)
        if item.known_handle is False and item.payee_id:
            add("upi_unknown_handle", item.payee_id)

    # The words around them, sentence by sentence; a sentence that warns ("never enter your PIN to receive money") isn't one.
    # IDs and links are stood in for first, so the dots inside "sbi.kyc.update@ybl" don't cut a sentence short.
    plain = _VPA.sub("upi-id", _UPI_LINK.sub("upi-link", text))
    kept = [sentence for sentence in _sentences(plain) if not _DENIED.search(sentence)]
    for sentence in kept:
        for sign, pattern in _TEXT_CHECKS.items():
            match = pattern.search(sentence)
            # Merchants may still send collect requests after October 2025 ("TVS Credit Services Limited has requested Rs.").
            if match and sign == "upi_collect_request" and _COMPANY.search(sentence[max(0, match.start() - 60):match.start()]):
                continue
            if match:
                add(sign, match.group(0))
    unwarned = "\n".join(kept)
    # The agency and the demand are often in different sentences ("This is CBI. Transfer the deposit to the safe account.").
    money = _AUTHORITY_MONEY.search(unwarned)
    if money and _AUTHORITY.search(unwarned):
        add("upi_authority_payment", money.group(0))
    paid = re.search(r"\b(?:paid|payment|sent|transferred|successful|done|credited)\b", unwarned, re.IGNORECASE)
    for reference in _REFERENCE.finditer(text):
        value = reference.group(1)
        # NPCI has declined UPI transaction IDs with special characters since 1 February 2025. Length isn't checked: alerts mask digits.
        if paid and re.search(r"[#@$&*]", value):
            add("upi_fake_reference", reference.group(0))
            break
    if _BANK_CLAIM.search(text) and _MOBILE.search(text) and not _DENIED.search(text) and re.search(r"\b(?:call|whatsapp|contact|ring)\b", text, re.IGNORECASE):
        add("upi_bank_mobile", _MOBILE.search(text).group(0))  # type: ignore[union-attr]
    return PaymentReport(requests, list(signs.values()))
