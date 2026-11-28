"""Who really sent an email: the official senders it may claim to be, and whether the receiving server confirmed it.

Added 29 November 2026. The From line is the easiest part of an email to fake, and fake "RBI" mail often shows
rbi.org.in (RBI press release of 1 August 2014). So an official address alone proves nothing. An email counts as
from an official sender only when its From domain is that sender's AND the receiving mail server recorded that the
domain itself vouched for it (DMARC pass, or DKIM pass signed by that domain), in Authentication-Results.

Those results are written by the recipient's mail server, so an email downloaded as .eml carries them. Text someone
pastes could have been edited, which is why a verified sender lowers the score to near zero but never removes a strong
warning sign in the wording (RBI never asks for an OTP, a PIN or account details by email).

Official domains come from the organisations themselves: RBI's own mail domain is rbi.org.in (press release
2019-2020/2434), and banks moved to the bank.in domain, which only licensed banks can register, by 31 October 2025
(RBI circular RBI/2025-26/28).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from email.parser import HeaderParser
from email.utils import getaddresses, parseaddr

from backend.api.app.models import SenderCheck
from backend.text.host_kind import registered_domain


@dataclass(frozen=True)
class Official:
    name: str
    domains: tuple[str, ...]
    # Words that name it in a display name, and the name parts a lookalike domain would borrow.
    names: tuple[str, ...]
    tokens: tuple[str, ...]


OFFICIALS: tuple[Official, ...] = (
    Official("Reserve Bank of India", ("rbi.org.in",), ("reserve bank", "rbi"), ("rbi", "reservebank")),
    Official("State Bank of India", ("sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "sbicard.com", "sbilife.co.in", "sbimf.com"), ("state bank of india", "sbi"), ("sbi", "onlinesbi", "statebank")),
    Official("HDFC Bank", ("hdfcbank.com", "hdfcbank.net", "hdfc.bank.in", "hdfclife.com", "hdfcergo.com", "hdfcfund.com", "hdfcsec.com"), ("hdfc",), ("hdfc", "hdfcbank")),
    Official("ICICI Bank", ("icicibank.com", "icici.bank.in", "icicidirect.com", "iciciprulife.com", "icicilombard.com"), ("icici",), ("icici", "icicibank")),
    Official("Axis Bank", ("axisbank.com", "axis.bank.in"), ("axis bank",), ("axisbank",)),
    Official("Kotak Mahindra Bank", ("kotak.com", "kotak.bank.in"), ("kotak",), ("kotak",)),
    Official("Punjab National Bank", ("pnb.co.in", "pnb.bank.in"), ("punjab national bank", "pnb"), ("pnb", "punjabnational")),
    Official("Bank of Baroda", ("bankofbaroda.com", "bankofbaroda.co.in", "bankofbaroda.bank.in"), ("bank of baroda",), ("bankofbaroda",)),
    Official("Income Tax Department", ("incometax.gov.in", "incometaxindia.gov.in"), ("income tax",), ("incometax", "itdepartment")),
    Official("UIDAI (Aadhaar)", ("uidai.gov.in",), ("uidai", "aadhaar", "aadhar"), ("uidai", "aadhaar", "aadhar")),
    Official("IRCTC", ("irctc.co.in",), ("irctc",), ("irctc",)),
    Official("NPCI (UPI)", ("npci.org.in",), ("npci",), ("npci",)),
    Official("EPFO", ("epfindia.gov.in",), ("epfo", "provident fund"), ("epfo", "epfindia")),
    Official("Paytm", ("paytm.com", "paytmbank.com", "paytmmoney.com"), ("paytm",), ("paytm",)),
    Official("PhonePe", ("phonepe.com",), ("phonepe",), ("phonepe",)),
    Official("Amazon", ("amazon.in", "amazon.com", "amazonpay.in"), ("amazon",), ("amazon",)),
    Official("Flipkart", ("flipkart.com",), ("flipkart",), ("flipkart",)),
)
# Registries open only to vetted bodies: Indian government (gov.in, nic.in) and licensed banks (bank.in).
VETTED_SUFFIXES = {"gov.in": "an Indian government body", "nic.in": "an Indian government body", "bank.in": "a licensed Indian bank"}

_RESULT = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)([^;]*)", re.IGNORECASE)
_PROP = re.compile(r"\b(header\.d|header\.i|header\.from|smtp\.mailfrom)\s*=\s*([^\s;]+)", re.IGNORECASE)


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].strip().strip(">").casefold() if "@" in address else ""


def _within(domain: str, parent: str) -> bool:
    return domain == parent or domain.endswith(f".{parent}")


def _official_for(domain: str) -> Official | None:
    return next((item for item in OFFICIALS if any(_within(domain, own) for own in item.domains)), None)


def _vetted(domain: str) -> str | None:
    return next((what for suffix, what in VETTED_SUFFIXES.items() if _within(domain, suffix)), None)


def _distance(a: str, b: str) -> int:
    """Edit distance, enough to catch hdfcbamk.com or rbi.0rg.in."""
    row = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        prev, row[0] = row[0], i
        for j, y in enumerate(b, 1):
            prev, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, prev + (x != y))
    return row[-1]


def _imitated(domain: str) -> Official | None:
    """An official sender a domain borrows the name of, or is one or two letters away from."""
    if not domain or _official_for(domain):
        return None
    registered = registered_domain(domain) or domain
    parts = [part for part in re.split(r"[.\-_\d]+", domain) if part]
    for item in OFFICIALS:
        if any(part == token or (len(token) >= 4 and token in part) or (part.startswith(token) and len(part) > len(token) + 2) for part in parts for token in item.tokens):
            return item
        if any(0 < _distance(registered, own) <= 2 for own in item.domains):
            return item
    return None


def _named(display: str) -> Official | None:
    lower = display.casefold()
    return next((item for item in OFFICIALS if any(re.search(rf"\b{re.escape(name)}\b", lower) for name in item.names)), None)


def _auth(headers) -> dict[str, list[tuple[str, dict[str, str]]]]:
    """Each method's results with their properties, from every Authentication-Results header."""
    found: dict[str, list[tuple[str, dict[str, str]]]] = {}
    for header in headers.get_all("Authentication-Results", []) + headers.get_all("ARC-Authentication-Results", []):
        for method, result, rest in _RESULT.findall(str(header)):
            props = {key.casefold(): value.strip("\"'<>").casefold() for key, value in _PROP.findall(rest)}
            found.setdefault(method.casefold(), []).append((result.casefold(), props))
    return found


def _aligned(value: str, domain: str) -> bool:
    other = _domain(value) if "@" in value else value
    return bool(other) and (registered_domain(other) or other) == (registered_domain(domain) or domain)


_LINK = re.compile(r"https?://([A-Za-z0-9.-]+)", re.IGNORECASE)


def _link_domains(raw: str) -> list[str]:
    """The registered domains the email's links point to, most frequent first. Tracking redirects count as theirs."""
    body = raw.replace("\r\n", "\n").split("\n\n", 1)[-1].replace("=\n", "")
    counts: dict[str, int] = {}
    for host in _LINK.findall(body):
        domain = registered_domain(host.casefold().rstrip(".")) or host.casefold()
        counts[domain] = counts.get(domain, 0) + 1
    return [domain for domain, _ in sorted(counts.items(), key=lambda item: -item[1])][:8]


def _verdict_words(auth, dmarc, dkim, spf, domain: str) -> str:
    """What the receiving mail server recorded about the From domain, in words."""
    if not auth:
        return "No record from a receiving mail server (the email may have been pasted without its headers)."
    parts = []
    for name, found in (("DMARC", dmarc), ("DKIM signed by the sender's domain", dkim), ("SPF for the sender's domain", spf)):
        if found:
            parts.append(f"{name} {found[0][0]}")
    return f"For {domain}: " + (", ".join(parts) if parts else "no result covers this domain") + "."


def check_sender(raw: str) -> SenderCheck | None:
    """None when there is no From address to judge."""
    head = raw.replace("\r\n", "\n").split("\n\n", 1)[0]
    headers = HeaderParser().parsestr(head + "\n\n")
    name, address = parseaddr(str(headers.get("From", "")))
    domain = _domain(address)
    if not domain:
        return None
    official, vetted = _official_for(domain), _vetted(domain)
    auth = _auth(headers)
    dmarc = [(result, props) for result, props in auth.get("dmarc", []) if not props.get("header.from") or _aligned(props["header.from"], domain)]
    dkim = [(result, props) for result, props in auth.get("dkim", []) if _aligned(props.get("header.d") or props.get("header.i", ""), domain)]
    spf = auth.get("spf", [])
    # SPF covers the bounce address, which a mail service often owns (amazonses.com): it only vouches for the From
    # domain when the two align.
    spf_own = [(result, props) for result, props in spf if _aligned(props.get("smtp.mailfrom", ""), domain)]
    passed = any(result == "pass" for result, _ in dmarc) or any(result == "pass" for result, _ in dkim)
    failed = any(result in ("fail", "reject", "quarantine") for result, _ in dmarc) or (
        not passed and any(result in ("fail", "softfail") for result, _ in spf + dkim)
    )
    how = "DMARC" if any(result == "pass" for result, _ in dmarc) else "DKIM" if passed else None
    replies = [_domain(item) for _, item in getaddresses([str(value) for value in headers.get_all("Reply-To", [])])]
    replies_off = sorted({item for item in replies if item and not _aligned(item, domain)})
    claimed = _named(name) or _imitated(domain)
    base = {"address": address, "display_name": name, "domain": domain, "authenticated": passed, "auth_seen": bool(auth),
            "server_verdict": _verdict_words(auth, dmarc, dkim, spf_own, domain), "reply_to": sorted({item for item in replies if item}),
            "link_domains": _link_domains(raw)}

    who = official.name if official else vetted
    if (official or vetted) and passed and not replies_off:
        return SenderCheck(status="verified", official=who, method=how, why=f"Sent by {who}: the receiving mail server confirmed {domain} sent it ({how} passed).", **base)
    if (official or vetted) and failed:
        return SenderCheck(status="spoofed", official=who, strength="strong",
                           why=f"It shows {domain}, {who}'s address, but the receiving mail server found {domain} did not send it. The sender is forged.", **base)
    if official and replies_off:
        return SenderCheck(status="impersonation", official=official.name, strength="strong",
                           why=f"It comes from {official.name}'s address, but replies go to {', '.join(replies_off)}, which isn't theirs.", **base)
    if claimed and not official and not vetted:
        real = " or ".join(claimed.domains[:2])
        lookalike = _imitated(domain) is not None
        why = (f"The address {domain} imitates {claimed.name}, whose real email comes from {real}." if lookalike
               else f"The sender calls itself {name.strip()!r} but writes from {domain}, not {claimed.name}'s {real}.")
        return SenderCheck(status="impersonation", official=claimed.name, strength="strong", why=why, **base)
    if official or vetted:
        why = (f"It shows {who}'s address ({domain}), but there is no record that their mail server sent it. "
               "Download the email as .eml (in Gmail: ⋮ → Download message) and check it again to confirm the sender.")
        return SenderCheck(status="unconfirmed", official=who, strength="context", why=why, **base)
    return SenderCheck(status="ordinary", why=f"Sent from {domain}, which doesn't claim to be a bank, a government body or a payment service.", **base)
