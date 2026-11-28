"""What the email model reads, the same in training and in the app.

Two parts:
- ``model_text``: subject, sender name and body, with addresses, links, numbers and the corpora's own fingerprints masked.
  The corpora differ by era and mailbox (Enron 2000-2002 office mail, SpamAssassin 2002-2003, Nazario's own inbox
  2004-2025), so anything that only says which corpus a message came from is masked, or the model would learn the corpus.
- ``engineered``: link, sender-consistency, attachment and wording facts. Header facts that most corpora don't have at all
  (authentication results, Received chains) are kept out of the model and shown as evidence only.
"""

from __future__ import annotations

import math
import re
from urllib.parse import urlsplit

from src.email_detection.parsing import ParsedEmail, domain_of

EMAIL = re.compile(r"[\w.+'-]+@[\w-]+(?:\.[\w-]+)+")
URL = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
NUMBER = re.compile(r"\d+")
# Lotus Notes addresses and routing lines in Enron mail, e.g. "John Smith/HOU/ECT@ECT".
NOTES_ADDRESS = re.compile(r"(?i)\b[\w .'-]{1,40}/(?:[a-z]{2,6}/){1,3}[a-z]{2,6}(?:@[a-z]{2,6})?\b")
SOURCE_TERMS = re.compile(r"(?i)\b(?:enron\w*|monkey\.org|monkey|jose|nazario|spamassassin|zzzz\w*|ect|hou|corp|ees|ena|jmason|exmh|razor|spamd|ilug|linux\.ie)\b")
SPACE = re.compile(r"\s+")
# Header-style lines inside a body (quoted replies, forwarded mail, RSS-to-email items). Their layout differs by corpus,
# so they are removed before the model reads the text.
BODY_HEADER_LINE = re.compile(r"(?im)^[ >]*(?:url|date|from|sent|to|cc|bcc|subject|reply-to|x-[\w-]+)\s*:.*$")

URGENCY = ("urgent", "immediately", "within 24 hours", "within 48 hours", "as soon as possible", "action required", "final notice",
           "expire", "expires", "expired", "suspend", "suspended", "deactivat", "terminate", "limited time", "last warning", "asap")
CREDENTIALS = ("password", "verify your", "verification", "confirm your", "login", "log in", "sign in", "username", "credentials",
               "account details", "security question", "one-time", "otp", "pin", "unlock", "reactivate", "validate")
PAYMENT = ("invoice", "payment", "billing", "bank", "credit card", "wire transfer", "refund", "transaction", "paypal", "tax", "irs",
           "bitcoin", "gift card", "overdue", "remittance", "beneficiary")
THREAT = ("unauthorized", "unusual activity", "suspicious activity", "compromised", "locked", "restricted", "blocked", "breach",
          "legal action", "penalty")
GENERIC_GREETING = ("dear customer", "dear user", "dear client", "dear member", "dear account holder", "dear valued", "dear sir/madam",
                    "hello user", "dear beneficiary")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc"}
FREE_MAIL = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "mail.com", "gmx.com", "yandex.com", "protonmail.com",
             "live.com", "msn.com", "icloud.com", "mail.ru", "qq.com", "163.com", "rediffmail.com"}
RISKY_ATTACHMENTS = (".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".jar", ".html", ".htm", ".shtml", ".iso", ".img", ".zip", ".rar",
                     ".7z", ".docm", ".xlsm", ".lnk", ".hta", ".svg", ".one")
BRANDS = ("paypal", "apple", "microsoft", "office 365", "office365", "outlook", "amazon", "netflix", "google", "facebook", "instagram",
          "whatsapp", "dhl", "fedex", "ups", "usps", "chase", "wells fargo", "bank of america", "citibank", "hsbc", "docusign",
          "dropbox", "adobe", "linkedin", "ebay", "coinbase", "binance", "sbi", "hdfc", "icici", "irs", "hmrc", "metamask")

FEATURE_NAMES = [
    "log_body_chars", "log_subject_chars", "n_links", "n_link_domains", "links_display_mismatch", "links_to_ip", "links_shortened",
    "links_with_at", "links_off_sender_domain", "links_http_only", "html_body", "forms_in_body", "n_attachments", "risky_attachment",
    "reply_to_mismatch", "return_path_mismatch", "display_name_brand_mismatch", "display_name_has_address", "free_mail_sender",
    "urgency", "credentials", "payment", "threat", "generic_greeting", "brand_mentions", "exclamations", "caps_ratio",
    "subject_urgency", "subject_caps_ratio", "click_here",
]


def mask(text: str) -> str:
    text = BODY_HEADER_LINE.sub(" ", text)
    text = NOTES_ADDRESS.sub(" ", text)
    text = EMAIL.sub(" emailtoken ", text)
    text = URL.sub(" urltoken ", text)
    text = SOURCE_TERMS.sub(" ", text)
    text = NUMBER.sub("0", text)
    return SPACE.sub(" ", text).strip()


def model_text(parsed: ParsedEmail, max_chars: int = 20_000) -> str:
    """Subject, sender name and body, masked. The same function feeds training and the app."""
    name = parsed.from_name if "@" not in parsed.from_name else ""
    return mask(f"{parsed.subject} \n {name} \n {parsed.body[:max_chars]}").casefold()


def _host(url: str) -> str:
    candidate = url if "://" in url else "http://" + url
    try:
        return (urlsplit(candidate).hostname or "").casefold().rstrip(".")
    except ValueError:
        return ""


def _base(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _count(text: str, words: tuple[str, ...]) -> int:
    return sum(text.count(word) for word in words)


def _caps_ratio(text: str) -> float:
    letters = [char for char in text if char.isalpha()]
    return sum(char.isupper() for char in letters) / len(letters) if letters else 0.0


def engineered(parsed: ParsedEmail) -> dict[str, float]:
    body = parsed.body[:50_000]
    lower = f"{parsed.subject}\n{body}".casefold()
    subject = parsed.subject.casefold()
    sender = parsed.from_domain
    sender_base = _base(sender) if sender else ""
    hosts = [_host(link.url) for link in parsed.links]
    mismatch = 0
    for link, host in zip(parsed.links, hosts, strict=True):
        shown = _host(link.text) if link.in_html and re.search(r"[a-z0-9-]+\.[a-z]{2,}", link.text.casefold()) else ""
        if shown and host and _base(shown) != _base(host):
            mismatch += 1
    reply_domains = {domain_of(address) for address in parsed.reply_to}
    return_domain = domain_of(parsed.return_path)
    name = parsed.from_name.casefold()
    brand_in_name = any(brand in name for brand in BRANDS)
    attachments = [item.casefold() for item in parsed.attachments]
    words = max(1, len(lower.split()))
    values = {
        "log_body_chars": math.log1p(len(body)),
        "log_subject_chars": math.log1p(len(parsed.subject)),
        "n_links": min(len(parsed.links), 50),
        "n_link_domains": min(len({host for host in hosts if host}), 30),
        "links_display_mismatch": min(mismatch, 10),
        "links_to_ip": sum(bool(re.fullmatch(r"[\d.]+|\[[0-9a-f:]+\]", host)) for host in hosts if host),
        "links_shortened": sum(_base(host) in SHORTENERS or host in SHORTENERS for host in hosts),
        "links_with_at": sum("@" in link.url.split("?", 1)[0] for link in parsed.links if "://" in link.url),
        "links_off_sender_domain": sum(bool(host and sender_base and _base(host) != sender_base) for host in hosts) / max(1, len(hosts)),
        "links_http_only": sum(link.url.casefold().startswith("http://") for link in parsed.links) / max(1, len(parsed.links)),
        "html_body": float(parsed.html_body),
        "forms_in_body": min(parsed.forms_in_body, 5),
        "n_attachments": min(len(attachments), 10),
        "risky_attachment": float(any(item.endswith(RISKY_ATTACHMENTS) for item in attachments)),
        "reply_to_mismatch": float(bool(reply_domains and sender and any(_base(domain) != sender_base for domain in reply_domains if domain))),
        "return_path_mismatch": float(bool(return_domain and sender and _base(return_domain) != sender_base)),
        "display_name_brand_mismatch": float(brand_in_name and not any(brand.replace(" ", "") in sender for brand in BRANDS if brand in name)),
        "display_name_has_address": float("@" in name),
        "free_mail_sender": float(sender in FREE_MAIL),
        "urgency": min(_count(lower, URGENCY), 20),
        "credentials": min(_count(lower, CREDENTIALS), 20),
        "payment": min(_count(lower, PAYMENT), 20),
        "threat": min(_count(lower, THREAT), 20),
        "generic_greeting": float(any(greeting in lower for greeting in GENERIC_GREETING)),
        "brand_mentions": min(sum(brand in lower for brand in BRANDS), 10),
        "exclamations": min(lower.count("!") / words * 100, 20),
        "caps_ratio": _caps_ratio(body[:5000]),
        "subject_urgency": float(any(word in subject for word in URGENCY)),
        "subject_caps_ratio": _caps_ratio(parsed.subject),
        "click_here": float("click here" in lower or "click below" in lower or "click the link" in lower),
    }
    return {name: float(values[name]) for name in FEATURE_NAMES}


def vector(parsed: ParsedEmail) -> list[float]:
    values = engineered(parsed)
    return [values[name] for name in FEATURE_NAMES]


def indicators(parsed: ParsedEmail) -> list[str]:
    """Plain-language security facts for the result screen. Evidence for a person, not part of the score."""
    facts = engineered(parsed)
    out = []
    if facts["links_display_mismatch"]:
        out.append(f"{int(facts['links_display_mismatch'])} link(s) show one address but go to another.")
    if facts["reply_to_mismatch"]:
        out.append("Replies go to a different domain from the sender's.")
    if facts["return_path_mismatch"]:
        out.append("The bounce address (Return-Path) is on a different domain from the sender's.")
    if facts["display_name_brand_mismatch"]:
        out.append(f"The sender's name ({parsed.from_name[:60]}) names a brand its address doesn't belong to.")
    if facts["links_to_ip"]:
        out.append("A link goes to a bare IP address.")
    if facts["links_shortened"]:
        out.append("A link is shortened, hiding where it goes.")
    if facts["risky_attachment"]:
        out.append("It has an attachment of a kind often used to deliver malware or fake sign-in pages.")
    if facts["forms_in_body"]:
        out.append("The email itself contains a form.")
    failed = [method.upper() for method, result in parsed.auth.items() if result in ("fail", "softfail", "permerror")]
    if failed:
        out.append(f"Sender authentication failed: {', '.join(failed)}.")
    if facts["generic_greeting"]:
        out.append("It opens with a generic greeting instead of your name.")
    if facts["credentials"] and facts["urgency"]:
        out.append("It asks for account or sign-in details under time pressure.")
    return out
