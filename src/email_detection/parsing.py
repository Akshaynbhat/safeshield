"""Parse a raw email (RFC 5322 / MIME, as in .eml files and mbox entries) into the parts the email model reads.

Static only: links are never opened, attachments are never run or decoded beyond their names, and HTML bodies are read by
src/html_detection/dom.py. Malformed messages never raise; whatever could be read is returned with ``problems`` noted.
"""

from __future__ import annotations

import email
import email.policy
import mailbox
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from email.header import decode_header, make_header
from email.message import Message
from email.utils import getaddresses, parseaddr
from pathlib import Path

from src.html_detection.dom import read_html

MAX_RAW_BYTES = 5_000_000
MAX_BODY_CHARS = 100_000
URL_IN_TEXT = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'()\[\]{}]{2,2000}")
_AUTH_RESULT = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
_DOMAIN = re.compile(r"@([A-Za-z0-9.-]+)")


@dataclass
class EmailLink:
    url: str
    text: str = ""  # the link's display text in an HTML body; empty for a bare address in plain text
    in_html: bool = False


@dataclass
class ParsedEmail:
    subject: str = ""
    from_name: str = ""
    from_address: str = ""
    reply_to: list[str] = field(default_factory=list)
    return_path: str = ""
    to_count: int = 0
    date: str = ""
    message_id: str = ""
    received_count: int = 0
    auth: dict[str, str] = field(default_factory=dict)  # spf / dkim / dmarc -> pass, fail, softfail, none, ...
    body: str = ""
    html_body: bool = False
    links: list[EmailLink] = field(default_factory=list)
    forms_in_body: int = 0
    attachments: list[str] = field(default_factory=list)
    content_types: list[str] = field(default_factory=list)
    x_mailer: str = ""
    problems: list[str] = field(default_factory=list)

    @property
    def from_domain(self) -> str:
        return domain_of(self.from_address)


def domain_of(address: str) -> str:
    found = _DOMAIN.search(address or "")
    return found.group(1).casefold().strip(".") if found else ""


def _text(value: object) -> str:
    """A header as readable text: MIME encoded-words (=?UTF-8?B?...?=) are decoded, so a subject reads as written."""
    if value is None:
        return ""
    try:
        raw = str(value)
    except Exception:  # noqa: BLE001 - a broken header is read as empty
        return ""
    if "=?" in raw:
        try:
            return str(make_header(decode_header(raw))).strip()
        except Exception:  # noqa: BLE001, S110 - an unreadable encoding keeps the raw text
            pass
    return raw.strip()


def _decode(part: Message) -> str:
    try:
        payload = part.get_payload(decode=True)
    except Exception:  # noqa: BLE001
        payload = None
    if not isinstance(payload, bytes):
        raw = part.get_payload()
        return raw if isinstance(raw, str) else ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, "replace")
    except (LookupError, TypeError):
        return payload.decode("utf-8", "replace")


def parse_message(message: Message) -> ParsedEmail:
    parsed = ParsedEmail()
    try:
        parsed.subject = _text(message.get("Subject"))[:1000]
        name, address = parseaddr(_text(message.get("From")))
        parsed.from_name, parsed.from_address = name[:300], address.casefold()[:300]
        parsed.reply_to = [address.casefold() for _, address in getaddresses([_text(v) for v in message.get_all("Reply-To", [])]) if address][:5]
        parsed.return_path = parseaddr(_text(message.get("Return-Path")))[1].casefold()
        parsed.to_count = len(getaddresses([_text(v) for v in message.get_all("To", []) + message.get_all("Cc", [])]))
        parsed.date = _text(message.get("Date"))[:100]
        parsed.message_id = _text(message.get("Message-ID"))[:300]
        parsed.received_count = len(message.get_all("Received", []))
        parsed.x_mailer = _text(message.get("X-Mailer") or message.get("User-Agent"))[:200]
        for header in message.get_all("Authentication-Results", []) + message.get_all("ARC-Authentication-Results", []):
            for method, result in _AUTH_RESULT.findall(_text(header)):
                parsed.auth.setdefault(method.casefold(), result.casefold())
        received_spf = _text(message.get("Received-SPF")).split(" ", 1)[0].casefold()
        if received_spf and "spf" not in parsed.auth:
            parsed.auth["spf"] = received_spf
    except Exception as error:  # noqa: BLE001
        parsed.problems.append(f"headers: {type(error).__name__}")

    plain, html = [], []
    try:
        parts = list(message.walk()) if message.is_multipart() else [message]
    except Exception as error:  # noqa: BLE001
        parts = [message]
        parsed.problems.append(f"structure: {type(error).__name__}")
    for part in parts[:200]:
        try:
            kind = part.get_content_type()
        except Exception:  # noqa: BLE001
            kind = "text/plain"
        parsed.content_types.append(kind)
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = _text(part.get("Content-Disposition")).casefold()
        if filename or disposition.startswith("attachment"):
            parsed.attachments.append(_text(filename)[:200] or kind)
            continue
        if kind == "text/plain":
            plain.append(_decode(part))
        elif kind == "text/html":
            html.append(_decode(part))
    if html:
        parsed.html_body = True
        for chunk in html:
            dom = read_html(chunk)
            parsed.links += [EmailLink(link.href, link.text, True) for link in dom.links if link.href and not link.href.startswith(("#", "mailto:", "cid:"))]
            parsed.forms_in_body += len([form for form in dom.forms if form.method != "script"])
            if not plain:
                plain.append(dom.text)
    body = "\n".join(plain)[:MAX_BODY_CHARS]
    parsed.body = body
    seen = {link.url for link in parsed.links}
    for found in URL_IN_TEXT.findall(body):
        url = found.rstrip(".,;:!?")
        if url not in seen:
            parsed.links.append(EmailLink(url))
            seen.add(url)
    parsed.links = parsed.links[:200]
    return parsed


def parse_bytes(raw: bytes | str | None) -> ParsedEmail:
    """Parse one raw message. Never raises; empty input gives an empty ParsedEmail with a problem noted."""
    if not raw:
        result = ParsedEmail()
        result.problems.append("empty message")
        return result
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "replace")
    truncated = len(raw) > MAX_RAW_BYTES
    try:
        message = email.message_from_bytes(raw[:MAX_RAW_BYTES], policy=email.policy.compat32)
    except Exception as error:  # noqa: BLE001
        result = ParsedEmail(body=raw[:MAX_BODY_CHARS].decode("utf-8", "replace"))
        result.problems.append(f"unparseable: {type(error).__name__}")
        return result
    parsed = parse_message(message)
    if truncated:
        parsed.problems.append("truncated")
    if not parsed.body and not parsed.subject and not message.keys():
        # Pasted text with no headers: read it all as the body.
        parsed.body = raw[:MAX_BODY_CHARS].decode("utf-8", "replace")
        parsed.links = [EmailLink(url.rstrip(".,;:!?")) for url in URL_IN_TEXT.findall(parsed.body)][:200]
    return parsed


def iter_mbox(path: Path) -> Iterator[tuple[str, bytes]]:
    """Each message of an mbox file as (key, raw bytes). Unreadable entries are skipped, not fatal."""
    box = mailbox.mbox(str(path), create=False)
    try:
        for key in box.iterkeys():
            try:
                yield str(key), box.get_bytes(key)
            except Exception:  # noqa: BLE001, S112 - one unreadable message never stops the rest
                continue
    finally:
        box.close()
