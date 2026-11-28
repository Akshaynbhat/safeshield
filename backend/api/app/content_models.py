"""The email model and the website HTML model inside the app (src/email_detection, src/html_detection).

Both run on this machine and send nothing out. Their readings are shown with a result and can hold it above Low, but are
not scored into it (risk._content_model): neither has been measured on this app's own submissions. TRUST_MODELS=off turns
them off with the other local models, and EMAIL_CLASSIFIER=off / HTML_CLASSIFIER=off turn each off alone.
"""

from __future__ import annotations

import os
import re
from dataclasses import asdict

from backend.api.app.models import EmailAnalysis, PageAnalysis

# Two or more header lines in the first lines of a message, one of them From or Subject: an email pasted with its headers.
_HEADER = re.compile(r"(?im)^(from|to|subject|date|reply-to|return-path|received|message-id|mime-version|content-type)\s*:")
_KEY = re.compile(r"(?im)^(from|subject)\s*:")


def _models_on() -> bool:
    return os.getenv("TRUST_MODELS", "on").casefold() != "off"


def looks_like_email(text: str | None) -> bool:
    if not text:
        return False
    head = "\n".join(text.lstrip().splitlines()[:25])
    return len(_HEADER.findall(head)) >= 2 and bool(_KEY.search(head))


def email_body_text(raw: str) -> str:
    """Subject and body of an email, for the scam-message checks (they read text, not headers)."""
    from src.email_detection.parsing import parse_bytes

    parsed = parse_bytes(raw)
    return f"{parsed.subject}\n\n{parsed.body}".strip()[:20_000]


def read_email(raw: str) -> EmailAnalysis | None:
    if not _models_on():
        return None
    from src.email_detection import inference

    verdict = asdict(inference.classify(raw))
    verdict.pop("features", None)
    return EmailAnalysis(**verdict)


def read_page(html: str, url: str | None) -> PageAnalysis | None:
    if not _models_on():
        return None
    from src.html_detection import inference

    verdict = asdict(inference.classify(html, url))
    verdict.pop("features", None)
    return PageAnalysis(**verdict)
