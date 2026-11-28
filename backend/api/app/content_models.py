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

# An email pasted with its headers: a block of "Name: value" lines up to the first blank line, two or more of them, one
# From or Subject. Gmail's "Show original" puts dozens of Received, ARC and DKIM lines before From, so the whole block
# is read (29 November 2026). Until then only the first 25 lines were, and such an email was taken as plain text.
_FIELD = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*:")
_KEY = re.compile(r"^(from|subject):", re.IGNORECASE)


def _models_on() -> bool:
    return os.getenv("TRUST_MODELS", "on").casefold() != "off"


def looks_like_email(text: str | None) -> bool:
    if not text:
        return False
    fields, key = 0, False
    for line in text.lstrip().splitlines()[:2000]:
        if not line.strip():
            break
        if line[:1] in " \t" and fields:
            continue
        if not _FIELD.match(line):
            return False
        fields += 1
        key = key or bool(_KEY.match(line))
    return fields >= 2 and key


def email_body_text(raw: str) -> str:
    """Subject and body of an email, for the scam-message checks (they read text, not headers)."""
    from src.email_detection.parsing import parse_bytes

    parsed = parse_bytes(raw)
    return clean_body(f"{parsed.subject}\n\n{parsed.body}")[:20_000]


# Marketing mail pads its preview line with invisible characters, often left as entities (&nbsp;&zwnj; hundreds of
# times). The wording models and the AI read that as text, so it is removed (29 November 2026).
_INVISIBLE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad\u034f]+")


def clean_body(text: str) -> str:
    import html

    # Entities wrapped across lines by the mail's line length (&nb + newline + sp;) are joined first.
    text = re.sub(r"&([A-Za-z]{0,8})\r?\n([A-Za-z]{0,8};)", r"&\1\2", text)
    text = html.unescape(html.unescape(text))
    text = _INVISIBLE.sub("", text).replace("\u00a0", " ")
    text = re.sub(r"[ \t]{2,}", " ", text)
    text = re.sub(r"(?m)^[ \t]+$", "", text)
    return re.sub(r"\n\s*\n(\s*\n)+", "\n\n", text).strip()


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
