"""One entry point for message text, whatever channel it came from.

A message reaches TrustFeed typed into the form, read from a screenshot by OCR, read from
video frames, or transcribed from speech. Each piece keeps its source, so a finding can say
where its words came from, and OCR text is marked as possibly misread.

Links written inside the message are extracted here too, because a scam SMS usually carries
its link in the body rather than in a separate field.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

USER_TEXT = "user_text"
SCREENSHOT_OCR = "screenshot_ocr"
VIDEO_OCR = "video_ocr"
SPEECH = "speech_transcript"
LINKED_NOTE = "linked_note"
SOURCE_LABELS = {
    USER_TEXT: "the text you entered",
    SCREENSHOT_OCR: "text read from the screenshot",
    VIDEO_OCR: "text read from video frames",
    SPEECH: "speech in the media",
    LINKED_NOTE: "the note the link opens",
}
# Below this mean OCR confidence (0-100) the words may well be misread. The reader knows Latin script only: on rendered
# Hindi screenshots it was 58 to 90.4, on English ones 98.9 or more, and 91 to 97 after heavy JPEG re-saving.
LOW_OCR_CONFIDENCE = 91.0
# Small and blurred pictures lose the spaces between words while the reader stays confident: at 240 pixels wide it was 97%
# sure, and 10 of 20 scams read Low. Mean letters per word is 4.4 on clean pictures, 12 at 240 pixels, 6.8 on simulated
# photos, and above 6.5 in 0.4% of real messages.
RUN_TOGETHER = 6.5
# Two or more tokens this long, making a third of the tokens, fired on 2 of 1,733 typed messages in the development half.
LONG_TOKEN = 16
# Enough that a few genuine links put first can't push a risky one out.
MAX_EXTRACTED_URLS = 20

# A scheme or "www." makes a link explicit. A bare host needs a path or a TLD that is
# commonly used in links, so "e.g." or "Rs.500" is never read as a domain.
_EXPLICIT = re.compile(r"\b(?:https?://|www\.)[^\s<>\"'`]+", re.IGNORECASE)
_BARE = re.compile(
    r"(?<![@\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|in|net|org|info|xyz|top|click|link|live|online|site|shop|store|app|io|co|me|ly|gl|cc|tk|ml|ga|cf|gq|"
    r"icu|cfd|sbs|rest|buzz|cam|quest|lol|work|support|help|bank|vip|win|biz|pro|club|today|digital|services|tech|"
    r"page|us|uk|ru|cn)"
    r"(?:/[^\s<>\"'`]*)?)(?![\w-])",
    re.IGNORECASE,
)
_WANTED_NAME = re.compile(
    r"kyc|bank|pay|upi|login|verif|reward|refund|secure|update|account|wallet|card|loan|paytm|phonepe|amazon|flipkart|google|whatsapp|sbi|yono|hdfc|icici"
    r"|axis|kotak|pnb|jio|airtel|bsnl|uidai|aadhaa?r|epfo|irctc|lic|rbi|netflix|paypal|microsoft|apple|meesho|myntra|fedex|dhl|indiapost|tax|gov",
    re.IGNORECASE,
)
_TRAILING = ".,;:!?)]}'\"…"
_NEXT_SCHEME = re.compile(r"(?<=\]\()(?=https?://)", re.IGNORECASE)
# Endings that are also words, so "in 3 Days.Click here" is a new sentence and not the site days.click. Only a plain word before
# the ending, and no path. A name a scammer would want, such as "hdfckyc.Click", is still read as a link.
_SENTENCE_START = re.compile(
    r"^[A-Za-z]+\.(?:Click|Shop|Store|Online|Live|Link|App|Me|Co|Us|Work|Support|Help|Bank|Win|Club|Today|Services|Page|Site|Info|Pro|Top|In)$"
)
# OCR often splits "https ://" or inserts spaces after the scheme.
_OCR_SCHEME_GAP = re.compile(r"\b(https?)\s*:\s*/\s*/\s*", re.IGNORECASE)


@dataclass(frozen=True)
class Segment:
    source: str
    text: str
    # Mean OCR confidence from 0 to 100. None for typed text and speech.
    confidence: float | None = None

    @property
    def uncertain(self) -> bool:
        return self.confidence is not None and (self.confidence < LOW_OCR_CONFIDENCE or run_together(self.text))


def run_together(text: str) -> bool:
    """Whether the spaces between Latin words were lost. Links are left out, as they hold none.

    Digits and punctuation split run-together words into short pieces ("Rs2,340.00debitedfromA/cXX1234on"), so long
    unbroken tokens count too. Until 26 November 2026 they didn't, and a photo of a genuine debit alert read High.
    """
    bare = _EXPLICIT.sub(" ", text)
    words = re.findall(r"[A-Za-z]+", bare)
    if len(words) >= 3 and sum(map(len, words)) / len(words) > RUN_TOGETHER:
        return True
    tokens = [token for token in bare.split() if re.search("[A-Za-z]", token)]
    long = [token for token in tokens if len(token) >= LONG_TOKEN]
    return len(long) >= 2 and len(long) * 3 >= len(tokens)


def _clean_url(raw: str) -> str | None:
    url = raw.rstrip(_TRAILING)
    if not url.lower().startswith(("http://", "https://")):
        url = f"http://{url}"
    try:
        host = (urlsplit(url).hostname or "").casefold()
    except ValueError:
        # A stray bracket reads as a broken IPv6 address. Until 26 November 2026 this raised and the request failed (500).
        return None
    if "." not in host or len(host) > 253:
        return None
    return url


# Query names that redirectors use for where they send you: google.com/url?q=, l.facebook.com/l.php?u=, ?redirect=.
_FORWARD_PARAMS = {"url", "u", "q", "to", "target", "dest", "destination", "redirect", "redirect_url", "redirect_uri", "next", "continue", "goto", "link", "out"}


def inner_link(url: str) -> str | None:
    """The address a link forwards to, when its query carries one, decoded. None when it carries none.

    Until 26 November 2026 google.com/url?q=<phishing> was judged by google.com alone, and read Low with trust 90 offline.
    """
    try:
        query = urlsplit(url).query
    except ValueError:
        return None
    for key, value in parse_qsl(query):
        # Decoded once by parse_qsl; a second time for an address encoded twice.
        target = unquote(value) if value.lower().startswith(("http%3a", "https%3a")) else value
        if key.casefold() in _FORWARD_PARAMS and target.lower().startswith(("http://", "https://")):
            return _clean_url(target)
    return None


def extract_urls(text: str) -> list[str]:
    """Links written in a message, in order, without repeats. A bare host is given http://."""
    text = _OCR_SCHEME_GAP.sub(lambda match: f"{match.group(1)}://", text)
    found: list[tuple[int, str]] = []
    taken: list[tuple[int, int]] = []
    for match in _EXPLICIT.finditer(text):
        # "[https://bank.in](http://phish.xyz)" is one run of characters holding two links: each is read on its own.
        offset = match.start()
        for piece in _NEXT_SCHEME.split(match.group(0)):
            if piece:
                found.append((offset, piece.rstrip("[(")))
                offset += len(piece)
        taken.append(match.span())
    for match in _BARE.finditer(text):
        if any(start <= match.start() < end for start, end in taken):
            continue
        if _SENTENCE_START.match(match.group(1)) and not _WANTED_NAME.search(match.group(1).split(".")[0]):
            continue
        found.append((match.start(), match.group(1)))
    urls: list[str] = []
    for _, raw in sorted(found):
        url = _clean_url(raw)
        if url and url not in urls:
            urls.append(url)
    return urls[:MAX_EXTRACTED_URLS]


def unwrap_lines(lines: list[str]) -> str:
    """Join OCR lines the way a chat bubble wraps them: with spaces, and with no space after a
    line-end hyphen, so "sbi-" + "kyc-update.xyz" reads "sbi-kyc-update.xyz". A newline would
    end a sentence for the rules and split links in two."""
    text = ""
    for line in (item.strip() for item in lines):
        if not line:
            continue
        if not text:
            text = line
        elif text.endswith("-") and line[:1].isalnum():
            text += line
        else:
            text += f" {line}"
    return text


def ocr_segments(extracted_text: dict[str, list[dict[str, Any]]] | None, *, is_video: bool) -> list[Segment]:
    """Turn the media module's OCR lines into one segment, with the mean confidence of the lines."""
    lines = [line for line in (extracted_text or {}).get("ocr", []) if str(line.get("text", "")).strip()]
    if not lines:
        return []
    confidences = [float(line["confidence"]) for line in lines if line.get("confidence") is not None]
    mean = round(sum(confidences) / len(confidences), 1) if confidences else None
    return [Segment(VIDEO_OCR if is_video else SCREENSHOT_OCR, unwrap_lines([str(line["text"]) for line in lines]), mean)]


def speech_segments(extracted_text: dict[str, list[dict[str, Any]]] | None) -> list[Segment]:
    parts = [str(item.get("text", "")).strip() for item in (extracted_text or {}).get("speech", [])]
    joined = " ".join(part for part in parts if part)
    return [Segment(SPEECH, joined)] if joined else []


def combined_text(segments: list[Segment]) -> str:
    return "\n".join(segment.text for segment in segments if segment.text.strip())


def source_of(quote: str, segments: list[Segment]) -> str:
    """Which segment a quoted finding came from. Typed text wins a tie, as it is read exactly."""
    needle = quote.casefold().strip()
    for segment in segments:
        if needle and needle in segment.text.casefold():
            return segment.source
    return segments[0].source if segments else USER_TEXT
