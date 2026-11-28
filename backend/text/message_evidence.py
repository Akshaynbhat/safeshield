"""Plain facts about a message that the scam model can't see, for the fused scam score.

The model masks every link, number and phone before it reads a message, so it can't tell
"federalbank.co.in" from "federalbank-kyc.xyz", or notice that a message only sends people to their
branch. Each fact here is something a person can check in the message. None is proof either way.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from backend.text.analysis import _BRANDS
from backend.text.domains import registered_domain
from backend.text.host_kind import SHORTENER, USER_CONTENT, VETTED, host_kind
from backend.text.message import extract_urls
from backend.text.scams import STRONG, find_signs
from backend.text.url_model import normalize, popular_domain

_OFFICIAL = {domain for domains in _BRANDS.values() for domain in domains}
_BRANCH = re.compile(
    r"\b(?:visit|go to|contact|drop by|walk into|reach|nearest|home|base|jaake|jakar|jaakar)\b[^.!?\n]{0,40}\b(?:branch|office|store|centre|center)\b"
    r"|\b(?:branch|shakha)\s+(?:me|mein|la|ki|ku|e|te)\b|\bofficial\s+(?:mobile\s+)?(?:app|website|site)\b|शाखा|\bbranch में\b",
    re.IGNORECASE,
)
_WARNS = re.compile(
    r"\b(?:do not|don't|never|dont|not)\s+(?:share|disclose|give|click|pay)\b|\bnever asks?\b|\bwill not ask\b|\b(?:share|click)\s+(?:na|mat|mat kar\w*|na kar\w*)\b"
    r"|शेयर न करें|साझा न करें|किसी को न",
    re.IGNORECASE,
)
_PHONE = re.compile(r"(?<![\w.])(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")
_DONE = re.compile(
    r"\b(?:debited|credited|delivered|dispatched|shipped|processed successfully|is successful|successful(?:ly)?|received|booked|confirmed|recharged|paid)\b|\bho gaya\b|हो गया",
    re.IGNORECASE,
)


# What a scam needs from its reader: somewhere to go, someone to answer, something to send, or something to fear or want.
_HOOK = re.compile(
    r"<[A-Z_]+>|https?:|www\.|\b[\w-]{1,63}\.(?:com|in|net|co|info|xyz|me|ly|gl|app|link|org|top|click|site|online|apk|uk|us)\b|\d{4,}|@\w|[*#]\d|[₹$£€%]",
    re.IGNORECASE,
)
_SUBJECT = re.compile(
    r"\b(?:call|click|visit|sms|txt|text|dial|reply|send|share|pay\w*|paid|update|verify|download|install|log ?in|register|apply|contact|whatsapp|telegram"
    r"|submit|recharge|transfer|deposit|claim|link|confirm|invest\w*|earn\w*|win|won|winner|buy|sell|offer|free|cash\w*|money|rs|rupees?|lakhs?|crores?|inr"
    r"|dollars?|loan|credit\w*|debit\w*|bank\w*|account|a/c|acct|card|kyc|pan|aadha?ar|otp|pin|password|upi|paytm|phonepe|gpay|sim|block\w*|suspend\w*"
    r"|expire\w*|prize|lottery|reward|gift|bonus|refund|tax|bill|fee|charges?|fine|overdue|due|police|court|legal|case|arrest|parcel|courier|delivery|package|order"
    r"|customs|job|work from home|salary|hiring|scheme|profit|returns?|trading|crypto|bitcoin|emergency|accident|hospital|new number|urgent\w*|immediately"
    r"|government|govt|subsid\w*|group|join|app|double|mlm)\b",
    re.IGNORECASE,
)
_WORD = re.compile(r"[^\W\d_]{2,}")
# A demand a reader can act on: codes, identity documents, an account to be blocked, an app to install, an amount.
# Widened on 26 November 2026 from the development half, where real scams about PAN, Aadhaar, KYC and blocked net banking
# had no link or number.
_SPECIFIC = re.compile(
    r"\b(?:otp|pin|password|passcode|cvv|card number|apk|anydesk|teamviewer|quicksupport|screen ?shar\w*|rs\.? ?\d+|inr ?\d+|\d+ ?(?:lakh|lac|crore|k)\b"
    r"|e-?kyc|kyc|pan ?(?:card|no\b|number)|aadha?a?r|net ?banking|block(?:ed)?|suspend(?:ed)?|deactivat\w*|legal action|register|install|download)\b"
    r"|ओटीपी|पिन|पासवर्ड|रुपये|रुपए|लाख|केवाईसी|पैन|आधार|ब्लॉक",
    re.IGNORECASE,
)
_MIN_WORDS = 3


def nothing_asked(text: str) -> bool:
    """True for a message with nothing in it a scam could use: no link, number, money, account, prize, threat or request.

    The model reads some work chat ("Power went down, wifi disconnected") as a scam. This is true of 70% of real Indian chats,
    and of 0 of 54 real Indian scams, 0 of 357 written ones and 41 of 822 from abroad, most of those an opening line such as
    "is it still available?". Only for text wholly in plain Latin letters, as the words are English and look-alike letters
    could hide them.
    """
    if any(ch.isalpha() and not ch.isascii() for ch in text):
        return False
    return not _HOOK.search(text) and not _SUBJECT.search(text)


def has_specifics(text: str) -> bool:
    """Whether the message holds something to act on: a link, a number, an amount, a handle, or a request for a code."""
    return bool(_HOOK.search(text) or _SPECIFIC.search(text))


def too_little(text: str) -> bool:
    """Fewer than three words once links, numbers and phones are taken out. The model scores those by the gaps left."""
    from backend.text.scam_classifier import mask

    bare = re.sub(r"<[A-Z_]+>", " ", mask(text))
    # Scripts without spaces between words, and Indian vowel signs, make word counts too low, so length counts as well.
    return len({word.casefold() for word in _WORD.findall(bare)}) < _MIN_WORDS and len(re.sub(r"[\W\d_]", "", bare)) < 12


@dataclass(frozen=True)
class MessageEvidence:
    strong_rule: bool
    weak_rule: bool
    # Every link is on a domain we list as a brand's own, a restricted registry or a popular operator's own site.
    only_known_links: bool
    # A link that is on a shortener, a page anyone can publish, or a domain we know nothing about.
    unknown_link: bool
    phone: bool
    points_to_branch: bool
    warns_reader: bool
    reports_done: bool


def known_link(url: str) -> bool:
    host, _ = normalize(url)
    kind = host_kind(url).kind
    if not host or kind in (SHORTENER, USER_CONTENT):
        return False
    return kind == VETTED or registered_domain(host) in _OFFICIAL or popular_domain(host) is not None


def evidence(text: str) -> MessageEvidence:
    signs = find_signs(text).signs
    urls = extract_urls(text)
    known = [known_link(url) for url in urls]
    return MessageEvidence(
        strong_rule=any(sign.strength == STRONG for sign in signs) or len(signs) >= 2,
        weak_rule=len(signs) == 1 and signs[0].strength != STRONG,
        only_known_links=bool(urls) and all(known),
        unknown_link=bool(urls) and not all(known),
        phone=bool(_PHONE.search(text)),
        points_to_branch=bool(_BRANCH.search(text)),
        warns_reader=bool(_WARNS.search(text)),
        reports_done=bool(_DONE.search(text)),
    )


NAMES = tuple(MessageEvidence.__dataclass_fields__)


def vector(found: MessageEvidence) -> list[float]:
    return [float(value) for value in asdict(found).values()]
