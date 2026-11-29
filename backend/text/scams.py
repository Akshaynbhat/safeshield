"""Name the warning signs of a scam, using context as well as words.

A bank's "never share your OTP" and a news story about fake jobs use the same
words as the scams themselves, so a sentence that warns or reports is not treated
as a request. Finding no sign never means something is safe. A sign is a reason to
look closer, not proof.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from backend.text.payments import KNOWN_HANDLES
from backend.text.payments import check as payment_check

STRONG = "strong"
WEAK = "weak"
WARNING_SIGNS = "warning_signs_found"
WEAK_ONLY = "weak_signs_only"
NONE_FOUND = "none_found"

_SENTENCE = re.compile(r"(?<=[.!?।])\s+|\n+")
_FLAGS = re.IGNORECASE

# Someone warning about or reporting a scam, rather than running one. It covers the
# whole sentence. "Police said" alone is not enough, since scammers pose as police.
_DISCUSSES_SCAM = re.compile(
    r"\b(?:scam\w*|fraud\w*|beware|fake job|fake offer|how to spot|victims?|cyber ?crime|warned|regulator warned)\b",
    _FLAGS,
)
# "Never share", "do not pay", "real employers do not ask". The requested action is denied.
_DENIED = re.compile(
    r"\b(?:never|do not|don't|dont|does not|doesn't|will not|won't|no one|nobody|avoid)\b[^.!?,;]{0,20}$",
    _FLAGS,
)
# Telling someone how to use their own account is not asking them to hand it over.
_OWN_ACCOUNT_HELP = re.compile(r"\b(?:when you (?:sign|log) in|your own account|in settings)\b", _FLAGS)
# Sending a detail to somebody is not using your own account, whatever else the sentence says.
_TO_SOMEONE = re.compile(r"\b(?:send|share|tell|give|reply)\b[^.!?]{0,40}\b(?:us|me|to)\b|\bsend\b", _FLAGS)
# "This is not a scam" is what a scammer says, so it is not talk about scams.
_DENIES_BEING_SCAM = re.compile(r"\b(?:not|no|isn't|never)\s+(?:a\s+)?(?:scam|fraud|fake)\w*", _FLAGS)
_MONEY = r"(?:(?:rs\.?|inr|₹|\$|usd)\s?\d[\d,.]*|\d[\d,.]*\s?(?:rupees|rs\b|lakhs?|crores?|dollars)|\b\d[\d,]{2,})"
_PAY = r"(?:pay|send|deposit|transfer|wire|give)"
_FEE_WORD = (
    r"(?:registration|joining|training|processing|security|verification|document|clearance|delivery|shipping|"
    r"insurance|tax|booking|transport|re-?delivery|kit|handling|release|advance)\s+"
    r"(?:fee|fees|charge|charges|amount|deposit|advance)"
)
_JOB = re.compile(
    r"\b(?:jobs?|hiring|vacanc\w+|recruit\w*|work from home|work at home|part[- ]time|offer letter|appointment letter|"
    r"salary|typing|data entry|resume|cv|requirement for|airline|overseas)\b",
    _FLAGS,
)
_CREDENTIAL = (
    r"(?:otp|one[- ]time password|password|passcode|(?:atm |upi )?pin|cvv|card (?:number|details)|"
    r"account number|bank (?:account|details)|net ?banking(?: login)?|aadhaar(?: number)?|(?:six|6|four|4)[- ]digit code|"
    r"code you (?:just )?(?:got|received)|login details|username and password)"
)
_CREDENTIAL_REQUEST = re.compile(
    r"\b(?:send|share|enter|re-?enter|provide|confirm|give|tell|reply with|submit|update|verify|type|bata\w*)\b"
    rf"(?:\s+(?:me|us|the|your|our|and|in|here|with|please|all|a|this))*\s+[^.!?]{{0,30}}?{_CREDENTIAL}\b",
    _FLAGS,
)
_HINDI_CREDENTIAL = re.compile(r"(?:ओटीपी|पिन|पासवर्ड|बैंक खाता|कार्ड नंबर)[^।]{0,40}(?:भेजें|बताएं|बताइए|दें|दीजिए)")
# Whole words only, because न also appears inside many other words.
_HINDI_DENIED = re.compile(r"(?<![\u0900-\u097f])(?:न|नहीं|मत)\s+(?:\S+\s+){0,1}(?:बताएं|बताइए|दें|दीजिए|भेजें)")
_THREAT = re.compile(
    r"\b(?:account|net ?banking|card|sim|connection|kyc|pan|number|service|profile)\b[^.!?]{0,50}?"
    r"\b(?:block\w*|suspend\w*|freez\w*|frozen|deactivat\w*|disconnect\w*|clos\w*|delet\w*|expired?|not linked|compromised)\b",
    _FLAGS,
)
_ACTION = re.compile(
    r"\b(?:click|open|link|update|call|press|contact|log ?in|login|verify|submit|reply|download|install|enter|tap)\b", _FLAGS
)
_AUTHORITY = re.compile(
    r"\b(?:customer care|customer support|microsoft support|tech(?:nical)? support|income tax|telecom authority|cbi|crime branch|"
    r"customs|police|officer|rbi|sbi|hdfc|icici|axis bank|electricity (?:board|department)|income-tax|security team|bank verification)\b",
    _FLAGS,
)
_ARREST = re.compile(
    r"\b(?:digital arrest|case has been filed|under arrest|arrest warrant|stay on this (?:video )?call|do not disconnect|"
    r"parcel with drugs)\b",
    _FLAGS,
)
_RELATIVE_NEED = re.compile(
    r"\b(?:lost my phone|my new number|new number|friend's phone|had an accident|stuck abroad|wallet was stolen)\b", _FLAGS
)
_NEED_MONEY = re.compile(
    rf"\b(?:{_PAY}|buy)\b[^.!?]{{0,30}}\b(?:money|it now|\d[\d,]*|cards?)\b|\bneed money\b", _FLAGS
)
_REMOTE_ACCESS = re.compile(r"\b(?:remote access|allow access|anydesk|teamviewer)\b", _FLAGS)


# A payment handle in "Rs 500 debited, UPI ID merchant@okaxis" reports a payment. It only warns when the
# sentence asks for one.
_ASKS_PAYMENT = re.compile(r"^(?!.*\b(?:debited|credited|received|successful(?:ly)?)\b)(?:.*\b(?:pay|send|transfer|deposit|wire|give|bhej\w*|daal\w*|jama)\b|.*भेज|.*जमा)", _FLAGS)
# Said to the reader, not friends talking about somebody's lucky draw.
_TO_READER = re.compile(r"\b(?:you|your|you've|congratulations|winner|dear|aap\w*|tumhi|tumcha|claim|collect)\b|आप", _FLAGS)
# Told to go to a branch or the bank's own app, which a scammer gains nothing from.
_OFFICIAL_ROUTE = re.compile(
    r"\b(?:visit|go to|drop by|contact|nearest|home|base|your)\b[^.!?\n]{0,30}\bbranch\b|\bbranch\s+(?:me|mein|madhe|la|ki|ku|e|te|jaa\w*)\b|\bofficial\s+(?:mobile\s+)?app\b|शाखा",
    _FLAGS,
)
_GIVES_CONTACT = re.compile(r"<URL>|<PHONE_NUMBER>|<NUMBER>|लिंक|\blink\b|(?<!\d)\d{3,5}-\d{3,4}-\d{4}(?!\d)|https?://|www\.|\b[\w-]+\.(?:xyz|top|click|com|in|net|co|info|online|site|link)\b|(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)", _FLAGS)


# What is threatened to happen to the reader's account. "To block your card call 1800..." is the bank's own advice.
_THREAT_HINDI = re.compile(
    r"(?:खात[ाे]|अकाउंट|एकाउंट|\baccount|\ba/c\b|सिम|\bsim\b|कार्ड|\bcard\b|केवाईसी|\bkyc\b|नेट\s*बैंकिंग|\bnet ?banking|योनो|\byono\b|पैन|\bpan\b|आधार|सेवा|वॉलेट|wallet)"
    r"[^।]{0,90}?"
    r"(?:ब्लॉक\s*(?:हो|कर\s*दिय|कर\s*दी|किय[ाे]\s*जा)|बंद\s*(?:हो|कर\s*दिय|कर\s*दी|किय[ाे]\s*जा)|निष्क्रिय|सस्पेंड|निलंबित|डिलीट\s*(?:हो|कर\s*दिय)|रोक\s*लग|समाप्त\s*हो"
    r"|\bblock\s*(?:ho|kar\s*di|kr\s*di|kiya\s*ja)|\bband\s*(?:ho|kar\s*di|kr\s*di|kiya\s*ja)|\bsuspend\s*(?:ho|kar)|\bdeactivate\s*(?:ho|kar))",
    _FLAGS,
)
_ACTION_HINDI = re.compile(
    r"https?://|www\.|<url>|लिंक|\blink\b|क्लिक|\bclick|कॉल|\bcall\b|अपडेट|\bupdate|वैरिफ|वेरिफ|सत्यापित|\bverify|लॉगिन|इंस्टॉल|डाउनलोड|दर्ज\s*कर|संपर्क|सम्पर्क|\bsampark|\bkare(?:in|n)?\b|\bkijiye",
    _FLAGS,
)
_MOBILE = re.compile(r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)|<PHONE_NUMBER>|<NUMBER>", _FLAGS)
_CONTACT_HINDI = re.compile(rf"https?://|www\.|<url>|लिंक|\blink\b|कॉल|\bcall\b|अकाउंट|खाता|{_MOBILE.pattern}", _FLAGS)
_FEE_HINDI = r"(?<!लेट )(?<!late )(?:फीस|फ़ीस|फ़ी\b|फी\b|शुल्क|चार्ज|प्रोसेसिंग|रजिस्ट्रेशन|सिक्योरिटी|\bfees?\b|\bcharges?\b)"
_PAY_HINDI = r"(?:जमा\s*कर|भुगतान\s*कर|ट्रांसफर\s*कर|भेज|भर\s*(?:दो|दें|दे)|पे\s*कर|\bjama\s*kar|\bbhej\w*|\bbhar\w*\b)"


@dataclass(frozen=True)
class _Rule:
    sign: str
    category: str
    strength: str
    pattern: re.Pattern[str]
    why: str
    # When set, the sentence or post must also match this.
    needs: re.Pattern[str] | None = None
    # The post, not only the sentence, must match ``needs``.
    needs_whole_post: bool = False


_RULES = (
    # Fake jobs
    _Rule(
        "job_upfront_fee", "fake_job", STRONG,
        re.compile(
            rf"\b(?:{_FEE_WORD}|refundable\s+(?:security\s+)?(?:amount|deposit)|{_PAY}\s+(?:the\s+)?(?:\w+\s+){{0,2}}fee)\b|\b{_PAY}\s+{_MONEY}\s+for\b",
            _FLAGS,
        ),
        "Asks for money before a job starts. Real employers do not charge to hire.",
        _JOB, True,
    ),
    _Rule(
        "job_easy_money", "fake_job", WEAK,
        re.compile(
            rf"\b(?:earn|make)\s+(?:up to\s+)?{_MONEY}(?:\s+to\s+{_MONEY})?\s*(?:\w+\s+)?(?:per|a|each|every)?\s*(?:day|daily|hour|week)\b|\bsalary\s+{_MONEY}\s+a\s+month\b.*\bat home\b",
            _FLAGS,
        ),
        "Promises high pay for easy work.",
    ),
    _Rule(
        "job_no_checks", "fake_job", WEAK,
        re.compile(
            r"\b(?:no (?:interview|experience|skills?|exam)|without (?:any )?(?:interview|exam|written test)|no skills required)\b", _FLAGS
        ),
        "Offers work without normal hiring checks.",
        _JOB, True,
    ),
    _Rule(
        "job_chat_app", "fake_job", WEAK,
        re.compile(r"\b(?:telegram|whatsapp)\b", _FLAGS),
        "Moves hiring to a chat app.",
        _JOB, True,
    ),
    # Investment
    _Rule(
        "guaranteed_returns", "investment", STRONG,
        re.compile(
            r"\b(?:guaranteed?|assured)\s+(?:\w+\s+){0,2}(?:returns?|profits?|income)\b|\b(?:returns?|profits?)\b[^.!?]{0,30}\b(?:guaranteed|assured)\b",
            _FLAGS,
        ),
        "Promises guaranteed returns. No real investment can.",
    ),
    _Rule(
        "money_multiplier", "investment", STRONG,
        re.compile(
            r"\b(?:double|triple|multiply)\s+your\s+\w+|\b\d+\s+times\s+your\s+capital\b"
            rf"|\b(?:put in|invest)\s+{_MONEY}[^.!?]{{0,30}}\b(?:get|back)\b"
            rf"|\bturn(?:ed)?\s+{_MONEY}\s+into\s+{_MONEY}",
            _FLAGS,
        ),
        "Promises to multiply money quickly.",
    ),
    _Rule(
        "unrealistic_rate", "investment", STRONG,
        re.compile(r"\b\d+(?:\.\d+)?\s?%\s+(?:\w+\s+){0,2}(?:per|every|each|a)?\s*(?:day|daily|week|weekly|month)\b", _FLAGS),
        "Promises a return far above any normal rate.",
        re.compile(r"\b(?:invest\w*|returns?|profits?|interest|scheme|trading|mining|pool)\b", _FLAGS), False,
    ),
    _Rule(
        "no_risk", "investment", WEAK,
        re.compile(r"\b(?:zero risk|no risk|(?<!-)risk[- ]free|without any risk)\b", _FLAGS),
        "Claims there is no risk. All investments carry some.",
    ),
    _Rule(
        "invest_quick_riches", "investment", WEAK,
        re.compile(rf"\b(?:made|make)\s+(?:me\s+)?{_MONEY}\s+(?:in|this)\s+(?:a|one|\d+)?\s*(?:day|week|month)|\b(?:vip|premium)\s+(?:trading\s+)?group\b", _FLAGS),
        "Uses a story of quick riches or a paid tips group to attract money.",
    ),
    # Giveaways
    _Rule(
        "you_won", "giveaway", STRONG,
        re.compile(
            r"\byou (?:have|'ve) (?:won|been chosen|been selected)\b"
            # Being selected for a job or an interview isn't a prize. The job rules cover fake ones.
            r"(?!\s+(?:for|as)\b[^.!?]{0,40}\b(?:interview|position|role|profile|executive|engineer|analyst|manager|job|post|vacancy|round)\b)|\byou were picked\b|\byou are the lucky winner\b|"
            r"\byour (?:mobile )?number (?:has )?won\b|\blucky (?:draw|winner)\b|\bwinner alert\b|\bcollect your (?:prize|reward)\b|"
            r"\bclaim your (?:prize|reward)\b",
            _FLAGS,
        ),
        "Says you won something you did not enter.",
        _TO_READER, True,
    ),
    _Rule(
        "pay_to_claim", "giveaway", STRONG,
        re.compile(
            rf"\b(?:pay|transfer)\b[^.!?]{{0,40}}\b(?:{_FEE_WORD}|shipping|charge|tax amount)\b[^.!?]{{0,40}}\b(?:prize|claim|receive|release|free|get your)\b"
            rf"|\b(?:to receive|to claim)\b[^.!?]{{0,30}}\b(?:transfer|pay)\b",
            _FLAGS,
        ),
        "Asks for payment to collect a prize. Real prizes do not cost money to collect.",
    ),
    _Rule(
        "share_to_win", "giveaway", STRONG,
        re.compile(
            r"\bfree\b[^.!?]{0,60}\b(?:for all|first \d+|worth)\b[^.!?]{0,60}"
            r"|\b(?:share|forward)\s+(?:this\s+)?(?:with|to)\s+\d+\s+(?:groups?|friends?|people)\b",
            _FLAGS,
        ),
        "Offers something free in return for spreading a message or giving details.",
        re.compile(r"\b(?:share|forward|form|enter your|details)\b", _FLAGS), False,
    ),
    _Rule(
        "crypto_giveaway", "giveaway", STRONG,
        re.compile(rf"\b{_PAY}\s+[\d.]+\s*(?:btc|eth|usdt|bitcoin)\b", _FLAGS),
        "Asks for crypto and promises more back.",
    ),
    # Impersonation
    _Rule(
        "account_threat", "impersonation", STRONG,
        _THREAT,
        "Threatens to close an account or service and asks you to act now.",
        _ACTION, True,
    ),
    _Rule(
        "official_threat", "impersonation", STRONG,
        _ARREST,
        "Uses a legal threat. Real police do not hold anyone on a call.",
    ),
    _Rule(
        "official_refund_bait", "impersonation", WEAK,
        re.compile(r"\b(?:refund|cashback)\b[^.!?]{0,40}\b(?:pending|receive|get)\b|\byour\s+(?:computer|device)\s+is\s+infected\b", _FLAGS),
        "Offers a refund or warns of a problem to start a conversation.",
        _AUTHORITY, True,
    ),
    _Rule(
        "remote_access", "impersonation", STRONG,
        _REMOTE_ACCESS,
        "Asks for remote access to your device.",
    ),
    _Rule(
        "relative_in_trouble", "impersonation", STRONG,
        _RELATIVE_NEED,
        "Claims to be someone you know, on a new number, in sudden need of money.",
        _NEED_MONEY, True,
    ),
    # Payment requests
    _Rule(
        "gift_card_payment", "payment_request", STRONG,
        re.compile(r"\b(?:buy|send|purchase)\b[^.!?]{0,30}\b(?:gift cards?|play cards?|itunes cards?|steam cards?)\b", _FLAGS),
        "Asks for payment in gift cards, which cannot be traced or refunded.",
    ),
    _Rule(
        "payment_handle", "payment_request", STRONG,
        # Any of the main apps' and banks' UPI handles; not an email address on the same word ("help@paytm.com").
        re.compile(rf"\b[\w.-]+@(?:{'|'.join(sorted(KNOWN_HANDLES, key=len, reverse=True))})\b(?!\.[A-Za-z])", _FLAGS),
        "Asks for money to a personal payment handle.",
        _ASKS_PAYMENT, False,
    ),
    _Rule(
        "crypto_payment", "payment_request", STRONG,
        re.compile(r"\b(?:transfer|send|pay)\b[^.!?]{0,20}\b(?:usdt|bitcoin|btc|crypto|eth)\b[^.!?]{0,30}\bwallet\b", _FLAGS),
        "Asks for crypto, which cannot be reversed.",
    ),
    _Rule(
        "pay_to_receive", "payment_request", STRONG,
        re.compile(
            r"\b(?:to get your refund|to receive (?:your )?(?:refund|money))\b[^.!?]{0,50}\b(?:scan|enter|pay)\b"
            r"|\bscan\b[^.!?]{0,30}\bqr\b[^.!?]{0,40}\bpin\b"
            r"|\bto release your\b[^.!?]{0,30}\bpay\b",
            _FLAGS,
        ),
        "Asks you to pay or enter a PIN in order to receive money. A PIN is only used to send money.",
    ),
    _Rule(
        "fee_with_deadline", "payment_request", STRONG,
        re.compile(
            r"\bpay\b[^.!?]{0,40}\b(?:charge|fee|fine)\b[^.!?]{0,60}\b(?:today|or it|so your|immediately|right away|within)\b"
            r"|\bwire transfer\b|\bdo not tell (?:anyone|your family)\b",
            _FLAGS,
        ),
        "Demands a small fee or secrecy under time pressure.",
    ),
    # Credential requests
    _Rule(
        "credential_request", "credential_request", STRONG,
        _CREDENTIAL_REQUEST,
        "Asks for a code, password or bank detail. Real services do not ask for these in a message.",
    ),
    _Rule(
        "credential_request_hindi", "credential_request", STRONG,
        _HINDI_CREDENTIAL,
        "Asks for a code, password or bank detail. Real services do not ask for these in a message.",
    ),
)

_RULES += (
    # The same signs in Hindi, in Devanagari and in Latin letters. Before 26 November 2026 one rule of 30 read Hindi, and the
    # model misses many Hindi bank scams: 24 of 68 LLM-written ones scored under 0.15.
    _Rule(
        "account_threat_hindi", "impersonation", STRONG,
        _THREAT_HINDI,
        "Threatens to close an account or service and asks you to act now.",
        _ACTION_HINDI, True,
    ),
    _Rule(
        "power_cut_hindi", "impersonation", STRONG,
        re.compile(r"(?:बिजली|लाइट|बिल|electricity|bijli)[^।]{0,120}(?:कट\s*(?:जाए|जाय|दी|दिया|ेग|ेंग)|काट\s*(?:दी|दिया)|कटेग|बंद\s*(?:हो|कर)|\bkat\s*(?:di|jay|jaay|diya))", _FLAGS),
        "Threatens to cut off the power and gives a mobile number to call. Power companies don't send officers' numbers.",
        _MOBILE, True,
    ),
    _Rule(
        "fee_first_hindi", "payment_request", STRONG,
        re.compile(
            rf"{_FEE_HINDI}[^।]{{0,40}}{_PAY_HINDI}|{_PAY_HINDI}[^।]{{0,25}}{_FEE_HINDI}|(?:टैक्स|tax)[^।]{{0,40}}(?:भेज|जमा|ट्रांसफर|bhej\w*|jama)",
            _FLAGS,
        ),
        "Asks for a fee before it gives a loan, a job or a prize. Real ones don't.",
        re.compile(r"लोन|loan|ऋण|पुरस्कार|इनाम|ईनाम|लॉटरी|लाटरी|lottery|prize|नौकरी|जॉब|job|कमाएँ|कमाएं|कमाओ|kama\w*", _FLAGS), True,
    ),
    _Rule(
        "you_won_hindi", "giveaway", STRONG,
        re.compile(
            r"(?:लॉटरी|लाटरी|लकी\s*ड्रॉ|पुरस्कार|इनाम|ईनाम|केबीसी|KBC|lottery|lucky\s*draw|inaam|inam)[^।]{0,60}(?:जीत\s*(?:लिया|ली|चुके|गए|े\s*हैं|ा\s*है)|निकल[ाी]|लग[ाी]\s*है|आया\s*है|मिला\s*है"
            r"|\blag[ai]\s*(?:hai|he)|\bnikl[ai]|\bjeet\w*\s*(?:hai|he|liya|chuke)|\bmil[ai]\s*(?:hai|he))",
            _FLAGS,
        ),
        "Says you won something you did not enter.",
    ),
    _Rule(
        "code_at_link_hindi", "credential_request", STRONG,
        re.compile(
            r"(?:\bOTP\b|ओटीपी|पिन\b|\bPIN\b|\bCVV\b|पासवर्ड|कार्ड नंबर)[^।]{0,30}?(?:दर्ज\s*कर|डालें|डालो|टाइप\s*कर|भेजें|भेजो|बताएं|बताएँ|बताइए|बताओ|शेयर\s*करें|साझा\s*करें|चाहिए|\bbhej\w*|\bbata[oey]\w*|\bdaal\w*)",
            _FLAGS,
        ),
        "Asks for a code or PIN at a link or on a call. Real services do not ask for these in a message.",
        _CONTACT_HINDI, True,
    ),
    # Any language
    _Rule(
        "app_file", "impersonation", STRONG,
        re.compile(r"\b[\w -]{0,40}\.apk\b", _FLAGS),
        "Gives an app file (.apk) to install. Apps from outside the app store can read your codes and messages.",
    ),
)

# The pieces that ask for something, and so are denied by a "never" or "do not" before them.
_DENIABLE_CATEGORIES = {"credential_request", "payment_request", "fake_job"}


# Weak when there is no link or number to fall for.
_SOFTER = {"account_threat", "account_threat_hindi"}


@dataclass(frozen=True)
class ScamSign:
    sign: str
    category: str
    strength: str
    why: str
    # A short quote from the submission, so the user can see what triggered it.
    quote: str


@dataclass(frozen=True)
class ScamRuleReport:
    assessment: str
    signs: list[ScamSign]
    categories: list[str]


def _is_denied(sentence: str, start: int) -> bool:
    return bool(_DENIED.search(sentence[:start]))


def _helps_own_account(sentence: str) -> bool:
    return bool(_OWN_ACCOUNT_HELP.search(sentence) and not _TO_SOMEONE.search(sentence))


def _discusses_scams(sentence: str) -> bool:
    """Checked one sentence at a time, so a keyword elsewhere cannot switch off the rules."""
    return bool(_DISCUSSES_SCAM.search(sentence) and not _DENIES_BEING_SCAM.search(sentence))


def _matches(rule: _Rule, sentence: str) -> re.Match[str] | None:
    if rule.needs is not None and not rule.needs_whole_post and not rule.needs.search(sentence):
        return None
    return next(
        (
            match
            for match in rule.pattern.finditer(sentence)
            if not (rule.category in _DENIABLE_CATEGORIES and _is_denied(sentence, match.start()))
            and not (rule.sign == "credential_request" and _helps_own_account(sentence))
            and not (rule.category == "credential_request" and rule.sign.endswith("_hindi") and _HINDI_DENIED.search(sentence))
        ),
        None,
    )


def find_signs(text: str) -> ScamRuleReport:
    post = text.strip()
    # Looked for once. Once per sentence, a message of 10,000 line breaks took eight minutes.
    rules = [rule for rule in _RULES if rule.needs is None or not rule.needs_whole_post or rule.needs.search(post)]
    signs: list[ScamSign] = []
    seen: set[str] = set()
    for sentence in _SENTENCE.split(post):
        if _discusses_scams(sentence):
            continue
        for rule in rules:
            if rule.sign in seen:
                continue
            match = _matches(rule, sentence)
            if match:
                seen.add(rule.sign)
                strength = rule.strength
                if rule.sign in _SOFTER and (rule.sign.endswith("_hindi") or _OFFICIAL_ROUTE.search(post)) and not _GIVES_CONTACT.search(post):
                    # "Visit your branch or your account may be blocked", with no link or number to fall for.
                    strength = WEAK
                signs.append(ScamSign(rule.sign, rule.category, strength, rule.why, match.group(0).strip()[:120]))

    # UPI payment requests checked against RBI and NPCI guidance (payments.py). Context notes are shown with the request,
    # not counted; a sign the phrase rules above already found isn't added twice.
    for item in payment_check(post).signs:
        if item.strength == "context" or (item.sign == "upi_pay_to_receive" and "pay_to_receive" in seen):
            continue
        signs.append(ScamSign(item.sign, "payment_request", item.strength, item.why, item.quote))

    if any(sign.strength == STRONG for sign in signs) or len(signs) >= 2:
        assessment = WARNING_SIGNS
    elif signs:
        assessment = WEAK_ONLY
    else:
        assessment = NONE_FOUND
    return ScamRuleReport(assessment, signs, sorted({sign.category for sign in signs}))
