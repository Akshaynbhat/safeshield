"""Safety recommendations tied to what the checks actually found.

Each recommendation names the finding that calls for it, so none is shown without a reason.
Reporting channels are Indian public services: the National Cyber Crime Helpline 1930 and
cybercrime.gov.in for money lost or details shared, and Sanchar Saathi's Chakshu for suspected
fraud calls and messages.
"""

from __future__ import annotations

from backend.api.app.models import (
    LinkAnalysis,
    SafetyRecommendation,
    ScamAnalysis,
    UnifiedRisk,
)
from backend.text.scams import WARNING_SIGNS

_FLAG_LINE = 0.3

_BY_CATEGORY: dict[str, tuple[str, str]] = {
    "credential_request": (
        "Never share an OTP, PIN, password, CVV or card number. Banks and services never ask for these by message or call.",
        "The message asks for a code, password or bank detail",
    ),
    "payment_request": (
        "Do not pay, scan a QR code or approve a UPI request. A UPI PIN is only ever needed to send money, never to receive it.",
        "The message asks for a payment",
    ),
    "impersonation": (
        "Do not call numbers or open links from the message. Contact the organisation using the number on your card, bill or its official website.",
        "The message claims to be from a bank, authority or someone you know",
    ),
    "fake_job": (
        "Do not pay any registration, training or security fee for a job. Genuine employers do not charge to hire.",
        "The message is a job offer that asks for money or skips normal hiring",
    ),
    "investment": (
        "Do not invest through a message, chat group or app you were sent. Check that the firm is registered with SEBI or RBI first.",
        "The message promises guaranteed or unusually high returns",
    ),
    "giveaway": (
        "Do not pay a fee or share details to claim a prize. A real prize never costs money to collect.",
        "The message says you won something",
    ),
}


def build_recommendations(
    scam: ScamAnalysis | None, link: LinkAnalysis | None, unified: UnifiedRisk | None
) -> list[SafetyRecommendation]:
    found: list[SafetyRecommendation] = []
    flagged = {item.name for item in (unified.components if unified else []) if item.counted and (item.score or 0) >= _FLAG_LINE}
    if scam is not None:
        for category in scam.categories:
            if category in _BY_CATEGORY:
                action, because = _BY_CATEGORY[category]
                found.append(SafetyRecommendation(id=f"scam-{category}", action=action, because=f"{because}.", priority="urgent"))
        if scam.scam_score is not None and scam.scam_score >= 0.5 and not scam.categories:
            found.append(
                SafetyRecommendation(
                    id="scam-model",
                    action="Treat the message as a likely scam: do not reply, pay, or share personal details.",
                    because=f"Its scam risk score is {scam.scam_score * 100:.0f} out of 100, though no specific rule matched.",
                    priority="urgent",
                )
            )
    if link is not None and ("link" in flagged or link.assessment == WARNING_SIGNS):
        reasons = "; ".join(item.why for item in link.signs[:2]) or "The link checks found warning signs."
        found.append(
            SafetyRecommendation(
                id="link-avoid",
                action="Do not open the link or enter any details on it. Type the organisation's official address yourself instead.",
                because=reasons,
                priority="urgent",
            )
        )
    if link is not None and link.address_unjudgeable:
        where = "a short link, which hides where it goes" if link.host_kind == "shortener" else f"a page on {link.host_operator}, where anyone can publish"
        advice = SafetyRecommendation(
            id="link-unjudgeable",
            action="Don't enter a code, password, card number or ID on it unless you asked for the link from someone you know. Ask the sender through another channel first.",
            because=f"The link is {where}, so its address can't show who made it.",
        )
        if not found:
            # Nothing was found wrong, so this replaces the general advice rather than raising an alarm.
            return [advice]
        found.append(advice)
    if found:
        found.append(
            SafetyRecommendation(
                id="report-1930",
                action="If you already paid or shared a code or password, call your bank at once to block the card or UPI, then call 1930 or report at cybercrime.gov.in.",
                because="Money and details are easiest to recover in the first hours after a fraud.",
                priority="urgent",
            )
        )
        found.append(
            SafetyRecommendation(
                id="report-chakshu",
                action="Report the sender on Sanchar Saathi (Chakshu), then block and delete the message. Do not forward it.",
                because="Reports help stop the number or link reaching others.",
            )
        )
    elif unified is not None:
        found.append(
            SafetyRecommendation(
                id="no-signs",
                action="No specific warning sign was found, but if the message asks for money, codes or urgent action, verify it through an official channel first.",
                because="Finding no warning sign does not show a message is safe.",
            )
        )
    return found
