"""Turn the scam rules and the scam-message model into an API record.

Both read every text channel of a submission: typed text, text read from a screenshot or video
frames, and speech. Each rule finding records which channel its words came from.

The rules explain *why* (an exact quote and a reason). The score combines the model with evidence the
model can't see, and lists what moved it.
The older phishing-email model is no longer used here: on held-out real messages it flagged far
more legitimate messages than the scam-message model (see the results file).
"""

from __future__ import annotations

from dataclasses import replace

from backend.api.app.models import (
    MessageSource,
    ModuleStatus,
    PaymentRequestRecord,
    ScamAnalysis,
    ScamFactor,
    ScamInfluence,
    ScamSignRecord,
)
from backend.text import scam_classifier
from backend.text.message import (
    SOURCE_LABELS,
    USER_TEXT,
    Segment,
    combined_text,
    extract_urls,
    source_of,
)
from backend.text.message_evidence import has_specifics, nothing_asked, too_little
from backend.text.normalise import for_reading
from backend.text.payments import check as payment_check
from backend.text.scam_score import BASE, FINETUNED, POINTS, scam_score
from backend.text.scams import find_signs

# Where each way of scoring was measured. The fine-tuned model through the whole app on real Indian messages, the public
# fallback model on the same messages, and rules alone only on hand-written examples by their own author.
APP_RESULTS = "backend/text/evaluation/results/app_real_eval.json"
FALLBACK_RESULTS = "backend/text/evaluation/results/scam_real_eval.json"
RESULTS_FILE = "backend/text/evaluation/results/scam_eval_test.json"
RESULTS_BY_BASIS = {FINETUNED: APP_RESULTS, BASE: FALLBACK_RESULTS, POINTS: RESULTS_FILE}
MEANING = (
    "Calibrated on test messages of which half were scams. It ranks risk from 0 to 100. It isn't the chance that a "
    "message you receive is a scam, which depends on how common scams are among the messages you check."
)
MEANING_POINTS = "Fixed points from the rules, as the scam-message model didn't run. Not calibrated, and not a probability."
LIMITATIONS = [
    "Finding no warning sign does not mean something is safe. Scammers change their wording.",
    "A warning sign is a reason to look closer, not proof of a scam.",
    (
        "The rules are mostly in English, with very little Hindi. The model also reads Hindi and other Indian languages, in their own scripts or in "
        "Latin letters, but it was measured mostly on English."
    ),
    "The model cannot see link addresses, because links are masked before it reads a message. The link checks cover them.",
]
BASE_WARNING = (
    "So the public model it replaced was used. On real Indian messages that one scores most genuine bank and service messages as "
    "scams, so on its own it says Moderate at most."
)
OCR_UNCERTAIN = (
    "Some text in the picture couldn't be read reliably, so words may be wrong. Send a sharper, larger picture, or type the message in. "
    "The reader knows Latin script only, so a message in Hindi or another Indian script has to be typed."
)


# Shown from Moderate up, as a low score needs no explaining and each explanation takes another reading.
_EXPLAIN_FROM = 0.3
_ALONE = 0.5
_MAX_INFLUENCES = 2


def _influences(joined: str, raw: float | None, score: float, segments: list[Segment]) -> list[ScamInfluence]:
    if raw is None or score < _EXPLAIN_FROM:
        return []
    # A sentence repeated is one piece of evidence, so it is quoted once.
    found = list({quote.casefold(): (quote, alone) for quote, alone in scam_classifier.influences(joined) if alone >= _ALONE}.values())
    found.sort(key=lambda item: -item[1])
    return [ScamInfluence(quote=quote[:200], alone=round(alone, 4), source=source_of(quote, segments)) for quote, alone in found[:_MAX_INFLUENCES]]


def _payment_requests(reading: str) -> list[PaymentRequestRecord]:
    """The UPI requests in the message, each with the points to check that the rules show but don't count."""
    report = payment_check(reading)
    context = [sign for sign in report.signs if sign.strength == "context"]
    records = []
    for item in report.requests:
        raw = " ".join(item.raw.split())
        notes = [sign.why for sign in context if sign.sign == "upi_bank_mobile" or sign.quote in (item.payee_id, raw[:120])]
        records.append(PaymentRequestRecord(
            kind=item.kind, payee_id=item.payee_id, payee_name=item.payee_name, amount=item.amount, note=item.note,
            merchant=bool(item.merchant_code and item.merchant_code != "0000"), signed=item.signed, personal=item.personal,
            known_handle=item.known_handle, notes=notes,
        ))
    return records


def build_scam_analysis(text: str | list[Segment]) -> ScamAnalysis:
    segments = [Segment(USER_TEXT, text)] if isinstance(text, str) else [segment for segment in text if segment.text.strip()]
    joined = combined_text(segments)
    # The rules read the words with disguises undone (normalise.py), and the model does the same inside its masking.
    # Links are still found in the text as sent, so a lookalike letter in an address isn't hidden from the link checks.
    read = [replace(segment, text=for_reading(segment.text)) for segment in segments]
    reading = combined_text(read)
    report = find_signs(reading)
    model = scam_classifier.classify(joined) if joined.strip() else None
    raw = model.score if model else None
    score = scam_score(reading, report.assessment, raw, scam_classifier.active_model()[0])
    limitations = list(LIMITATIONS)
    if score.basis == BASE:
        limitations.insert(0, f"{scam_classifier.fallback_reason() or 'The trained model could not be used.'} {BASE_WARNING}")
    if any(segment.uncertain for segment in segments):
        limitations.insert(0, OCR_UNCERTAIN)
    non_typed = [SOURCE_LABELS[segment.source] for segment in segments if segment.source != USER_TEXT]
    if non_typed:
        limitations.insert(0, f"Also read {', '.join(non_typed)}. Text taken from media can be misread or planted.")
    return ScamAnalysis(
        assessment=report.assessment,
        categories=report.categories,
        signs=[
            ScamSignRecord(
                sign=item.sign, category=item.category, strength=item.strength, why=item.why, quote=item.quote,
                source=source_of(item.quote, read),
            )
            for item in report.signs
        ],
        model_status=ModuleStatus(model.status) if model else ModuleStatus.NOT_APPLICABLE,
        model_reason=model.reason if model else "No text to read.",
        model_score=raw,
        scam_score=score.value,
        score_basis=score.basis,
        factors=[ScamFactor(name=item.name, label=item.label, effect=item.effect) for item in score.factors],
        nothing_asked=nothing_asked(reading),
        too_little_text=too_little(reading),
        has_specifics=has_specifics(reading),
        payment_requests=_payment_requests(reading),
        has_link=bool(extract_urls(joined)),
        influences=_influences(joined, raw, score.value, segments) if score.basis != POINTS else [],
        score_meaning=MEANING_POINTS if score.basis == POINTS else MEANING,
        model_id=scam_classifier.active_model_label(),
        model_calibrated=False,
        model_results_file=RESULTS_BY_BASIS[score.basis] if score.basis != POINTS else None,
        sources=[
            MessageSource(source=segment.source, characters=len(segment.text), confidence=segment.confidence, uncertain=segment.uncertain)
            for segment in segments
        ],
        results_file=RESULTS_BY_BASIS[score.basis],
        limitations=limitations,
    )
