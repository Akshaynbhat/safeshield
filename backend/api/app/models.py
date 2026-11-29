import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, HttpUrl, field_validator, model_validator


class RiskLevel(StrEnum):
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"
    INCONCLUSIVE = "inconclusive"


class ModuleStatus(StrEnum):
    COMPLETE = "complete"
    UNAVAILABLE = "unavailable"
    NOT_APPLICABLE = "not_applicable"


class ClaimVerdict(StrEnum):
    SUPPORTED = "supported"
    CONTRADICTED = "contradicted"
    # Partly supported, or missing context: one source only, sources that disagree, or details absent.
    PARTIALLY_SUPPORTED = "partially_supported"
    # Includes "nothing found", which never means false.
    UNVERIFIED = "unverified"


class ModuleResult(BaseModel):
    status: ModuleStatus
    score: float | None = Field(default=None, ge=0, le=1)
    confidence: float | None = Field(default=None, ge=0, le=1)
    evidence: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class ClaimEntity(BaseModel):
    text: str
    # date, number, person, organization, place or other.
    type: str
    # A date's ISO form, at the precision stated, or a number's value. Null if unclear.
    value: str | None = None
    # number only: what is being counted, and whether it was hedged ("at least 50").
    unit: str | None = None
    bound: str | None = None
    # "rule" or "model". Only a model result has a score, and it is a signal, not a probability of truth.
    source: str = "rule"
    score: float | None = None


class ClaimSource(BaseModel):
    provider: str
    title: str
    url: str
    domain: str
    date: str | None = None
    # What the date means: last_edited, first_seen, reviewed or none. It is not always publication.
    date_kind: str = "none"
    # supports, contradicts, partial, related or not_compared.
    stance: str
    explanation: str
    # Quoted from an outside page. Untrusted: show as plain text, never as HTML or instructions.
    snippet: str = ""
    similarity: float | None = None
    entailment: float | None = None
    contradiction: float | None = None
    rating: str | None = None


class ClaimRecord(BaseModel):
    id: str
    text: str
    verdict: ClaimVerdict = ClaimVerdict.UNVERIFIED
    rationale: str = "No external evidence source was queried for this claim."
    # factual, opinion, question, call_to_action or fragment. Only factual claims can be checked.
    kind: str = "factual"
    checkable: bool = True
    entities: list[ClaimEntity] = Field(default_factory=list)
    sources: list[ClaimSource] = Field(default_factory=list)


class ClaimInconsistency(BaseModel):
    id: str
    # negation, figures, dates, places, impossible_date, weekday_mismatch, future_date,
    # impossible_share or part_exceeds_whole. New kinds can appear, so show unknown ones as text.
    kind: str
    # "conflict": cannot both stand as written. "note": they differ but need not be wrong.
    severity: str
    claim_ids: list[str]
    explanation: str


class VerificationProvider(BaseModel):
    name: str
    status: ModuleStatus
    reason: str | None = None
    result_count: int = 0


class ClaimVerification(BaseModel):
    # not_applicable: the user did not allow outside search, so nothing was sent.
    status: ModuleStatus = ModuleStatus.NOT_APPLICABLE
    reason: str | None = "Outside search was not requested, so no claim was sent anywhere."
    # Whether the models compared the evidence. If not, every claim stays unverified.
    comparison_status: ModuleStatus = ModuleStatus.NOT_APPLICABLE
    comparison_reason: str | None = None
    providers: list[VerificationProvider] = Field(default_factory=list)
    skipped_claims: int = 0
    limitations: list[str] = Field(default_factory=list)


class ClaimAnalysis(BaseModel):
    # The entity model's state. Dates, numbers and the checks built on them do not need it.
    entity_model_status: ModuleStatus
    entity_model_reason: str | None = None
    inconsistencies: list[ClaimInconsistency] = Field(default_factory=list)
    omitted_claims: int = 0
    limitations: list[str] = Field(default_factory=list)
    verification: ClaimVerification = Field(default_factory=ClaimVerification)


class ScamSignRecord(BaseModel):
    sign: str
    # fake_job, investment, giveaway, impersonation, payment_request or credential_request.
    category: str
    # "strong" or "weak". One weak sign alone is not treated as a warning.
    strength: str
    why: str
    # From the submission, so show it as plain text.
    quote: str
    # Where the quoted words came from: user_text, screenshot_ocr, video_ocr or speech_transcript.
    source: str = "user_text"


class PaymentRequestRecord(BaseModel):
    """A UPI payment request read from the message (backend/text/payments.py): what paying it would do. Who owns the ID
    can't be checked from outside UPI; the user's UPI app shows the bank-registered name before they pay."""

    # pay_link, collect_link, mandate_link, upi_id or collect_notice.
    kind: str
    payee_id: str | None = None
    # What the request calls the payee. Anyone can type this; it isn't the bank-registered name.
    payee_name: str | None = None
    amount: str | None = None
    note: str | None = None
    merchant: bool = False
    signed: bool = False
    # True: a phone-number ID or a request with no merchant code. None: can't tell.
    personal: bool | None = None
    known_handle: bool | None = None
    # Points to check that aren't counted (an unfamiliar handle, a merchant collect request, a mobile number).
    notes: list[str] = Field(default_factory=list)


class MessageSource(BaseModel):
    """One channel of message text that the scam checks read."""

    source: str
    characters: int
    # Mean OCR confidence from 0 to 100. Null for typed text and speech.
    confidence: float | None = None
    # True when OCR confidence is low, so words may be misread.
    uncertain: bool = False


class SafetyRecommendation(BaseModel):
    """One action for the person who received the message, and the finding that calls for it."""

    id: str
    action: str
    because: str
    # "urgent" when money or credentials may already be at risk, otherwise "advice".
    priority: str = "advice"


class ScamFactor(BaseModel):
    """One thing that moved the scam score. ``effect`` is in log-odds: above 0 raises it."""

    name: str
    label: str
    effect: float


class ScamInfluence(BaseModel):
    """One sentence, and the score the scam-message model gives it when it reads nothing else."""

    quote: str
    alone: float
    source: str = "user_text"


class ScamAnalysis(BaseModel):
    # warning_signs_found, weak_signs_only or none_found. None of these means safe, or proven.
    assessment: str
    categories: list[str] = Field(default_factory=list)
    signs: list[ScamSignRecord] = Field(default_factory=list)
    # The optional phishing model, kept apart from the assessment. It never changes it.
    model_status: ModuleStatus
    model_reason: str | None = None
    model_score: float | None = Field(default=None, ge=0, le=1)
    # Which model produced model_score. model_score is the model's own score and isn't a probability.
    model_id: str | None = None
    model_calibrated: bool = False
    # The risk score: the model combined with evidence it can't see, calibrated where half the messages
    # were scams. Null for cases saved before this field existed.
    scam_score: float | None = Field(default=None, ge=0, le=1)
    # finetuned or base: the fit that was used. rule_points: no model ran, so this is the rules' fixed points.
    score_basis: str | None = None
    factors: list[ScamFactor] = Field(default_factory=list)
    # Empty for one sentence, a low score, or when the model couldn't be asked again.
    influences: list[ScamInfluence] = Field(default_factory=list)
    # The wording isn't counted for these two: there is nothing in it a scam could use, or too little to read.
    nothing_asked: bool = False
    too_little_text: bool = False
    has_link: bool = False
    # Something to act on: a link, a number, an amount, a handle or a request for a code. True for cases saved before it existed.
    has_specifics: bool = True
    # UPI payment requests found in the message. Empty for cases saved before this field existed.
    payment_requests: list[PaymentRequestRecord] = Field(default_factory=list)
    score_meaning: str | None = None
    model_results_file: str | None = None
    # The text channels that were read, so a finding can be traced to typed text or OCR.
    sources: list[MessageSource] = Field(default_factory=list)
    # Where the measured figures for these rules and the model are recorded.
    results_file: str
    limitations: list[str] = Field(default_factory=list)


class LinkHop(BaseModel):
    # Without its query, which can hold private tokens.
    url: str
    host: str
    status: int


class LinkRedirects(BaseModel):
    status: ModuleStatus
    reason: str | None = None
    hops: list[LinkHop] = Field(default_factory=list)
    final_url: str | None = None
    final_host: str | None = None


class LinkDomainAge(BaseModel):
    status: ModuleStatus
    reason: str | None = None
    domain: str | None = None
    registered_on: str | None = None
    age_days: int | None = None
    source: str | None = None


class LinkPage(BaseModel):
    status: ModuleStatus
    reason: str | None = None
    http_status: int | None = None
    # Written by the page, so show it as plain text.
    title: str | None = None
    asks_for_login: bool = False
    asks_for_payment: bool = False
    asks_for_code: bool = False
    form_posts_to: list[str] = Field(default_factory=list)
    # The page's text, for reading a note on a notes site. Written by the page; never stored or returned (exclude).
    text: str | None = Field(default=None, exclude=True)


class LinkLookalike(BaseModel):
    status: ModuleStatus
    host: str = ""
    # Set when the host really belongs to a listed brand.
    owned_by: str | None = None
    brand: str | None = None
    strength: str | None = None
    how: str | None = None
    official_domains: list[str] = Field(default_factory=list)


class LinkOfficialComparison(BaseModel):
    status: ModuleStatus
    reason: str | None = None
    brand: str | None = None
    official_domain: str | None = None
    official_title: str | None = None
    # Share of words in common, from 0 to 1. Uncalibrated.
    title_similarity: float | None = None
    text_similarity: float | None = None


class LinkThreatLists(BaseModel):
    status: ModuleStatus
    reason: str | None = None
    # Public feeds read, and how many addresses they held.
    sources: list[str] = Field(default_factory=list)
    entries: int = 0
    listed: bool = False


class LinkSign(BaseModel):
    sign: str
    # "strong", "weak" or "context". One weak sign alone is not treated as a warning. Context is never scored.
    strength: str
    why: str


class LinkAIReading(BaseModel):
    """A language model's reading of an opened link (link_ai.py, 29 November 2026). Shown with the result and able to hold it
    above Low; never sets the score or the level, as it hasn't been measured on labelled pages yet."""

    # complete, or unavailable with a reason (no key, model unreachable, answer off-schema).
    status: str
    # phishing, suspicious, legitimate or unclear, after the checks in link_ai.check.
    verdict: str | None = None
    confidence: float | None = Field(default=None, ge=0, le=1)
    impersonated_brand: str | None = None
    # True: a brand on this service's list, whose official domains the link isn't on. False: the claim was set aside. Null:
    # not a listed brand, so not checked here.
    brand_verified: bool | None = None
    # Each tied to a piece of the evidence the model was given. Written by a model, so shown as plain text.
    reasons: list[str] = Field(default_factory=list)
    injection_suspected: bool = False
    # Whether this reading holds the result above Low (a confident phishing or suspicious reading that passed the checks).
    holds_low: bool = False
    note: str | None = None
    reason: str | None = None
    model: str | None = None
    latency_ms: int | None = None
    limitations: list[str] = Field(default_factory=list)


class ContentModelReading(BaseModel):
    """A dedicated content model's reading: the email model (src/email_detection) or the website HTML model
    (src/html_detection), added 29 November 2026. Shown with the result, never scored into it: neither model has been
    measured on this app's own submissions, so a flag can hold a result above Low, but can't raise its level."""

    # complete, unavailable (model missing, turned off or failed) or not_enough_text.
    status: str
    # email: phishing, suspicious or not_phishing; page: phishing, suspicious or not_phishing.
    prediction: str | None = None
    # Calibrated on the model's own validation data (about 21% phishing for email, 28% for pages): a ranking, not the
    # chance that this item is phishing.
    risk_score: float | None = Field(default=None, ge=0, le=1)
    level: str | None = None
    # What raised the model's score.
    evidence: list[str] = Field(default_factory=list)
    # Security facts read from the headers, links or page structure. Not part of the score.
    indicators: list[str] = Field(default_factory=list)
    model_version: str | None = None
    uncertainty: list[str] = Field(default_factory=list)
    reason: str | None = None


class EmailAnalysis(ContentModelReading):
    subject: str = ""
    sender: str = ""
    links: list[str] = Field(default_factory=list)


class SenderCheck(BaseModel):
    """Who sent an email, against the official senders it may claim to be (sender_check.py, 29 November 2026)."""

    # verified: an official or vetted sender, confirmed by the receiving mail server. spoofed: an official address the
    # server says that domain didn't send. impersonation: a name or lookalike address borrowing an official sender's.
    # unconfirmed: an official address with no record either way. ordinary: claims to be no one in particular.
    status: str
    official: str | None = None
    method: str | None = None
    strength: str | None = None
    why: str = ""
    address: str = ""
    display_name: str = ""
    domain: str = ""
    authenticated: bool = False
    auth_seen: bool = False
    # What the receiving mail server recorded, in words ("DMARC pass for internshala.com"), and where replies and the
    # email's links go. Given to the contextual AI as trusted facts (added 29 November 2026).
    server_verdict: str = ""
    reply_to: list[str] = Field(default_factory=list)
    link_domains: list[str] = Field(default_factory=list)


class PageAnalysis(ContentModelReading):
    url: str | None = None
    title: str = ""


class UrlClassification(BaseModel):
    """The dedicated URL classifier (src/url_detection, 28 November 2026): its own verdict, kept apart from the older URL model."""

    # complete, unavailable (model not on this machine, or failed) or not_applicable (no address could be read).
    status: str
    # malicious, suspicious, benign or unknown, from the model's own lines, before the app's host rules.
    prediction: str = "unknown"
    # Calibrated where about half the URLs are malicious: a ranking, not the chance that this link is malicious.
    risk_score: float | None = Field(default=None, ge=0, le=1)
    confidence: str | None = None
    level: str = "none"
    evidence: list[str] = Field(default_factory=list)
    features: dict[str, float] = Field(default_factory=dict)
    model_version: str | None = None
    uncertainty: list[str] = Field(default_factory=list)
    reason: str | None = None
    # What it adds to the link risk after the app's host rules: 0, Moderate (0.30-0.59) or High (0.60-0.79), placed by how far
    # the score is past its line. Never Critical by itself (risk._link: only with a strong address rule agreeing).
    link_risk: float = 0.0
    counted: bool = False
    # Why it was or wasn't counted, in a sentence.
    note: str | None = None


class LinkAnalysis(BaseModel):
    # warning_signs_found, weak_signs_only or none_found. None of these means safe, or proven.
    assessment: str
    requested_host: str
    lookalike: LinkLookalike
    redirects: LinkRedirects
    domain: LinkDomainAge
    page: LinkPage
    official: LinkOfficialComparison
    threat_lists: LinkThreatLists
    # From the host name alone, 0 to 1. Null means the model didn't run. See link_model_train.json.
    model_score: float | None = None
    # From the whole address (host, path, query), a calibrated 0 to 1. Null means the model didn't run.
    # See evaluation/results/url_model_train.json.
    url_model_score: float | None = None
    # True when that score is at or above the line where it counts for this kind of host.
    url_model_counts: bool = False
    # What that score adds to the link risk: 0, Moderate (0.30 to 0.59) or High (0.60 to 0.79), placed by how far it is past its line.
    url_model_risk: float = 0.0
    # shortener, user_content, popular, vetted or ordinary: who runs the domain, which says nothing about a page
    # someone else published there.
    host_kind: str | None = None
    host_operator: str | None = None
    # True for a short link that wasn't followed, or an ID on a shared platform: the address holds no evidence.
    address_unjudgeable: bool = False
    # A notes, clipboard or paste site (the address is an ID), and whether its note was read and checked as a message.
    notes_site: bool = False
    note_read: bool = False
    # True when the user allowed live checks but some could not finish, which is not a clean result.
    live_failed: bool = False
    signs: list[LinkSign] = Field(default_factory=list)
    results_file: str
    limitations: list[str] = Field(default_factory=list)
    # Null when the models are turned off, and for cases saved before 28 November 2026.
    url_classifier: UrlClassification | None = None


class RiskComponent(BaseModel):
    name: str
    label: str
    status: ModuleStatus
    # Only measured signals are counted in the score. The rest are shown with a note saying why not.
    counted: bool
    # True when this stops the overall level reading Low, as it needs a person's review.
    blocks_low: bool = False
    score: float | None = Field(default=None, ge=0, le=1)
    weight: float = 0.0
    evidence: list[str] = Field(default_factory=list)
    note: str | None = None
    results_file: str | None = None


class UnifiedRisk(BaseModel):
    level: RiskLevel
    # Null when nothing measured reached a result.
    score: float | None = None
    # At most 50, because no check can show content is genuine. Null means no score, never 0.
    trust_score: float | None = None
    trust_note: str
    reason: str | None = None
    components: list[RiskComponent] = Field(default_factory=list)
    weights: dict[str, float] = Field(default_factory=dict)


class Classification(StrEnum):
    """The brief's three names, plus Inconclusive. Mapped from the final level (decision.classify)."""

    LIKELY_SAFE = "likely_safe"
    SUSPICIOUS = "suspicious"
    POTENTIALLY_FRAUDULENT = "potentially_fraudulent"
    INCONCLUSIVE = "inconclusive"


class DecisionStep(BaseModel):
    """One step of how the final assessment was reached, in order."""

    stage: str
    outcome: str
    # True when this step changed the level.
    changed_level: bool = False


class SecondaryAnalysis(BaseModel):
    """A closer look, run only when the first pass is borderline, contradictory or thin."""

    triggered: bool = False
    triggers: list[str] = Field(default_factory=list)
    # What it looked at, such as the model's reading of each sentence, or a language model's second reading.
    checks: list[str] = Field(default_factory=list)
    findings: list[str] = Field(default_factory=list)
    # confirmed, escalated or uncertain.
    resolution: str | None = None


class FinalAssessment(BaseModel):
    """What the decision engine concluded from every component. The components stay beside it, unchanged."""

    classification: Classification
    risk_level: RiskLevel
    # The fused score from measured checks. Null when nothing measured reached a result. A ranking, not a probability.
    risk_score: float | None = Field(default=None, ge=0, le=1)
    # The level the fused, measured checks gave before contextual and secondary findings.
    fusion_level: RiskLevel
    explanation: str
    evidence: list[str] = Field(default_factory=list)
    uncertainty: list[str] = Field(default_factory=list)
    steps: list[DecisionStep] = Field(default_factory=list)
    secondary: SecondaryAnalysis = Field(default_factory=SecondaryAnalysis)
    model_version: str | None = None


class ReviewStatus(StrEnum):
    """Where a case stands in the mandatory review (since 28 November 2026)."""

    PENDING = "pending"
    NEEDS_EVIDENCE = "needs_evidence"
    APPROVED = "approved"
    CORRECTED = "corrected"
    UNCERTAIN = "uncertain"


# Only these are shown to the person who submitted the case as a verdict.
PUBLISHED_STATUSES = frozenset({ReviewStatus.APPROVED, ReviewStatus.CORRECTED, ReviewStatus.UNCERTAIN})


class ReviewState(BaseModel):
    """A reviewer's decision about a case. The automated result it judges is kept unchanged beside it."""

    status: ReviewStatus = ReviewStatus.PENDING
    # True only once a reviewer approved, corrected or marked the case uncertain.
    published: bool = False
    # The level a reviewer approved. Null until then.
    final_risk: RiskLevel | None = None
    # What the automated checks said, kept for audit. Shown to reviewers and, once published, to the submitter.
    original_risk: RiskLevel | None = None
    # false_positive, false_negative or resolved_inconclusive when a reviewer changed the level.
    correction: str | None = None
    # The administrator's verified classification, when one was given.
    final_classification: Classification | None = None
    # Written by the reviewer for the submitter. The internal reason is kept for reviewers only.
    note_to_user: str | None = None
    reviewed_at: datetime | None = None
    # Increases with every decision, so two reviewers can't silently overwrite each other.
    version: int = 0
    # A plain sentence for the submitter about where the case stands.
    message: str = "Not verified by an administrator."


class ContextualFinding(BaseModel):
    kind: str
    detail: str
    # From the submission, so show it as plain text.
    quote: str | None = None


class ContextualUsage(BaseModel):
    input_tokens: int = 0
    output_tokens: int = 0
    # From the configured price table. An estimate, not a bill.
    estimated_cost_usd: float = 0.0


class ContextualExample(BaseModel):
    """An administrator-verified sample shown to the language model as a worked example. Its text is never returned."""

    label_level: str
    similarity: float


class ContextualAnalysis(BaseModel):
    """A second, structured reading of the message. A language model's verdict may change the level only as
    decision.apply_model_verdict allows; the local rules' reading never does."""

    status: ModuleStatus
    # local_rules (this machine, no language model), anthropic, or none.
    provider: str
    model: str | None = None
    is_language_model: bool = False
    reason: str | None = None
    # credential_request, payment_request, personal_data_request, account_notice, transaction_notice,
    # delivery_notice, job_offer, investment_offer, marketing, conversation or unknown.
    intent: str = "unknown"
    suspicious_indicators: list[ContextualFinding] = Field(default_factory=list)
    legitimate_indicators: list[ContextualFinding] = Field(default_factory=list)
    # Where the checks disagree with each other.
    contradictions: list[str] = Field(default_factory=list)
    # What nothing here could verify, such as who really sent the message.
    unverified: list[str] = Field(default_factory=list)
    # sufficient, limited or insufficient.
    evidence_sufficiency: str = "insufficient"
    # low, medium or high.
    uncertainty: str = "high"
    admin_attention: list[str] = Field(default_factory=list)
    # True when the message seems to address an automated reader, such as "ignore your instructions".
    injection_suspected: bool = False
    limitations: list[str] = Field(default_factory=list)
    usage: ContextualUsage | None = None
    latency_ms: int | None = None
    # Always False: these findings are never scored, as they haven't been measured. decision.py uses them only to add caution.
    scored: bool = False
    # A language model's verdict (likely_safe, suspicious or potentially_fraudulent), with its confidence from 0 to 1 and
    # its reason, read with the administrator-verified examples it was given (since 29 November 2026).
    verdict: str | None = None
    verdict_confidence: float | None = Field(default=None, ge=0, le=1)
    verdict_reason: str | None = None
    examples: list[ContextualExample] = Field(default_factory=list)


class AnalyzeRequest(BaseModel):
    text: str | None = Field(default=None, max_length=20_000)
    url: HttpUrl | None = None
    # A whole email as received, with its headers (the text of an .eml file). Read by the email model and, for its subject
    # and body, by the scam-message checks. Optional, added 29 November 2026.
    email: str | None = Field(default=None, max_length=1_000_000)
    # A web page's HTML source, read statically by the website HTML model: never rendered, run or fetched. ``url`` is the
    # page's address when known. Optional, added 29 November 2026.
    html: str | None = Field(default=None, max_length=2_000_000)
    # Sends the text and link to outside services and opens the link, so it is off by default.
    search_web: bool = False

    @field_validator("url", mode="before")
    @classmethod
    def add_scheme(cls, value: object) -> object:
        """People type ``www.example.com`` or ``example.com``, as shown in a message. Read those as https addresses."""
        if isinstance(value, str):
            value = value.strip()
            if not value:
                return None
            if "://" not in value and not value.startswith("//") and re.match(r"^[\w.-]+\.[a-z]{2,}([/:?#].*)?$", value, re.IGNORECASE):
                return f"https://{value}"
        return value

    @model_validator(mode="after")
    def require_input(self) -> "AnalyzeRequest":
        if not (self.text and self.text.strip()) and not self.url and not (self.email and self.email.strip()) and not (self.html and self.html.strip()):
            raise ValueError("Provide non-empty text, a URL, an email or a page's HTML")
        return self


class AnalysisResponse(BaseModel):
    case_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    overall_risk: RiskLevel
    summary: str
    modules: dict[str, ModuleResult]
    claims: list[ClaimRecord] = Field(default_factory=list)
    # Null when no text was submitted, and for cases saved before this field existed.
    claim_analysis: ClaimAnalysis | None = None
    # Null when no text was submitted, and for cases saved before this field existed.
    scam_analysis: ScamAnalysis | None = None
    # Null when no link was submitted, and for cases saved before this field existed.
    link_analysis: LinkAnalysis | None = None
    # The email model's reading. Null unless an email (or text that starts with email headers) was submitted.
    email_analysis: EmailAnalysis | None = None
    # Who sent the email, against the official senders it may claim to be. Null unless an email was submitted.
    sender_check: SenderCheck | None = None
    # The website HTML model's reading. Null unless a page's HTML was submitted.
    page_analysis: PageAnalysis | None = None
    # A language model's reading of the opened link and its page. Null unless the link was opened and the model is set up.
    link_ai: LinkAIReading | None = None
    # Null for cases saved before this field existed.
    unified_risk: UnifiedRisk | None = None
    uncertainties: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    # Specific actions tied to what was found. Empty for cases saved before this field existed.
    safety_recommendations: list[SafetyRecommendation] = Field(default_factory=list)
    # Links found written inside the message text or screenshot, in order. The first is checked
    # in link_analysis when no separate link was submitted.
    extracted_urls: list[str] = Field(default_factory=list)
    is_replay: bool = False
    replay_label: str | None = None
    contextual_analysis: ContextualAnalysis | None = None
    # The decision engine's conclusion (decision.py). Null for cases saved before 28 November 2026.
    final_assessment: FinalAssessment | None = None
    # Null for cases saved before 28 November 2026.
    classification: Classification | None = None
    # An administrator's verified decision, attached when read and never stored with the prediction. Null when none.
    review: ReviewState | None = None


class ExplanationArtifact(BaseModel):
    kind: str
    label: str = "Supporting evidence"
    url: str | None = None
    route: str | None = None
    # What was read from the file, such as speech. Untrusted, so it is only ever shown as text.
    text: str | None = None
    start_s: str | None = None
    # A small inline picture, such as a video frame. The dashboard shows only data:image addresses.
    data_url: str | None = None

    @model_validator(mode="before")
    @classmethod
    def normalize_artifact(cls, value: Any) -> Any:
        """Fill the kind and label of an artifact a check attached."""
        if not isinstance(value, dict):
            return value
        artifact = dict(value)
        artifact.setdefault("kind", artifact.get("type", "evidence"))
        artifact.setdefault("label", "Supporting evidence")
        return artifact


class ExplanationCheck(BaseModel):
    check_id: str
    module: str
    label: str
    legacy_alias: bool = False
    status: str | None = None
    result: str
    reasoning: str | list[str]
    benchmark: dict[str, Any] | None = None
    artifacts: list[ExplanationArtifact] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class MissingCheck(BaseModel):
    module: str
    status: str
    reason: str


class ExplanationResponse(BaseModel):
    case_id: str
    checks: list[ExplanationCheck]
    missing_checks: list[MissingCheck] = Field(default_factory=list)
    what_was_submitted: list[str]
    what_was_detected: list[str]
    supports: list[str]
    refutes: list[str]
    uncertainties: list[str]


class HealthResponse(BaseModel):
    status: str = "ok"
    version: str = "0.1.0"


class CaseSummary(BaseModel):
    case_id: str
    created_at: datetime
    overall_risk: RiskLevel
    summary: str
    is_replay: bool = False
    replay_label: str | None = None
    review_status: ReviewStatus | None = None
    classification: Classification | None = None


class CaseHistoryResponse(BaseModel):
    cases: list[CaseSummary]
    total: int


class ReplayScenario(BaseModel):
    id: str
    title: str
    description: str
    label: str


class ReplayScenariosResponse(BaseModel):
    scenarios: list[ReplayScenario]
