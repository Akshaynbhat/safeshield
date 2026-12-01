import json
import logging
import os
import re
import sqlite3
import threading
from collections import Counter
from contextlib import asynccontextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import unquote, urlsplit
from uuid import uuid4

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response

from backend.api.app import (
    contextual,
    decision,
    evaluation,
    link_ai,
    results,
    security,
    user_feedback,
    verified_memory,
)
from backend.api.app.address import address_risk, mark_address, score_address
from backend.api.app.admin import build_admin_router, require_admin
from backend.api.app.auth import (
    COOKIE_NAME,
    CURRENT_USER,
    AuthStore,
    PasswordCheck,
    auth_required,
    build_router,
    current_is_admin,
    current_owner,
)
from backend.api.app.claim_records import build_claims
from backend.api.app.content_models import (
    email_body_text,
    looks_like_email,
    read_email,
    read_page,
)
from backend.api.app.contextual import Signals
from backend.api.app.contextual import analyse as contextual_analyse
from backend.api.app.explanation import build_explanation
from backend.api.app.fusion import disagreement_note
from backend.api.app.judge_report import build_sections, render_report_pdf
from backend.api.app.limits import RequestLimits
from backend.api.app.models import (
    AnalysisResponse,
    AnalyzeRequest,
    CaseHistoryResponse,
    CaseSummary,
    ExplanationResponse,
    HealthResponse,
    LinkAnalysis,
    ModuleResult,
    ModuleStatus,
    ReplayScenariosResponse,
    RiskLevel,
)
from backend.api.app.replay import get_scenario, list_scenarios
from backend.api.app.report import build_overview, build_report, case_kinds, render_pdf
from backend.api.app.review import (
    ReviewStore,
    for_viewer,
    input_hash,
    pipeline_versions,
    redact,
)
from backend.api.app.risk import (
    build_unified_risk,
    component_levels,
    scoring_note,
    summary_for,
)
from backend.api.app.safety import build_recommendations
from backend.api.app.scam_records import build_scam_analysis
from backend.api.app.security import (
    RateLimiter,
    client_ip,
    env_flag,
    is_local,
    limit_for,
    limits_enabled,
)
from backend.api.app.sender_check import check_sender
from backend.api.app.store import RecentCases, default_store, recent_cases_limit
from backend.text import scam_classifier
from backend.text.analysis import analyze_text, analyze_url, expand_shortener
from backend.text.host_kind import host_kind, is_notes_host
from backend.text.links import DEFAULT_FEEDS, investigate_link
from backend.text.message import (
    LINKED_NOTE,
    SOURCE_LABELS,
    USER_TEXT,
    Segment,
    combined_text,
    extract_urls,
    inner_link,
)
from backend.text.scams import WARNING_SIGNS

# Never log submitted text or links: they can reveal what a user submitted.
logger = logging.getLogger(__name__)


class _NoQueryInAccessLog(logging.Filter):
    """Uvicorn's access log printed whole addresses, so searches (?q=words from a message) reached the server log.
    Since 1 December 2026 the query string is cut off; the path and status stay."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str) and "?" in args[2]:
            record.args = (*args[:2], args[2].split("?", 1)[0], *args[3:])
        return True


logging.getLogger("uvicorn.access").addFilter(_NoQueryInAccessLog())

NO_EXTERNAL_CHECK = "No external fact-checking or domain reputation source was queried."


@asynccontextmanager
async def _lifespan(_: FastAPI):
    """Load the scam-message model in the background, so the first check isn't 10 or more seconds slower."""
    if os.getenv("TEXT_SCAM_CLASSIFIER_WARMUP", "on").casefold() != "off" and scam_classifier.enabled():
        threading.Thread(target=lambda: scam_classifier.classify("warm up"), daemon=True, name="scam-model-warmup").start()
    yield


app = FastAPI(title="TrustFeed API", version="0.1.0", lifespan=_lifespan)

CASE_NOT_FOUND = "Case not found in this server process"
cors_origins = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ORIGINS",
        "http://localhost:5183,http://127.0.0.1:5183",
    ).split(",")
    if origin.strip()
]
_CASE_PATH = re.compile(r"^/api/cases/([^/]+)")
_OPEN_WHEN_REQUIRED = ("/health", "/api/auth/")
_DOCS_PATHS = ("/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json")
_env_flag = env_flag


def _extension_ids() -> set[str]:
    """EXTENSION_IDS: the SafeShield extension's IDs, comma separated. Empty trusts any extension, as an unpacked copy's ID
    differs on each computer."""
    return {item.strip().casefold() for item in os.getenv("EXTENSION_IDS", "").split(",") if item.strip()}


def _trusted_origin(origin: str) -> bool:
    """The dashboard's own origins, and the browser extension: any extension, or only those in EXTENSION_IDS."""
    if origin in cors_origins:
        return True
    if not origin.startswith("chrome-extension://") or env_flag("REFUSE_EXTENSION_ORIGINS"):
        return False
    allowed = _extension_ids()
    return not allowed or origin.removeprefix("chrome-extension://").rstrip("/").casefold() in allowed


@app.middleware("http")
async def accounts(request: Request, call_next):
    """Decide who is asking, and refuse what they can't see, before any route runs.

    Checking here means a route added under a case's path is covered without further work.
    """
    token = request.cookies.get(COOKIE_NAME)
    origin = request.headers.get("origin")
    changes = request.method in ("POST", "PUT", "PATCH", "DELETE")
    address = client_ip(request)
    # A browser marks where a request came from, so a page on another site can't act as the user. This holds signed
    # out too, as some requests need no CORS preflight.
    if changes and origin and not _trusted_origin(origin):
        security.event("cross_site_refused", request)
        return JSONResponse(status_code=403, content={"detail": "This request came from a site this server doesn't trust."})
    # Without accounts, every case is shared, so only this computer is served unless the owner says otherwise.
    if not is_local(address) and not auth_required() and not _env_flag("ALLOW_REMOTE_WITHOUT_AUTH"):
        security.event("remote_refused", request)
        return JSONResponse(
            status_code=403,
            content={"detail": "This server answers only this computer. Set AUTH_REQUIRED=true to serve others."},
        )
    # The API map is for development on this computer.
    if request.url.path in _DOCS_PATHS and not is_local(address) and not _env_flag("API_DOCS_PUBLIC"):
        return JSONResponse(status_code=404, content={"detail": "Not Found"})
    user = await run_in_threadpool(AUTH_STORE.user_for_token, token)
    if (
        auth_required()
        and user is None
        and request.method != "OPTIONS"
        and not request.url.path.startswith(_OPEN_WHEN_REQUIRED)
    ):
        return JSONResponse(status_code=401, content={"detail": "Sign in to use this server."})
    found = _CASE_PATH.match(request.url.path)
    if found:
        saved, owner = await run_in_threadpool(CASE_STORE.owner_of, unquote(found.group(1)))
        # With accounts required, a case saved signed out (before accounts were turned on) belongs to nobody, so only an
        # administrator may open it (1 December 2026). Until then any signed-in user could read or delete it.
        orphan = saved and owner is None and auth_required() and not (user and user.is_admin)
        if orphan or (saved and owner is not None and owner != (user.id if user else None)):
            # The same answer as a case that doesn't exist, so an ID can't be probed.
            return JSONResponse(status_code=404, content={"detail": CASE_NOT_FOUND})
    if limits_enabled():
        limit = limit_for(request.method, request.url.path, request.url.query)
        if limit is not None:
            per_address = limit.name in {"signup", "login", "account_delete"}
            who = address if per_address or user is None else f"user:{user.id}"
            allowed, wait = await run_in_threadpool(RATE_LIMITER.allow, limit, who)
            if not allowed:
                security.event("rate_limited", request, limit=limit.name, user=user.id if user else "-")
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(wait)},
                    content={"detail": {"code": "rate_limited", "message": f"Too many requests. Try again in {wait} seconds."}},
                )
    CURRENT_USER.set(user)
    return await call_next(request)


# Report-only, so a strict policy can't break the dashboard or the API docs while it is tuned.
_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Content-Security-Policy-Report-Only": "default-src 'none'; frame-ancestors 'none'",
}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    """Outside the accounts check, so refusals carry the headers too."""
    response = await call_next(request)
    for name, value in _SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type"],
)
# Outermost: an oversized body is refused before anything reads it, and checks in flight are capped (limits.py).
app.add_middleware(RequestLimits)

# Every case is saved in SQLite. The latest are also kept in memory, up to CASES_IN_MEMORY (256 by default).
CASES = RecentCases(recent_cases_limit())
CASE_STORE = default_store()
AUTH_STORE = AuthStore(CASE_STORE.path)
RATE_LIMITER = RateLimiter(CASE_STORE.path)
# Submitted content, administrator verification and the results index (review.py, results.py).
REVIEW_STORE = ReviewStore(CASE_STORE.path)
app.router.routes.extend(build_router(AUTH_STORE).routes)


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse()


def _not_applicable(reason: str) -> ModuleResult:
    return ModuleResult(status=ModuleStatus.NOT_APPLICABLE, limitations=[reason])


def _replay_mode() -> bool:
    """Offline mode stops every outside request."""
    return bool(os.getenv("OFFLINE_MODE"))


def _follow_short_link(url: str | None) -> str | None:
    return expand_shortener(url) if url and not _replay_mode() else None


LINK_CHECK_LIMIT_SECONDS = 30.0


def _submission(inputs: list[str], search_web: bool) -> dict[str, Any]:
    now = datetime.now(UTC).isoformat(timespec="seconds")
    return {"submitted_at": now, "started_at": now, "inputs": inputs, "search_web": search_web}


def _report_pdf(report: dict[str, Any]) -> bytes:
    try:
        return render_report_pdf(report)
    except ImportError:
        # Without the PDF library, export still works in the simpler form.
        return render_pdf(report)


MAX_SEARCHED_CASES = 500


def _read_note(link: LinkAnalysis | None, url: str | None, segments: list[Segment]) -> None:
    """On a notes, clipboard or paste site the address is only an ID: the note is the content (29 November 2026). When the
    page was opened, its note goes through the scam checks as typed text would. When it wasn't, say what would decide it."""
    if link is None or not url or not is_notes_host(url):
        return
    link.notes_site = True
    note = (link.page.text or "").strip() if link.page.status is ModuleStatus.COMPLETE else ""
    if len(note.split()) >= 3:
        segments.append(Segment(LINKED_NOTE, note[:20_000]))
        link.note_read = True
        return
    why = link.page.reason or "the page wasn't opened"
    link.limitations.append(f"This link opens a note on {host_kind(url).name or link.host_operator or 'a notes site'}. What matters is the note, which couldn't be read here "
                            f"({why[0].lower() + why[1:].rstrip('.')}). Paste the note's text into the message box to check it.")


def _check_link(url: str | None, search_web: bool) -> LinkAnalysis | None:
    """Look into a link. Opening it or asking a registry about it needs the user's consent."""
    if not url:
        return None
    if _replay_mode():
        return investigate_link(url, offline_reason="Offline mode, so this was not checked.")
    # The feeds are downloaded whole and learn nothing about the link, so they run without consent too.
    feeds = DEFAULT_FEEDS if os.getenv("LINK_THREAT_FEEDS", "on").casefold() != "off" else None
    if not search_web:
        return investigate_link(url, offline_reason="Not opened, because outside requests were not allowed.", feeds=feeds)
    # Run apart with a hard limit, as a site sending its headers very slowly can outlast the request timeouts.
    box: dict[str, LinkAnalysis] = {}

    def work() -> None:
        try:
            box["report"] = investigate_link(url, feeds=feeds)
        except Exception as exc:  # noqa: BLE001 - A failed check must not lose the rest of the case.
            logger.warning("Link check failed: %s", type(exc).__name__)

    worker = threading.Thread(target=work, daemon=True, name="link-check")
    worker.start()
    worker.join(LINK_CHECK_LIMIT_SECONDS)
    if "report" in box:
        return box["report"]
    report = investigate_link(url, offline_reason="The link check failed or ran out of time, so only the address was checked.")
    report.live_failed = True
    return report


def _store_case(
    text_result: ModuleResult | None,
    url_result: ModuleResult | None,
    claims: list[str] | None = None,
    replay_label: str | None = None,
    *,
    case_id: str | None = None,
    link_analysis: LinkAnalysis | None = None,
    submission: dict[str, Any] | None = None,
    segments: list[Segment] | None = None,
    extracted_urls: list[str] | None = None,
    link_url: str | None = None,
    search_web: bool = False,
    raw_text: str | None = None,
    raw_url: str | None = None,
    email_analysis: Any = None,
    page_analysis: Any = None,
    sender_check: Any = None,
) -> AnalysisResponse:
    """Build and save a case, and return it as the person asking may see it (review.for_viewer).

    ``search_web`` is True only when the user allowed outside requests. ``segments`` is the message text the scam checks
    read; claims come from the typed text. ``raw_text`` and ``raw_url`` are what was submitted, kept for the reviewer.
    """
    uncertainties = [NO_EXTERNAL_CHECK]
    recommended_actions = ["Verify factual claims with trusted sources before sharing."]
    if replay_label:
        uncertainties.append(replay_label)

    case_id = case_id or str(uuid4())
    claim_records, claim_analysis = build_claims(claims or [], search_web=search_web)
    if claim_analysis and claim_analysis.verification.comparison_status is ModuleStatus.COMPLETE:
        uncertainties[uncertainties.index(NO_EXTERNAL_CHECK)] = (
            "Claim results come from comparing public sources by model. They are signals, not proof. "
            "No domain reputation source was queried."
        )
    if segments is None:
        segments = [Segment(USER_TEXT, "\n".join(claims))] if claims else []
    scam_analysis = build_scam_analysis(segments) if any(item.text.strip() for item in segments) else None
    if scam_analysis and text_result:
        # Shown as evidence, but not scored: the unified risk step decides what counts.
        text_result.evidence.extend(
            f"Scam warning sign ({item.category}, from {SOURCE_LABELS.get(item.source, item.source)}): {item.why} Found: {item.quote!r}"
            for item in scam_analysis.signs
        )
    if scam_analysis and scam_analysis.assessment == WARNING_SIGNS:
        recommended_actions.append(
            "Do not pay, share a code or password, or click links in this message. Contact the organization "
            "through its official website or number."
        )
    if text_result and claim_analysis:
        # Shown as evidence, but not scored: the unified risk step decides what counts.
        text_result.evidence.extend(
            f"Possible inconsistency between statements: {item.explanation}"
            for item in claim_analysis.inconsistencies
        )

    if link_analysis and url_result:
        # Shown as evidence, but not scored: the unified risk step decides what counts.
        url_result.evidence.extend(f"Link warning sign: {item.why}" for item in link_analysis.signs)
    if link_analysis and link_analysis.assessment == WARNING_SIGNS:
        recommended_actions.append(
            "Do not open this link or enter any details. Go to the organization's official site directly instead."
        )

    # Runs on this machine and sends nothing out. A server can turn it off. The scam-message model
    # is part of scam_analysis and is counted there, so it doesn't adjust trust a second time.
    if link_analysis:
        (score_address if os.getenv("TRUST_MODELS", "on").casefold() != "off" else mark_address)(link_analysis, link_url)
    # A language model reads the opened page (link_ai.py): shown, not scored. Only with a page, a model, and consent.
    link_ai_reading = link_ai.read(link_analysis, link_url, outside_allowed=search_web and not _replay_mode())
    unified = build_unified_risk(
        text=text_result,
        url=url_result,
        claims=claim_records,
        claim_analysis=claim_analysis,
        scam_analysis=scam_analysis,
        link_analysis=link_analysis,
        email_analysis=email_analysis,
        page_analysis=page_analysis,
        sender_check=sender_check,
        link_ai=link_ai_reading,
    )
    # Said from the components that set the level.
    disagreement = disagreement_note(component_levels(unified))
    uncertainties[1:1] = [disagreement] if disagreement else []
    note = scoring_note(scam_analysis, link_analysis)
    if note:
        uncertainties.insert(0, note)
    summary = summary_for(unified)
    # The decision engine (decision.py): contextual reading, a secondary analysis when needed, and the final assessment.
    # They can only add caution to the fused level; they never lower it.
    context_text = raw_text if raw_text is not None else "\n".join(item.text for item in segments)
    pipeline = pipeline_versions()
    url_kept = raw_url if raw_url is not None else link_url
    # A link sent on its own is read too (29 November 2026): until then the contextual AI saw nothing and stayed silent.
    reading = context_text if context_text.strip() else (f"A link was sent on its own, with no message: {url_kept}" if url_kept else "")
    contextual_analysis = contextual_analyse(reading, Signals(scam_analysis, link_analysis, unified, sender_check))
    # What administrators have verified (verified_memory.py): the closest samples guide the language model, and an exact
    # or near-identical one decides the level.
    memory = verified_memory.memory(CASE_STORE.path)
    masked = redact(context_text) if context_text else None
    examples = [contextual.Example(sample.text, sample.risk.value, score) for sample, score in memory.similar(masked)] if masked else []
    final, contextual_analysis = decision.assess(
        reading or None, scam_analysis, link_analysis, unified, contextual_analysis,
        outside_allowed=search_web and not _replay_mode(), model_version=pipeline.get("model_version") or pipeline.get("model_label"),
        examples=examples, link_alone=bool(url_kept) and not context_text.strip(), sender=sender_check,
    )
    final = decision.apply_verified(final, memory.lookup(input_hash(context_text or None, url_kept), masked), link_analysis, masked)
    final = decision.three_way(final)
    risk = final.risk_level
    if risk is not unified.level:
        summary = f"{final.explanation} {summary}"
    if claim_analysis and claim_analysis.verification.status is ModuleStatus.COMPLETE:
        # What the sources said matters most to a reader, so it comes first.
        counts = Counter(record.verdict.value.replace("_", " ") for record in claim_records if record.verdict)
        summary = "Compared with public sources: " + ", ".join(f"{count} {name}" for name, count in counts.items()) + f". {summary}"

    result = AnalysisResponse(
        case_id=case_id,
        overall_risk=risk,
        summary=summary,
        modules={
            "text": text_result or _not_applicable("No text was submitted."),
            "url": url_result or _not_applicable("No URL was submitted."),
        },
        claims=claim_records,
        claim_analysis=claim_analysis,
        scam_analysis=scam_analysis,
        link_analysis=link_analysis,
        email_analysis=email_analysis,
        sender_check=sender_check,
        page_analysis=page_analysis,
        link_ai=link_ai_reading,
        unified_risk=unified,
        uncertainties=uncertainties,
        recommended_actions=recommended_actions,
        safety_recommendations=build_recommendations(scam_analysis, link_analysis, unified),
        extracted_urls=extracted_urls or [],
        is_replay=replay_label is not None,
        replay_label=replay_label,
        contextual_analysis=contextual_analysis,
        final_assessment=final,
        classification=final.classification,
    )
    if EVALUATING.get():
        # An evaluation run (evaluation.py): the same pipeline, nothing saved to anyone's history or the dashboards.
        return result
    CASES[case_id] = result
    CASE_STORE.save(result, owner_id=current_owner())
    CASE_STORE.save_detail(case_id, "submission", {**(submission or {}), "completed_at": datetime.now(UTC).isoformat(timespec="seconds")})
    CASE_STORE.save_detail(case_id, "pipeline", pipeline)
    REVIEW_STORE.record_submission(case_id, context_text or None, url_kept)
    REVIEW_STORE.index(result, current_owner(), context_text or None, url_kept, final.model_version)
    return _present(result)


def _present(case: AnalysisResponse) -> AnalysisResponse:
    """The AI result as saved, shown at once, with an administrator's published verification beside it."""
    return for_viewer(case, REVIEW_STORE.state(case), admin=current_is_admin())


def _find_case(case_id: str) -> AnalysisResponse:
    case = CASES.get(case_id) or CASE_STORE.get(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail=CASE_NOT_FOUND)
    return case


def _message_link(given: str | None, segments: list[Segment]) -> tuple[str | None, list[str]]:
    """The link to check: the one submitted, or else the riskiest one written in the message.

    Every link's address is read, so that a genuine link put first can't hide another one behind it.
    """
    found = extract_urls(combined_text(segments))
    if given or not found:
        chosen = given
    else:
        chosen = max(found, key=lambda item: address_risk(inner_link(item) or item)) if len(found) > 1 else found[0]
    if not chosen:
        return None, found
    # A redirector's own domain says nothing about where it sends you, and a phishing page can name the real bank as where it
    # sends you afterwards. So of the address and the one it forwards to, the riskier is checked.
    inner = inner_link(chosen)
    return (inner if inner and address_risk(inner) >= address_risk(chosen) else chosen), found


def _note_found_link(
    url_result: ModuleResult | None, link_analysis: LinkAnalysis | None, given: str | None, url: str | None, segments: list[Segment]
) -> None:
    candidates = [given] if given else extract_urls(combined_text(segments))
    outer = next((item for item in candidates if item and item != url and inner_link(item) == url), None)
    if outer and url:
        forwarded = f"The address {urlsplit(outer).hostname} forwards to {urlsplit(url).hostname}, so that address was checked instead."
        for target in (url_result, link_analysis):
            if target is not None:
                target.limitations.insert(0, forwarded)
    if given or not url:
        return
    host = url.split("://", 1)[-1].split("/")[0].casefold()
    where = next((SOURCE_LABELS[item.source] for item in segments if host in item.text.casefold()), "the message")
    note = f"This link was found written in {where}, not submitted separately."
    others = len(extract_urls(combined_text(segments))) - 1
    if others > 0:
        note += f" The message has {others} more link(s). Each address was read, and this one looked riskiest."
    for target in (url_result, link_analysis):
        if target is not None:
            target.limitations.insert(0, note)


@app.post("/api/cases/analyze", response_model=AnalysisResponse)
def analyze_case(request: AnalyzeRequest) -> AnalysisResponse:
    email_raw = request.email if request.email and request.email.strip() else (request.text if looks_like_email(request.text) else None)
    html = request.html if request.html and request.html.strip() else None
    submission = _submission(["text"] * bool(request.text) + ["link"] * bool(request.url) + ["email"] * bool(email_raw) + ["page"] * bool(html), request.search_web)
    # An email's subject and body also go through the scam-message checks, as typed text would.
    text = request.text or (email_body_text(email_raw) if email_raw else None)
    email_analysis = read_email(email_raw) if email_raw else None
    sender = check_sender(email_raw) if email_raw else None
    page_analysis = read_page(html, str(request.url) if request.url else None) if html else None
    text_result, claims = analyze_text(text) if text else (None, [])
    segments = [Segment(USER_TEXT, text)] if text and text.strip() else []
    given = str(request.url) if request.url else None
    url, found = _message_link(given, segments)
    if not request.search_web:
        url_result = analyze_url(url) if url else None
        link_analysis = _check_link(url, False)
    else:
        destination = _follow_short_link(url)
        url_result = analyze_url(url, destination, follow_tried=not _replay_mode()) if url else None
        link_analysis = _check_link(url, True)
    _note_found_link(url_result, link_analysis, given, url, segments)
    _read_note(link_analysis, url, segments)
    return _store_case(
        text_result, url_result, claims=claims, link_analysis=link_analysis, submission=submission,
        segments=segments, extracted_urls=found, link_url=url, search_web=request.search_web,
        raw_text=text, raw_url=given, email_analysis=email_analysis, page_analysis=page_analysis, sender_check=sender,
    )


# --- The Evaluation page (evaluation.py) ------------------------------------------------------------------------
EVALUATING: ContextVar[bool] = ContextVar("evaluating", default=False)


def evaluation_dir() -> Path:
    from backend.text.paths import DATA_ROOT

    return DATA_ROOT / "evaluation"


# One run at a time, in the background: with the contextual AI, 62 cases take minutes. The page polls its progress.
EVALUATION_JOB: dict[str, Any] = {"status": "idle"}
_EVALUATION_LOCK = threading.Lock()


def evaluate_cases(use_ai: bool = False) -> dict[str, Any]:
    """Run the labelled evaluation set through the live pipeline, save the result, and return it."""
    marks = (EVALUATING.set(True), contextual.AI_OFF.set(not use_ai))

    def progress(done: int, total: int) -> None:
        EVALUATION_JOB.update(done=done, total=total)

    try:
        # Three at a time with the AI stays under the free tier's 40 requests a minute; the local checks run one by one.
        result = evaluation.run(lambda case: analyze_case(AnalyzeRequest(text=case.get("text"), url=case.get("url"), search_web=False)),
                                workers=3 if use_ai else 1, progress=progress)
    finally:
        EVALUATING.reset(marks[0])
        contextual.AI_OFF.reset(marks[1])
    result["contextual_ai"] = "on" if use_ai and contextual.provider() != "local" else "off"
    result["model"] = pipeline_versions().get("model_label")
    folder = evaluation_dir()
    folder.mkdir(parents=True, exist_ok=True)
    body = json.dumps(result, indent=1, ensure_ascii=False)
    (folder / f"run-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}.json").write_text(body, encoding="utf-8")
    (folder / "latest.json").write_text(body, encoding="utf-8")
    return result


evaluation_router = APIRouter(prefix="/api/admin/evaluation", dependencies=[Depends(require_admin)])


@evaluation_router.get("")
def evaluation_latest() -> dict[str, Any]:
    folder = evaluation_dir()
    try:
        latest = json.loads((folder / "latest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        latest = None
    history = []
    for path in sorted(folder.glob("run-*.json"))[-10:] if folder.exists() else []:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        history.append({"run_at": data.get("run_at"), "n": data.get("n"), "contextual_ai": data.get("contextual_ai"), "model": data.get("model"),
                        **{key: data["binary"].get(key) for key in ("precision", "recall", "f1", "accuracy", "false_positive_rate")}})
    with sqlite3.connect(CASE_STORE.path) as connection:
        verified = evaluation.verified_matrix(connection)
    return {"latest": latest, "history": history, "verified": verified, "cases": len(evaluation.load_cases()), "job": dict(EVALUATION_JOB),
            "contextual_ai_configured": os.getenv("CONTEXTUAL_AI_PROVIDER", "local").strip().casefold() in ("openai", "anthropic")}


def _evaluation_job(use_ai: bool) -> None:
    try:
        result = evaluate_cases(use_ai=use_ai)
        EVALUATION_JOB.update(status="done", finished_at=result["run_at"], error=None)
    except Exception as exc:
        logger.exception("Evaluation run failed")
        EVALUATION_JOB.update(status="failed", error=f"{type(exc).__name__}: {exc}"[:300])


@evaluation_router.post("/run", status_code=202)
def evaluation_run(use_ai: bool = Query(default=False), wait: bool = Query(default=False)) -> dict[str, Any]:
    """Starts a run in the background and returns at once; ``wait`` runs it in the request (tests, scripts)."""
    with _EVALUATION_LOCK:
        if EVALUATION_JOB.get("status") == "running":
            return dict(EVALUATION_JOB)
        EVALUATION_JOB.clear()
        EVALUATION_JOB.update(status="running", use_ai=use_ai, started_at=datetime.now(UTC).isoformat(timespec="seconds"), done=0,
                              total=len(evaluation.load_cases()), error=None)
    if wait:
        _evaluation_job(use_ai)
    else:
        threading.Thread(target=_evaluation_job, args=(use_ai,), daemon=True, name="evaluation").start()
    return dict(EVALUATION_JOB)


app.include_router(evaluation_router)


@app.get("/api/evaluation/summary")
def evaluation_summary() -> dict[str, Any]:
    """How the app scored on the latest labelled evaluation: headline figures only, for every user."""
    try:
        latest = json.loads((evaluation_dir() / "latest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        latest = None
    return {"summary": evaluation.public_summary(latest)}


@app.get("/api/cases", response_model=CaseHistoryResponse)
def list_cases(
    limit: int = Query(default=25, ge=1, le=100),
    risk_level: RiskLevel | None = None,
    q: Annotated[str | None, Query(max_length=200, description="Words to find in a saved report.")] = None,
    kind: Annotated[Literal["link", "text", "scam"] | None, Query()] = None,
) -> CaseHistoryResponse:
    if not q and not kind:
        cases, total = CASE_STORE.list(limit=limit, risk_level=risk_level, owner_id=current_owner())
        states = REVIEW_STORE.states(cases)
        return CaseHistoryResponse(cases=[_summary(item, states[item.case_id].status) for item in cases], total=total)
    # Only the newest reports are searched, which keeps this quick on a local database. The results dashboard
    # (/api/me/results) filters on the server instead.
    found = []
    needle = (q or "").casefold()
    stored = CASE_STORE.recent(MAX_SEARCHED_CASES, current_owner())
    states = REVIEW_STORE.states(stored)
    for case in stored:
        if risk_level and case.overall_risk is not risk_level:
            continue
        if kind and kind not in case_kinds(case):
            continue
        if needle and needle not in case.model_dump_json().casefold():
            continue
        found.append(_summary(CaseSummary(**case.model_dump(include=set(CaseSummary.model_fields) - {"review_status", "classification"})), states[case.case_id].status))
    return CaseHistoryResponse(cases=found[:limit], total=len(found))


@app.get("/api/overview")
def overview() -> dict[str, Any]:
    """Counts across saved reports, from their stored results."""
    owner = current_owner()
    stored = CASE_STORE.recent(MAX_SEARCHED_CASES, owner)
    return build_overview(stored, CASE_STORE.list(limit=1, owner_id=owner)[1])


def _summary(item: CaseSummary, status: Any) -> CaseSummary:
    level = RiskLevel.MODERATE if item.overall_risk is RiskLevel.INCONCLUSIVE else item.overall_risk
    return item.model_copy(update={"review_status": status, "overall_risk": level, "classification": decision.classify(level)})


@app.get("/api/replay/scenarios", response_model=ReplayScenariosResponse)
def replay_scenarios() -> ReplayScenariosResponse:
    return ReplayScenariosResponse(scenarios=list_scenarios())


@app.post("/api/replay/{scenario_id}/start", response_model=AnalysisResponse)
def start_replay(scenario_id: str) -> AnalysisResponse:
    scenario = get_scenario(scenario_id)
    if scenario is None:
        raise HTTPException(status_code=404, detail="Replay scenario not found")
    text_result, claims = analyze_text(scenario.text)
    link = str(scenario.url) if scenario.url else None
    url_result = analyze_url(link) if link else None
    link_analysis = investigate_link(link, offline_reason="Replay stays offline, so this was not checked.") if link else None
    return _store_case(
        text_result, url_result, claims=claims, replay_label=scenario.label, link_analysis=link_analysis,
        submission=_submission(["replay"], False), link_url=link, raw_text=scenario.text, raw_url=link,
    )


@app.get("/api/cases/{case_id}/export", response_model=AnalysisResponse)
def export_case(case_id: str) -> AnalysisResponse:
    """Return the stored report as JSON for offline export or presentation, as the person asking may see it."""
    return _present(_find_case(case_id))


@app.delete("/api/cases/{case_id}")
def delete_case(case_id: str) -> dict[str, bool]:
    """Remove a saved case for good. The accounts middleware has already refused a case that isn't the caller's."""
    kept = CASE_STORE.delete(case_id)
    REVIEW_STORE.forget_case(case_id)
    if not (CASES.pop(case_id, None) or kept):
        raise HTTPException(status_code=404, detail=CASE_NOT_FOUND)
    security.event("case_deleted", user=current_owner() or "-")
    return {"deleted": True}


@app.delete("/api/auth/account")
def delete_account(check: PasswordCheck, response: Response) -> dict[str, Any]:
    """Delete the signed-in account, its sessions and its saved cases, for good.

    The password is asked again, so a forgotten open session can't be used to erase someone's account.
    """
    user = CURRENT_USER.get()
    if user is None:
        raise HTTPException(status_code=401, detail="Sign in to delete your account.")
    if AUTH_STORE.check_password(user.email, check.password) is None:
        security.event("account_delete_refused", user=user.id)
        raise HTTPException(status_code=401, detail="That password doesn't match.")
    case_ids = CASE_STORE.case_ids_for_owner(user.id)
    for case_id in case_ids:
        CASE_STORE.delete(case_id)
        REVIEW_STORE.forget_case(case_id)
        CASES.pop(case_id, None)
    AUTH_STORE.delete_user(user.id)
    response.delete_cookie(COOKIE_NAME, path="/")
    security.event("account_deleted", user=user.id, cases=len(case_ids))
    return {"deleted": True, "cases_deleted": len(case_ids)}


@app.get("/api/cases/{case_id}", response_model=AnalysisResponse)
def get_case(case_id: str) -> AnalysisResponse:
    return _present(_find_case(case_id))


def _report(case_id: str) -> dict[str, Any]:
    """The summary fields stay for readers of the JSON, and the sections are what both views draw. Reviewed cases only."""
    case = _present(_find_case(case_id))
    return {**build_report(case), **build_sections(case, CASE_STORE.get_detail(case_id, "submission"))}


@app.get("/api/cases/{case_id}/report")
def get_report(case_id: str) -> dict[str, Any]:
    return _report(case_id)


@app.get("/api/cases/{case_id}/report.pdf")
def get_report_pdf(case_id: str) -> Response:
    # The name comes from the stored ID, never from the request, as _find_case has matched it.
    name = f"trustfeed-report-{_find_case(case_id).case_id[:8]}.pdf"
    return Response(
        _report_pdf(_report(case_id)),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@app.get("/api/cases/{case_id}/explanation", response_model=ExplanationResponse)
def get_explanation(case_id: str) -> ExplanationResponse:
    """Explain every check from what was really run. Anything not run is listed as missing. Reviewed cases only."""
    return build_explanation(_present(_find_case(case_id)))


app.router.routes.extend(build_admin_router(CASE_STORE, REVIEW_STORE, _find_case).routes)


# --- My Results and feedback (28 November 2026). The accounts middleware already limits /api/cases/{id} to its owner. ---


def _signed_in() -> Any:
    from backend.api.app.auth import CURRENT_USER

    user = CURRENT_USER.get()
    if user is None:
        raise HTTPException(status_code=401, detail="Sign in to see your results and give feedback.")
    return user


@app.get("/api/me/results")
def my_results(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    sort: Literal["created_at", "risk_score", "risk_level", "classification"] = "created_at",
    order: Literal["asc", "desc"] = "desc",
    classification: Annotated[str | None, Query(max_length=40)] = None,
    risk_level: RiskLevel | None = None,
    submission_type: Annotated[str | None, Query(max_length=20)] = None,
    feedback_status: Annotated[str | None, Query(max_length=30)] = None,
    date_from: Annotated[str | None, Query(max_length=10)] = None,
    date_to: Annotated[str | None, Query(max_length=10)] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
) -> dict[str, Any]:
    """The signed-in user's own results, filtered, sorted and paged on the server."""
    user = _signed_in()
    filters = {"classification": classification, "risk_level": risk_level.value if risk_level else None, "submission_type": submission_type,
               "feedback_status": feedback_status, "date_from": date_from, "date_to": date_to, "q": q}
    with REVIEW_STORE._connect() as connection:
        return results.query(connection, filters, owner=user.id, scoped=True, page=page, page_size=page_size, sort=sort, order=order)


@app.get("/api/me/results.csv")
def my_results_csv(
    sort: Literal["created_at", "risk_score", "risk_level", "classification"] = "created_at",
    order: Literal["asc", "desc"] = "desc",
    classification: Annotated[str | None, Query(max_length=40)] = None,
    risk_level: RiskLevel | None = None,
    submission_type: Annotated[str | None, Query(max_length=20)] = None,
    feedback_status: Annotated[str | None, Query(max_length=30)] = None,
    date_from: Annotated[str | None, Query(max_length=10)] = None,
    date_to: Annotated[str | None, Query(max_length=10)] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
) -> Response:
    """The signed-in user's results as a CSV file, with the same filters as the table. Message previews are masked."""
    user = _signed_in()
    filters = {"classification": classification, "risk_level": risk_level.value if risk_level else None, "submission_type": submission_type,
               "feedback_status": feedback_status, "date_from": date_from, "date_to": date_to, "q": q}
    with REVIEW_STORE._connect() as connection:
        body, rows, cut = results.export_csv(connection, filters, owner=user.id, scoped=True, sort=sort, order=order)
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M")
    headers = {"Content-Disposition": f'attachment; filename="safeshield-results-{stamp}.csv"', "X-Rows": str(rows), "X-Truncated": "yes" if cut else "no",
               "Access-Control-Expose-Headers": "Content-Disposition, X-Rows, X-Truncated", "Cache-Control": "no-store"}
    # The byte-order mark lets Excel open the file as UTF-8, so Hindi and the rupee sign survive.
    return Response(content="﻿" + body, media_type="text/csv; charset=utf-8", headers=headers)


@app.get("/api/me/analytics")
def my_analytics(days: int = Query(default=30, ge=7, le=365)) -> dict[str, Any]:
    user = _signed_in()
    with REVIEW_STORE._connect() as connection:
        return results.analytics(connection, owner=user.id, scoped=True, days=days)


@app.get("/api/cases/{case_id}/feedback")
def get_my_feedback(case_id: str) -> dict[str, Any]:
    user = _signed_in()
    _find_case(case_id)
    return {"feedback": user_feedback.for_case(CASE_STORE.path, case_id, user.id)}


@app.post("/api/cases/{case_id}/feedback", status_code=201)
def give_feedback(case_id: str, body: user_feedback.FeedbackIn, request: Request) -> dict[str, Any]:
    """Store the user's view of the AI result for an administrator to verify. It changes nothing else."""
    user = _signed_in()
    case = _find_case(case_id)
    if CASE_STORE.owner_of(case_id)[1] != user.id:
        raise HTTPException(status_code=403, detail="Feedback can be given only on your own results, checked while signed in.")
    submitted = REVIEW_STORE.submission(case_id) or {}
    pipeline = CASE_STORE.get_detail(case_id, "pipeline") or {}
    try:
        record = user_feedback.submit(CASE_STORE.path, case, user.id, body, input_hash=submitted.get("input_hash"),
                                      model_version=pipeline.get("model_version") or pipeline.get("model_label"))
    except user_feedback.FeedbackError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.message) from exc
    security.event("feedback_submitted", request, user=user.id, verdict=body.verdict)
    return {"feedback": user_feedback.for_user(record)}


@app.post("/api/cases/{case_id}/feedback/messages", status_code=201)
def add_feedback_information(case_id: str, body: user_feedback.MessageIn) -> dict[str, Any]:
    user = _signed_in()
    mine = user_feedback.for_case(CASE_STORE.path, case_id, user.id)
    if mine is None:
        raise HTTPException(status_code=404, detail="You haven't given feedback on this result.")
    try:
        record = user_feedback.add_message(CASE_STORE.path, mine["id"], user.id, "user", body.body)
    except user_feedback.FeedbackError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.message) from exc
    return {"feedback": user_feedback.for_user(record)}
