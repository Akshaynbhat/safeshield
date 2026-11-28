"""Reviewer routes, under /api/admin (since 28 November 2026). Every one needs a signed-in account with the admin role."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from statistics import median
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from backend.api.app import feedback, security
from backend.api.app.auth import CURRENT_USER, User
from backend.api.app.models import (
    AnalysisResponse,
    ModuleStatus,
    ReviewStatus,
    RiskLevel,
)
from backend.api.app.review import ReviewDecision, ReviewError, ReviewStore, for_viewer
from backend.api.app.store import CaseStore

_OPEN = [ReviewStatus.PENDING, ReviewStatus.NEEDS_EVIDENCE]


def require_admin(request: Request) -> User:
    user = CURRENT_USER.get()
    if user is None:
        raise HTTPException(status_code=401, detail="Sign in with a reviewer account.")
    if not user.is_admin:
        security.event("admin_refused", request, user=user.id)
        raise HTTPException(status_code=403, detail="Only reviewers can do this.")
    return user


class StateChange(BaseModel):
    state: feedback.DataState
    reason: str = Field(max_length=1000)


def build_admin_router(case_store: CaseStore, reviews: ReviewStore, find_case: Callable[[str], AnalysisResponse]) -> APIRouter:
    router = APIRouter(prefix="/api/admin", dependencies=[Depends(require_admin)])

    @router.get("/reviews")
    def review_queue(
        status: Annotated[list[ReviewStatus] | None, Query()] = None,
        risk_level: RiskLevel | None = None,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        """Cases waiting for a decision by default, oldest first. ``status`` may be given more than once."""
        rows, total = reviews.queue(status or _OPEN, risk_level, limit, offset)
        for row in rows:
            row.pop("owner_id", None)
        return {"cases": rows, "total": total}

    @router.get("/cases/{case_id}")
    def review_case(case_id: str) -> dict[str, Any]:
        """Everything about one case: the automated result as saved, what was submitted, its history and duplicates."""
        case = find_case(case_id)
        state = reviews.state(case)
        submitted = reviews.submission(case_id) or {}
        return {
            "case": for_viewer(case, state, reviewer=True),
            "submission": {
                "text": submitted.get("raw_text"),
                "url": submitted.get("raw_url"),
                "redacted_text": submitted.get("redacted_text"),
                "input_hash": submitted.get("input_hash"),
                "raw_purged_at": submitted.get("raw_purged_at"),
            },
            "pipeline": case_store.get_detail(case_id, "pipeline"),
            "history": reviews.history(case_id),
            "duplicates": reviews.duplicates(case_id),
            "submitted_by_you": case_store.owner_of(case_id)[1] == _user().id,
        }

    @router.post("/cases/{case_id}/review")
    def decide(case_id: str, decision: ReviewDecision, request: Request) -> dict[str, Any]:
        case = find_case(case_id)
        reviewer = _user()
        try:
            state, event, record = reviews.decide(
                case, decision, reviewer.id, case_store.owner_of(case_id)[1], case_store.get_detail(case_id, "pipeline")
            )
        except ReviewError as exc:
            security.event("review_refused", request, user=reviewer.id, status=exc.status)
            raise HTTPException(status_code=exc.status, detail=exc.message) from exc
        security.event("case_reviewed", request, user=reviewer.id, action=decision.action.value)
        return {"review": state, "event": event, "feedback_id": record["id"] if record else None}

    @router.get("/feedback")
    def list_feedback(
        state: feedback.DataState | None = None,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        rows, total = feedback.list_records(case_store.path, state, limit, offset)
        return {"records": rows, "total": total}

    @router.post("/feedback/{record_id}/state")
    def change_state(record_id: str, change: StateChange, request: Request) -> dict[str, Any]:
        who = _user()
        try:
            record = feedback.set_state(case_store.path, record_id, change.state, change.reason, who.id)
        except feedback.FeedbackError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.message) from exc
        security.event("feedback_state", request, user=who.id, state=change.state.value)
        return record

    @router.get("/monitoring")
    def monitoring(limit: int = Query(default=500, ge=1, le=2000)) -> dict[str, Any]:
        """Counts over the newest saved cases and every review, for watching how the checks hold up."""
        return build_monitoring(case_store, reviews, limit)

    @router.get("/models")
    def models() -> dict[str, Any]:
        from backend.text import model_registry

        return model_registry.status()

    return router


def _user() -> User:
    user = CURRENT_USER.get()
    assert user is not None  # require_admin has run.
    return user


def _rate(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def build_monitoring(case_store: CaseStore, reviews: ReviewStore, limit: int) -> dict[str, Any]:
    with case_store._connect() as connection:
        cases = [AnalysisResponse.model_validate_json(row[0]) for row in connection.execute(
            "SELECT response_json FROM cases ORDER BY created_at DESC LIMIT ?", (limit,)
        )]
        events = [dict(row) for row in connection.execute("SELECT status, correction, original_risk, final_risk FROM review_events")]
        records = [dict(row) for row in connection.execute("SELECT model_id, correction, final_label, original_risk, data_state FROM feedback")]
        details = {row[0]: row[1] for row in connection.execute("SELECT case_id, detail_json FROM case_details WHERE kind = 'submission'")}
    states = reviews.states(cases)
    real = [case for case in cases if not case.is_replay]
    contextual = [case.contextual_analysis for case in real if case.contextual_analysis]
    durations = []
    import json
    from datetime import datetime

    for case in real:
        raw = details.get(case.case_id)
        if raw:
            detail = json.loads(raw)
            if detail.get("started_at") and detail.get("completed_at"):
                durations.append((datetime.fromisoformat(detail["completed_at"]) - datetime.fromisoformat(detail["started_at"])).total_seconds())
    published = [item for item in events if item["status"] in ("approved", "corrected", "uncertain")]
    by_model: dict[str, Counter[str]] = {}
    for record in records:
        counter = by_model.setdefault(record["model_id"] or "none", Counter())
        counter["reviewed"] += 1
        counter[record["correction"] or "kept"] += 1
    # Of the cases a reviewer judged fraudulent, how many the checks had put at High or above, and so on.
    flagged = [item for item in published if item["original_risk"] in ("high", "critical")]
    judged_bad = [item for item in published if item["final_risk"] in ("high", "critical")]
    return {
        "cases_read": len(cases),
        "awaiting_review": sum(1 for state in states.values() if not state.published),
        "review_status": dict(Counter(state.status.value for state in states.values())),
        "automated_levels": dict(Counter(case.overall_risk.value for case in real)),
        "inconclusive_share": _rate(sum(case.overall_risk is RiskLevel.INCONCLUSIVE for case in real), len(real)),
        "decisions": len(published),
        "corrections": dict(Counter(item["correction"] for item in published if item["correction"])),
        "correction_rate": _rate(sum(1 for item in published if item["correction"]), len(published)),
        "reviewed_precision_at_high": _rate(sum(item["final_risk"] in ("high", "critical") for item in flagged), len(flagged)),
        "reviewed_recall_at_high": _rate(sum(item["original_risk"] in ("high", "critical") for item in judged_bad), len(judged_bad)),
        "by_model": {name: dict(counter) for name, counter in by_model.items()},
        "feedback_states": dict(Counter(record["data_state"] for record in records)),
        "contextual": {
            "runs": len(contextual),
            "failed": sum(1 for item in contextual if item.status is not ModuleStatus.COMPLETE or item.reason),
            "injection_suspected": sum(1 for item in contextual if item.injection_suspected),
            "providers": dict(Counter(item.provider for item in contextual)),
            "tokens": sum((item.usage.input_tokens + item.usage.output_tokens) for item in contextual if item.usage),
            "estimated_cost_usd": round(sum(item.usage.estimated_cost_usd for item in contextual if item.usage), 4),
        },
        "processing_seconds": {"median": round(median(durations), 2) if durations else None, "max": round(max(durations), 2) if durations else None},
        "notes": [
            "Precision and recall here are against reviewers' decisions on the cases they reviewed, which are not a random sample and not ground truth.",
            "Replays are left out of the automated counts.",
        ],
    }
