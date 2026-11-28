"""Administrator routes, under /api/admin. Every one needs a signed-in account with the admin role, checked here on the
server: the dashboard hiding a button is never the protection."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from statistics import median
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from backend.api.app import audit, feedback, results, security, user_feedback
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
EVALUATION_RESULTS = Path(__file__).resolve().parents[2] / "text" / "evaluation" / "results" / "app_real_eval.json"


def require_admin(request: Request) -> User:
    user = CURRENT_USER.get()
    if user is None:
        raise HTTPException(status_code=401, detail="Sign in with an administrator account.")
    if not user.is_admin:
        security.event("admin_refused", request, user=user.id)
        raise HTTPException(status_code=403, detail="Only administrators can do this.")
    return user


class StateChange(BaseModel):
    state: feedback.DataState
    reason: str = Field(max_length=1000)


def build_admin_router(case_store: CaseStore, reviews: ReviewStore, find_case: Callable[[str], AnalysisResponse]) -> APIRouter:
    router = APIRouter(prefix="/api/admin", dependencies=[Depends(require_admin)])

    def _feedback_error(exc: user_feedback.FeedbackError, request: Request, who: str) -> HTTPException:
        security.event("feedback_decision_refused", request, user=who, status=exc.status)
        return HTTPException(status_code=exc.status, detail=exc.message)

    # --- results ------------------------------------------------------------------------------------------------------

    @router.get("/results")
    def all_results(
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=25, ge=1, le=100),
        sort: Literal["created_at", "risk_score", "risk_level", "classification"] = "created_at",
        order: Literal["asc", "desc"] = "desc",
        user: Annotated[str | None, Query(max_length=40)] = None,
        classification: Annotated[str | None, Query(max_length=40)] = None,
        risk_level: RiskLevel | None = None,
        submission_type: Annotated[str | None, Query(max_length=20)] = None,
        feedback_status: Annotated[str | None, Query(max_length=30)] = None,
        verification_status: Annotated[str | None, Query(max_length=30)] = None,
        training: Annotated[str | None, Query(max_length=30)] = None,
        model_version: Annotated[str | None, Query(max_length=200)] = None,
        language: Annotated[str | None, Query(max_length=40)] = None,
        category: Annotated[str | None, Query(max_length=60)] = None,
        date_from: Annotated[str | None, Query(max_length=10)] = None,
        date_to: Annotated[str | None, Query(max_length=10)] = None,
        include_replays: bool = False,
        q: Annotated[str | None, Query(max_length=200)] = None,
    ) -> dict[str, Any]:
        """Every user's results, filtered, sorted and paged on the server. Users appear only as a short reference."""
        filters = {key: value for key, value in locals().items() if key not in ("page", "page_size", "sort", "order")}
        filters["risk_level"] = risk_level.value if risk_level else None
        with reviews._connect() as connection:
            return results.query(connection, filters, owner=None, scoped=False, page=page, page_size=page_size, sort=sort, order=order)

    @router.get("/analytics")
    def analytics(days: int = Query(default=30, ge=7, le=365)) -> dict[str, Any]:
        return build_analytics(case_store, reviews, days)

    # --- one case -----------------------------------------------------------------------------------------------------

    @router.get("/reviews")
    def review_queue(
        status: Annotated[list[ReviewStatus] | None, Query()] = None,
        risk_level: RiskLevel | None = None,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        """Cases by administrator verification state, oldest first. ``status`` may be given more than once."""
        rows, total = reviews.queue(status or _OPEN, risk_level, limit, offset)
        for row in rows:
            row.pop("owner_id", None)
        return {"cases": rows, "total": total}

    @router.get("/cases/{case_id}")
    def review_case(case_id: str) -> dict[str, Any]:
        """Everything about one case: the AI result as saved, what was submitted, feedback, decisions and duplicates."""
        case = find_case(case_id)
        state = reviews.state(case)
        submitted = reviews.submission(case_id) or {}
        owner = case_store.owner_of(case_id)[1]
        with reviews._connect() as connection:
            ids = [row[0] for row in connection.execute("SELECT id FROM user_feedback WHERE case_id = ? ORDER BY created_at", (case_id,))]
            trail = audit.entries(connection, target_ids=[case_id, *ids])
        given = [_admin_view(user_feedback.get(case_store.path, item)) for item in ids]
        for entry in trail:
            entry["actor"] = results.user_ref(entry.pop("actor_id"))
        return {
            "case": for_viewer(case, state, admin=True),
            "user": results.user_ref(owner),
            "submission": {
                "text": submitted.get("raw_text"),
                "url": submitted.get("raw_url"),
                "redacted_text": submitted.get("redacted_text"),
                "input_hash": submitted.get("input_hash"),
                "raw_purged_at": submitted.get("raw_purged_at"),
            },
            "pipeline": case_store.get_detail(case_id, "pipeline"),
            "history": reviews.history(case_id),
            "user_feedback": given,
            "audit": trail,
            "duplicates": reviews.duplicates(case_id),
            "submitted_by_you": owner == _user().id,
        }

    @router.post("/cases/{case_id}/review")
    def decide(case_id: str, decision: ReviewDecision, request: Request) -> dict[str, Any]:
        """Verify a case directly, without user feedback. The AI result stays as it was."""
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

    # --- user feedback ------------------------------------------------------------------------------------------------

    @router.get("/user-feedback")
    def feedback_queue(
        status: Annotated[list[user_feedback.FeedbackStatus] | None, Query()] = None,
        verdict: Literal["correct", "incorrect"] | None = None,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        statuses = [item.value for item in (status or list(user_feedback.OPEN))]
        return user_feedback.queue(case_store.path, statuses, verdict, limit, offset)

    @router.post("/user-feedback/{feedback_id}/start")
    def start(feedback_id: str, request: Request) -> dict[str, Any]:
        who = _user()
        try:
            return _admin_view(user_feedback.start_review(case_store.path, feedback_id, who.id))
        except user_feedback.FeedbackError as exc:
            raise _feedback_error(exc, request, who.id) from exc

    @router.post("/user-feedback/{feedback_id}/decision")
    def decide_feedback(feedback_id: str, body: user_feedback.FeedbackDecision, request: Request) -> dict[str, Any]:
        who = _user()
        try:
            record = user_feedback.get(case_store.path, feedback_id)
            case = find_case(record["case_id"])
            updated = user_feedback.decide(
                case_store.path, feedback_id, who.id, body, reviews=reviews, case=case,
                owner_id=case_store.owner_of(case.case_id)[1], pipeline=case_store.get_detail(case.case_id, "pipeline"),
            )
        except user_feedback.FeedbackError as exc:
            raise _feedback_error(exc, request, who.id) from exc
        security.event("feedback_decided", request, user=who.id, action=body.action)
        return _admin_view(updated)

    @router.post("/user-feedback/{feedback_id}/training")
    def decide_training(feedback_id: str, body: user_feedback.TrainingDecision, request: Request) -> dict[str, Any]:
        who = _user()
        try:
            updated = user_feedback.decide_training(case_store.path, feedback_id, who.id, body)
        except user_feedback.FeedbackError as exc:
            raise _feedback_error(exc, request, who.id) from exc
        security.event("training_decided", request, user=who.id, decision=body.decision)
        return _admin_view(updated)

    @router.post("/user-feedback/{feedback_id}/messages", status_code=201)
    def admin_message(feedback_id: str, body: user_feedback.MessageIn) -> dict[str, Any]:
        try:
            return _admin_view(user_feedback.add_message(case_store.path, feedback_id, _user().id, "admin", body.body))
        except user_feedback.FeedbackError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.message) from exc

    # --- verified samples, audit, models ------------------------------------------------------------------------------

    @router.get("/feedback")
    def list_samples(
        state: feedback.DataState | None = None,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        """Verified samples: the only records that can ever reach training, and only once training-approved."""
        rows, total = feedback.list_records(case_store.path, state, limit, offset)
        return {"records": rows, "total": total}

    @router.post("/feedback/{record_id}/state")
    def change_state(record_id: str, change: StateChange, request: Request) -> dict[str, Any]:
        who = _user()
        try:
            record = feedback.set_state(case_store.path, record_id, change.state, change.reason, who.id)
        except feedback.FeedbackError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.message) from exc
        with reviews._connect() as connection:
            audit.record(connection, actor_id=who.id, actor_role="admin", action=f"sample_{change.state.value}", target_type="verified_sample",
                         target_id=record_id, details={"reason": change.reason})
        security.event("feedback_state", request, user=who.id, state=change.state.value)
        return record

    @router.get("/audit")
    def audit_log(target_id: Annotated[str | None, Query(max_length=80)] = None, limit: int = Query(default=100, ge=1, le=500),
                  offset: int = Query(default=0, ge=0)) -> dict[str, Any]:
        with reviews._connect() as connection:
            entries = audit.entries(connection, target_id=target_id, limit=limit, offset=offset)
            check = audit.verify(connection)
        for entry in entries:
            entry["actor"] = results.user_ref(entry.pop("actor_id"))
        return {"entries": entries, "chain": check}

    @router.get("/monitoring")
    def monitoring(limit: int = Query(default=500, ge=1, le=2000)) -> dict[str, Any]:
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


def _admin_view(record: dict[str, Any]) -> dict[str, Any]:
    record = dict(record)
    record["user"] = results.user_ref(record.pop("user_id"))
    for key in ("decided_by", "training_decided_by"):
        if record.get(key):
            record[key] = results.user_ref(record[key])
    return record


def _rate(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def independent_performance() -> list[dict[str, Any]]:
    """Model performance measured on labelled data the model was never trained on. Never from the AI's own predictions,
    and never from user feedback."""
    out: list[dict[str, Any]] = []
    from backend.text.paths import DATA_ROOT

    gate = sorted((DATA_ROOT / "gate").glob("live-*.json"))
    if gate:
        data = json.loads(gate[-1].read_text(encoding="utf-8"))
        out.append({
            "source": "Held-out messages (run_gate_metrics.py)",
            "dataset_version": data.get("eval_set"),
            "evaluated_at": data.get("measured_at"),
            "model": data.get("model"),
            "n": data.get("n"),
            "line": "High or above",
            "precision": data.get("precision_at_high"),
            "recall": data.get("recall_at_high"),
            "f1": data.get("f1_at_high"),
            "false_positive_rate": data.get("genuine_at_high"),
            "false_negative_rate": data.get("false_negative_rate"),
            "pr_auc": data.get("pr_auc"),
            "brier": data.get("brier"),
            "ece": data.get("ece"),
            "note": "59% of these rows are scams, so precision here overstates what a real inbox would see.",
        })
    try:
        saved = json.loads(EVALUATION_RESULTS.read_text(encoding="utf-8")).get("final_after")
    except (OSError, ValueError):
        saved = None
    if saved:
        high = saved.get("high_or_above", {})
        out.append({
            "source": "Final split of real Indian messages (run_app_eval.py)",
            "dataset_version": f"final split, n={saved.get('n')}",
            "evaluated_at": saved.get("run_at"),
            "model": saved.get("model"),
            "n": saved.get("n"),
            "line": "High or above",
            "precision": high.get("precision"),
            "recall": high.get("recall"),
            "f1": high.get("f1"),
            "false_positive_rate": high.get("false_positive_rate"),
            "false_negative_rate": round(1 - high["recall"], 4) if high.get("recall") is not None else None,
            "pr_auc": (saved.get("overall_score") or {}).get("pr_auc"),
            "brier": (saved.get("overall_score") or {}).get("brier"),
            "ece": (saved.get("overall_score") or {}).get("ece"),
            "note": "Measured on 25 November 2026 on earlier code, before the decision engine. Not re-run: the final split is kept untouched.",
        })
    return out


def build_analytics(case_store: CaseStore, reviews: ReviewStore, days: int) -> dict[str, Any]:
    from backend.text import model_registry, scam_classifier

    with reviews._connect() as connection:
        out = results.analytics(connection, owner=None, scoped=False, days=days)
        out["feedback"] = user_feedback.counts(connection)
        out["feedback_by_verdict"] = {row[0]: row[1] for row in connection.execute("SELECT verdict, COUNT(*) FROM user_feedback GROUP BY verdict")}
        out["feedback_decisions_per_day"] = [
            {"date": row[0], "status": row[1], "count": row[2]}
            for row in connection.execute(
                "SELECT substr(decided_at, 1, 10), status, COUNT(*) FROM user_feedback WHERE decided_at IS NOT NULL GROUP BY 1, 2 ORDER BY 1"
            )
        ]
        out["admin_activity"] = [
            {"date": row[0], "actor": results.user_ref(row[1]), "actions": row[2]}
            for row in connection.execute(
                "SELECT substr(at, 1, 10), actor_id, COUNT(*) FROM audit_log WHERE actor_role = 'admin' GROUP BY 1, 2 ORDER BY 1"
            )
        ]
        out["training_samples_per_day"] = [
            {"date": row[0], "count": row[1]}
            for row in connection.execute(
                "SELECT substr(state_changed_at, 1, 10), COUNT(*) FROM feedback WHERE data_state = 'training_approved' GROUP BY 1 ORDER BY 1"
            )
        ]
        out["training_approved_samples"] = connection.execute("SELECT COUNT(*) FROM feedback WHERE data_state = 'training_approved'").fetchone()[0]
        out["evaluation_locked_samples"] = connection.execute("SELECT COUNT(*) FROM feedback WHERE data_state = 'evaluation_isolated'").fetchone()[0]
        out["dataset_versions"] = [dict(row) for row in connection.execute("SELECT version, created_at, training_rows, evaluation_rows FROM dataset_versions ORDER BY created_at")]
        verified = [dict(row) for row in connection.execute(
            "SELECT r.original_risk, r.final_risk, r.status FROM case_reviews r WHERE r.status IN ('approved', 'corrected')"
        )]
        out["audit_chain"] = audit.verify(connection)
    flagged = {"high", "critical"}
    agreed = sum(1 for row in verified if row["status"] == "approved")
    out["verified_corrections"] = {
        "verified_cases": len(verified),
        "ai_result_kept": agreed,
        "ai_result_corrected": len(verified) - agreed,
        "false_positives_found": sum(1 for row in verified if row["original_risk"] in flagged and row["final_risk"] not in flagged),
        "false_negatives_found": sum(1 for row in verified if row["original_risk"] not in flagged and row["final_risk"] in flagged),
        "note": "Cases administrators verified, mostly because a user disputed them: not a random sample, so not a measure of accuracy.",
    }
    registry = model_registry.status()
    out["deployed_model"] = {"registry_active": registry["active"], "label": scam_classifier.active_model_label()}
    out["model_performance"] = independent_performance()
    return out


def build_monitoring(case_store: CaseStore, reviews: ReviewStore, limit: int) -> dict[str, Any]:
    with case_store._connect() as connection:
        cases = [AnalysisResponse.model_validate_json(row[0]) for row in connection.execute(
            "SELECT response_json FROM cases ORDER BY created_at DESC LIMIT ?", (limit,)
        )]
        events = [dict(row) for row in connection.execute("SELECT status, correction, original_risk, final_risk FROM review_events")]
        records = [dict(row) for row in connection.execute("SELECT model_id, correction, final_label, original_risk, data_state FROM feedback")]
        details = {row[0]: row[1] for row in connection.execute("SELECT case_id, detail_json FROM case_details WHERE kind = 'submission'")}
        given = user_feedback.counts(connection)
    real = [case for case in cases if not case.is_replay]
    contextual = [case.contextual_analysis for case in real if case.contextual_analysis]
    durations = []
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
    escalated = sum(1 for case in real if case.final_assessment and case.final_assessment.risk_level is not case.final_assessment.fusion_level)
    secondary = sum(1 for case in real if case.final_assessment and case.final_assessment.secondary.triggered)
    return {
        "cases_read": len(cases),
        "user_feedback": given,
        "automated_levels": dict(Counter(case.overall_risk.value for case in real)),
        "inconclusive_share": _rate(sum(case.overall_risk is RiskLevel.INCONCLUSIVE for case in real), len(real)),
        "decision_engine": {"secondary_triggered": secondary, "escalated_to_inconclusive": escalated, "cases": len(real)},
        "decisions": len(published),
        "corrections": dict(Counter(item["correction"] for item in published if item["correction"])),
        "correction_rate": _rate(sum(1 for item in published if item["correction"]), len(published)),
        "by_model": {name: dict(counter) for name, counter in by_model.items()},
        "verified_sample_states": dict(Counter(record["data_state"] for record in records)),
        "contextual": {
            "runs": len(contextual),
            "failed": sum(1 for item in contextual if item.status is not ModuleStatus.COMPLETE or item.reason),
            "injection_suspected": sum(1 for item in contextual if item.injection_suspected),
            "providers": dict(Counter(item.provider for item in contextual)),
            "tokens": sum((item.usage.input_tokens + item.usage.output_tokens) for item in contextual if item.usage),
            "estimated_cost_usd": round(sum(item.usage.estimated_cost_usd for item in contextual if item.usage), 4),
        },
        "processing_seconds": {"median": round(median(durations), 2) if durations else None, "max": round(max(durations), 2) if durations else None},
        "notes": ["Correction counts come from cases administrators verified, which are not a random sample and not ground truth."],
    }
