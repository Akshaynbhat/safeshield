"""User feedback on a result, and its verification by administrators (28 November 2026).

A user says the AI result is correct or incorrect, and may suggest a classification, explain and add evidence. Feedback is
stored apart from the prediction and starts as PENDING_REVIEW. Nothing a user writes changes the prediction, the model,
the rules, or how any sender, number or domain is judged: feedback is only ever read by administrators.

    PENDING_REVIEW -> UNDER_REVIEW -> APPROVED | REJECTED | UNCERTAIN
    APPROVED -> TRAINING_APPROVED | EVALUATION_LOCKED      (a separate decision, by a different administrator)

Approving creates a verified sample (feedback.py) that still can't reach training. Only TRAINING_APPROVED samples are
exported for training, and EVALUATION_LOCKED ones never can be. Every step is in the audit log (audit.py).

Since 29 November 2026 an administrator's approval also counts at once for new checks (verified_memory.py): the same or a
near-identical message gets the verified level, and the contextual AI is shown the closest verified samples. What a user
writes alone still changes nothing, and no earlier result is rewritten.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator, model_validator

from backend.api.app import audit
from backend.api.app.auth import self_review_allowed
from backend.api.app.models import AnalysisResponse, Classification, RiskLevel


class FeedbackStatus(StrEnum):
    PENDING_REVIEW = "PENDING_REVIEW"
    UNDER_REVIEW = "UNDER_REVIEW"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    UNCERTAIN = "UNCERTAIN"
    TRAINING_APPROVED = "TRAINING_APPROVED"
    EVALUATION_LOCKED = "EVALUATION_LOCKED"


OPEN = (FeedbackStatus.PENDING_REVIEW, FeedbackStatus.UNDER_REVIEW)
# What a user is told. Training decisions aren't theirs to see: both read as verified.
USER_WORDS = {
    FeedbackStatus.PENDING_REVIEW: "Pending administrator review",
    FeedbackStatus.UNDER_REVIEW: "Under review",
    FeedbackStatus.APPROVED: "Verified",
    FeedbackStatus.REJECTED: "Rejected",
    FeedbackStatus.UNCERTAIN: "Uncertain",
    FeedbackStatus.TRAINING_APPROVED: "Verified",
    FeedbackStatus.EVALUATION_LOCKED: "Verified",
}
# Flags shown to administrators. They don't refuse feedback; they say what to look at.
BURST_PER_DAY = 20
MOSTLY_INCORRECT = (15, 20)
COORDINATED = 3
# The level a verified classification stands for, when an administrator doesn't give one.
DEFAULT_LEVEL = {
    Classification.LIKELY_SAFE: RiskLevel.LOW,
    Classification.SUSPICIOUS: RiskLevel.MODERATE,
    Classification.POTENTIALLY_FRAUDULENT: RiskLevel.HIGH,
}


class FeedbackError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class FeedbackIn(BaseModel):
    verdict: Literal["correct", "incorrect"]
    suggested_classification: Classification | None = None
    explanation: str | None = Field(default=None, max_length=2000)
    evidence: str | None = Field(default=None, max_length=4000)

    @field_validator("explanation", "evidence")
    @classmethod
    def strip(cls, value: str | None) -> str | None:
        return value.strip() or None if value else None

    @model_validator(mode="after")
    def consistent(self) -> FeedbackIn:
        if self.verdict == "correct" and self.suggested_classification is not None:
            raise ValueError("A suggested classification goes with 'incorrect' only")
        return self


class MessageIn(BaseModel):
    body: str = Field(min_length=2, max_length=4000)


class FeedbackDecision(BaseModel):
    action: Literal["approve", "reject", "uncertain", "request_info"]
    verified_classification: Classification | None = None
    verified_risk_level: RiskLevel | None = None
    explanation: str = Field(min_length=5, max_length=2000)


class TrainingDecision(BaseModel):
    decision: Literal["training_approved", "evaluation_locked"]
    reason: str = Field(min_length=5, max_length=1000)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _connect(path: str) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    return connection


def _flags(connection: sqlite3.Connection, user_id: str, case: AnalysisResponse, body: FeedbackIn, input_hash: str | None) -> list[str]:
    flags: list[str] = []
    day_ago = (datetime.now(UTC) - timedelta(days=1)).isoformat(timespec="seconds")
    if connection.execute("SELECT COUNT(*) FROM user_feedback WHERE user_id = ? AND created_at >= ?", (user_id, day_ago)).fetchone()[0] >= BURST_PER_DAY:
        flags.append("user_burst")
    recent = [row[0] for row in connection.execute(
        "SELECT verdict FROM user_feedback WHERE user_id = ? ORDER BY created_at DESC LIMIT ?", (user_id, MOSTLY_INCORRECT[1])
    )]
    if len(recent) >= MOSTLY_INCORRECT[1] - 1 and recent.count("incorrect") >= MOSTLY_INCORRECT[0]:
        flags.append("mostly_incorrect")
    if body.verdict == "incorrect" and body.suggested_classification is Classification.LIKELY_SAFE:
        listed = bool(case.link_analysis and case.link_analysis.threat_lists.listed)
        if listed or case.overall_risk is RiskLevel.CRITICAL:
            flags.append("contradicts_strong_evidence")
    if input_hash:
        if connection.execute(
            "SELECT 1 FROM user_feedback WHERE user_id = ? AND input_hash = ? AND case_id != ?", (user_id, input_hash, case.case_id)
        ).fetchone():
            flags.append("repeated_content")
        same = connection.execute(
            "SELECT COUNT(DISTINCT user_id) FROM user_feedback WHERE input_hash = ? AND user_id != ? AND verdict = ? AND "
            "COALESCE(suggested_classification, '') = ? AND created_at >= ?",
            (input_hash, user_id, body.verdict, (body.suggested_classification or "").__str__(), day_ago),
        ).fetchone()[0]
        if same + 1 >= COORDINATED:
            flags.append("coordinated")
    return flags


def submit(path: str, case: AnalysisResponse, user_id: str, body: FeedbackIn, *, input_hash: str | None, model_version: str | None) -> dict[str, Any]:
    original = case.classification or _classification(case.overall_risk)
    if body.verdict == "incorrect" and body.suggested_classification is not None and body.suggested_classification == original:
        raise FeedbackError(422, "That is what the AI said. Choose 'This result is correct' instead.")
    now = _now()
    with _connect(path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        if connection.execute("SELECT 1 FROM user_feedback WHERE case_id = ? AND user_id = ?", (case.case_id, user_id)).fetchone():
            raise FeedbackError(409, "You have already given feedback on this result. It can't be changed, but you can add information while it is under review.")
        record = {
            "id": str(uuid4()), "case_id": case.case_id, "user_id": user_id, "verdict": body.verdict,
            "suggested_classification": body.suggested_classification.value if body.suggested_classification else None,
            "explanation": body.explanation, "evidence": body.evidence, "status": FeedbackStatus.PENDING_REVIEW.value,
            "info_requested": 0, "original_classification": original.value, "original_risk_level": case.overall_risk.value,
            "original_risk_score": case.final_assessment.risk_score if case.final_assessment else (case.unified_risk.score if case.unified_risk else None),
            "original_model_version": model_version, "input_hash": input_hash,
            "flags": json.dumps(_flags(connection, user_id, case, body, input_hash)), "created_at": now, "updated_at": now,
        }
        connection.execute(f"INSERT INTO user_feedback ({', '.join(record)}) VALUES ({', '.join('?' * len(record))})", list(record.values()))
        audit.record(connection, actor_id=user_id, actor_role="user", action="feedback_submitted", target_type="user_feedback",
                     target_id=record["id"], details={"case_id": case.case_id, "verdict": body.verdict,
                                                      "suggested": record["suggested_classification"], "flags": json.loads(record["flags"])})
    return get(path, record["id"])


def _classification(level: RiskLevel) -> Classification:
    from backend.api.app.decision import classify

    return classify(level)


def get(path: str, feedback_id: str) -> dict[str, Any]:
    with _connect(path) as connection:
        row = connection.execute("SELECT * FROM user_feedback WHERE id = ?", (feedback_id,)).fetchone()
        if row is None:
            raise FeedbackError(404, "No such feedback.")
        messages = [dict(item) for item in connection.execute(
            "SELECT author_role, body, created_at FROM feedback_messages WHERE feedback_id = ? ORDER BY created_at", (feedback_id,)
        )]
    out = dict(row)
    out["flags"] = json.loads(out["flags"])
    out["info_requested"] = bool(out["info_requested"])
    out["messages"] = messages
    return out


def for_user(record: dict[str, Any]) -> dict[str, Any]:
    """What the submitter may see: their own words, the status in plain terms, and a verified classification once approved."""
    status = FeedbackStatus(record["status"])
    verified = status in (FeedbackStatus.APPROVED, FeedbackStatus.TRAINING_APPROVED, FeedbackStatus.EVALUATION_LOCKED)
    return {
        "id": record["id"], "case_id": record["case_id"], "verdict": record["verdict"],
        "suggested_classification": record["suggested_classification"], "explanation": record["explanation"],
        "evidence": record["evidence"], "created_at": record["created_at"], "status": status.value,
        "status_label": USER_WORDS[status], "info_requested": record["info_requested"],
        "verified_classification": record["verified_classification"] if verified else None,
        "messages": [item for item in record["messages"]],
        "note": "Your feedback is sent to an administrator for verification. It doesn't change this result or the model.",
    }


def for_case(path: str, case_id: str, user_id: str) -> dict[str, Any] | None:
    with _connect(path) as connection:
        row = connection.execute("SELECT id FROM user_feedback WHERE case_id = ? AND user_id = ?", (case_id, user_id)).fetchone()
    return for_user(get(path, row["id"])) if row else None


def add_message(path: str, feedback_id: str, author_id: str, role: str, body: str) -> dict[str, Any]:
    with _connect(path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute("SELECT user_id, status FROM user_feedback WHERE id = ?", (feedback_id,)).fetchone()
        if row is None or (role == "user" and row["user_id"] != author_id):
            raise FeedbackError(404, "No such feedback.")
        if FeedbackStatus(row["status"]) not in OPEN:
            raise FeedbackError(409, "This feedback has been decided, so nothing more can be added.")
        connection.execute(
            "INSERT INTO feedback_messages (id, feedback_id, author_role, author_id, body, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (str(uuid4()), feedback_id, role, author_id, body.strip(), _now()),
        )
        if role == "user":
            connection.execute("UPDATE user_feedback SET info_requested = 0, updated_at = ? WHERE id = ?", (_now(), feedback_id))
        audit.record(connection, actor_id=author_id, actor_role=role, action="feedback_message", target_type="user_feedback",
                     target_id=feedback_id, details={"characters": len(body)})
    return get(path, feedback_id)


def start_review(path: str, feedback_id: str, admin_id: str) -> dict[str, Any]:
    with _connect(path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute("SELECT status, user_id FROM user_feedback WHERE id = ?", (feedback_id,)).fetchone()
        if row is None:
            raise FeedbackError(404, "No such feedback.")
        if row["user_id"] == admin_id and not self_review_allowed():
            raise FeedbackError(403, "You can't review your own feedback.")
        if row["status"] != FeedbackStatus.PENDING_REVIEW.value:
            raise FeedbackError(409, f"It is {row['status']}, not pending.")
        connection.execute("UPDATE user_feedback SET status = ?, updated_at = ? WHERE id = ?", (FeedbackStatus.UNDER_REVIEW.value, _now(), feedback_id))
        audit.record(connection, actor_id=admin_id, actor_role="admin", action="feedback_review_started", target_type="user_feedback",
                     target_id=feedback_id, details={"self_review": row["user_id"] == admin_id})
    return get(path, feedback_id)


def decide(path: str, feedback_id: str, admin_id: str, body: FeedbackDecision, *, reviews, case: AnalysisResponse, owner_id: str | None,
           pipeline: dict[str, Any] | None) -> dict[str, Any]:
    """Approve, reject, mark uncertain or ask for information. Approval verifies the case through ReviewStore.decide."""
    from backend.api.app.review import ReviewAction, ReviewDecision, ReviewError

    record = get(path, feedback_id)
    status = FeedbackStatus(record["status"])
    if (record["user_id"] == admin_id or owner_id == admin_id) and not self_review_allowed():
        raise FeedbackError(403, "You can't verify feedback on your own submission. Ask another administrator.")
    if status not in (*OPEN, FeedbackStatus.UNCERTAIN):
        raise FeedbackError(409, f"This feedback is already {status.value}.")
    sample_id = None
    verified = None
    if body.action == "approve":
        suggested = Classification(record["suggested_classification"]) if record["suggested_classification"] else None
        verified = body.verified_classification or (suggested if record["verdict"] == "incorrect" else Classification(record["original_classification"]))
        if verified is None:
            raise FeedbackError(422, "Give the verified classification: the user didn't suggest one.")
        if verified is Classification.INCONCLUSIVE:
            raise FeedbackError(422, "To say it can't be decided, mark the feedback uncertain instead.")
        level = body.verified_risk_level or (case.overall_risk if verified.value == record["original_classification"] else DEFAULT_LEVEL[verified])
        if _classification(level) is not verified:
            raise FeedbackError(422, f"The level {level.value} doesn't match the classification {verified.value}.")
        same = level is case.overall_risk
        decision = ReviewDecision(
            action=ReviewAction.APPROVE if same else ReviewAction.CORRECT, final_risk=None if same else level,
            reason=f"From user feedback {feedback_id}: {body.explanation}",
        )
        try:
            _, _, sample = reviews.decide(case, decision, admin_id, owner_id, pipeline, user_feedback_id=feedback_id, final_classification=verified.value)
        except ReviewError as exc:
            raise FeedbackError(exc.status, exc.message) from exc
        sample_id = sample["id"] if sample else None
        new_status = FeedbackStatus.APPROVED
    else:
        new_status = {"reject": FeedbackStatus.REJECTED, "uncertain": FeedbackStatus.UNCERTAIN, "request_info": FeedbackStatus.UNDER_REVIEW}[body.action]
    now = _now()
    with _connect(path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        current = connection.execute("SELECT status FROM user_feedback WHERE id = ?", (feedback_id,)).fetchone()["status"]
        if current != status.value:
            raise FeedbackError(409, "Someone else decided this feedback meanwhile. Reload it.")
        if body.action == "request_info":
            connection.execute("UPDATE user_feedback SET status = ?, info_requested = 1, updated_at = ? WHERE id = ?", (new_status.value, now, feedback_id))
            connection.execute(
                "INSERT INTO feedback_messages (id, feedback_id, author_role, author_id, body, created_at) VALUES (?, ?, 'admin', ?, ?, ?)",
                (str(uuid4()), feedback_id, admin_id, body.explanation, now),
            )
        else:
            connection.execute(
                "UPDATE user_feedback SET status = ?, decided_by = ?, decided_at = ?, decision_explanation = ?, verified_classification = ?, "
                "verified_sample_id = ?, updated_at = ? WHERE id = ?",
                (new_status.value, admin_id, now, body.explanation, verified.value if verified else None, sample_id, now, feedback_id),
            )
        audit.record(connection, actor_id=admin_id, actor_role="admin", action=f"feedback_{body.action}", target_type="user_feedback",
                     target_id=feedback_id, details={"from": status.value, "to": new_status.value, "verified_classification": verified.value if verified else None,
                                                     "explanation": body.explanation, "verified_sample_id": sample_id,
                                                     "self_review": record["user_id"] == admin_id or owner_id == admin_id})
    return get(path, feedback_id)


def decide_training(path: str, feedback_id: str, admin_id: str, body: TrainingDecision) -> dict[str, Any]:
    """Separate from approval: may this verified sample be trained on, or is it locked for evaluation?"""
    from backend.api.app import feedback as samples

    record = get(path, feedback_id)
    if record["status"] != FeedbackStatus.APPROVED.value:
        raise FeedbackError(409, "Only approved feedback can be considered for training or evaluation.")
    if not record["verified_sample_id"]:
        raise FeedbackError(409, "This feedback has no verified sample.")
    state = samples.DataState.TRAINING_APPROVED if body.decision == "training_approved" else samples.DataState.EVALUATION_ISOLATED
    try:
        samples.set_state(path, record["verified_sample_id"], state, body.reason, admin_id)
    except samples.FeedbackError as exc:
        raise FeedbackError(exc.status, exc.message) from exc
    new_status = FeedbackStatus.TRAINING_APPROVED if body.decision == "training_approved" else FeedbackStatus.EVALUATION_LOCKED
    with _connect(path) as connection:
        connection.execute(
            "UPDATE user_feedback SET status = ?, training_decided_by = ?, training_decided_at = ?, updated_at = ? WHERE id = ?",
            (new_status.value, admin_id, _now(), _now(), feedback_id),
        )
        audit.record(connection, actor_id=admin_id, actor_role="admin", action=body.decision, target_type="user_feedback",
                     target_id=feedback_id, details={"verified_sample_id": record["verified_sample_id"], "reason": body.reason,
                                                     "self_review": record.get("decided_by") == admin_id or record.get("user_id") == admin_id})
    return get(path, feedback_id)


def queue(path: str, statuses: list[str], verdict: str | None, limit: int, offset: int) -> dict[str, Any]:
    from backend.api.app.results import user_ref

    marks = ",".join("?" * len(statuses))
    where = f"WHERE f.status IN ({marks})" + (" AND f.verdict = ?" if verdict else "")
    args: list[Any] = [*statuses, *([verdict] if verdict else [])]
    with _connect(path) as connection:
        total = connection.execute(f"SELECT COUNT(*) FROM user_feedback f {where}", args).fetchone()[0]
        rows = connection.execute(
            f"""SELECT f.id, f.case_id, f.user_id, f.verdict, f.suggested_classification, f.status, f.flags, f.created_at,
                f.original_classification, f.original_risk_level, f.original_risk_score, i.preview
                FROM user_feedback f LEFT JOIN case_index i ON i.case_id = f.case_id {where}
                ORDER BY f.created_at ASC LIMIT ? OFFSET ?""",
            [*args, limit, offset],
        ).fetchall()
    items = []
    for row in rows:
        item = dict(row)
        item["user"] = user_ref(item.pop("user_id"))
        item["flags"] = json.loads(item["flags"])
        items.append(item)
    return {"items": items, "total": total}


def counts(connection: sqlite3.Connection) -> dict[str, int]:
    found = {row[0]: row[1] for row in connection.execute("SELECT status, COUNT(*) FROM user_feedback GROUP BY status")}
    return {status.value: found.get(status.value, 0) for status in FeedbackStatus}


def forget_case(connection: sqlite3.Connection, case_id: str) -> None:
    """The submitter deleted the case: their words go, the decision trail stays."""
    connection.execute(
        "UPDATE user_feedback SET explanation = NULL, evidence = NULL, withdrawn_at = ? WHERE case_id = ?", (_now(), case_id)
    )
    connection.execute(
        "UPDATE feedback_messages SET body = '[removed: case deleted]' WHERE feedback_id IN (SELECT id FROM user_feedback WHERE case_id = ?)",
        (case_id,),
    )
