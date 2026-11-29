"""Administrator verification of cases, the submitted content, and how a case is shown (28 November 2026).

Results reach their submitter at once (decision.py). An administrator's verified decision is kept beside the AI
prediction, never in place of it: ``cases.response_json`` is saved once and never changed, ``review_events`` keeps every
decision (append-only), ``case_reviews`` the current one, and each decision is in the audit log (audit.py). A published
decision also writes a verified sample (feedback.py), which still can't reach training until a second administrator
approves it. Decisions usually come from user feedback (user_feedback.py); an administrator can also verify a case directly.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator

from backend.api.app import migrations
from backend.api.app.auth import self_review_allowed
from backend.api.app.models import (
    PUBLISHED_STATUSES,
    AnalysisResponse,
    CaseSummary,
    Classification,
    ReviewState,
    ReviewStatus,
    RiskLevel,
)

_RANK = {RiskLevel.LOW: 0, RiskLevel.MODERATE: 1, RiskLevel.HIGH: 2, RiskLevel.CRITICAL: 3}


class ReviewAction(StrEnum):
    APPROVE = "approve"
    CORRECT = "correct"
    UNCERTAIN = "uncertain"
    REQUEST_EVIDENCE = "request_evidence"


class LabelCategory(StrEnum):
    """The categories kept apart in the prepared datasets (docs/DATASET_ENGINEERING.md)."""

    LEGITIMATE = "legitimate"
    SPAM_MARKETING = "spam_marketing"
    PHISHING = "phishing"
    SMISHING = "smishing"
    FINANCIAL_FRAUD = "financial_fraud"
    SOCIAL_ENGINEERING = "social_engineering"
    UNCERTAIN = "uncertain"


_HARMLESS = {LabelCategory.LEGITIMATE, LabelCategory.SPAM_MARKETING}
_HARMFUL = {LabelCategory.PHISHING, LabelCategory.SMISHING, LabelCategory.FINANCIAL_FRAUD, LabelCategory.SOCIAL_ENGINEERING}


class ReviewDecision(BaseModel):
    action: ReviewAction
    # Needed to correct. Approve keeps the automated level; uncertain sets Inconclusive.
    final_risk: RiskLevel | None = None
    # Internal, for reviewers and audit. Needed for every action except approve.
    reason: str | None = Field(default=None, max_length=2000)
    category: LabelCategory | None = None
    # Shown to the submitter.
    note_to_user: str | None = Field(default=None, max_length=500)
    # The version the reviewer saw. A newer one means someone else decided first.
    expected_version: int | None = None

    @field_validator("reason", "note_to_user")
    @classmethod
    def strip(cls, value: str | None) -> str | None:
        return value.strip() or None if value else None


class ReviewError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def input_hash(text: str | None, url: str | None) -> str:
    """The same message with different spacing or capitals hashes the same."""
    clean = re.sub(r"\s+", " ", (text or "").casefold()).strip()
    return hashlib.sha256(f"{clean}\n{(url or '').strip()}".encode()).hexdigest()


def redact(text: str | None) -> str | None:
    """Links, phone numbers, email addresses and long numbers replaced by tags, as the message model reads them."""
    if not text:
        return None
    from backend.text.scam_classifier import mask

    return mask(text)


def final_label(level: RiskLevel) -> str:
    if level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
        return "fraudulent"
    if level is RiskLevel.MODERATE:
        return "suspicious"
    return "legitimate" if level is RiskLevel.LOW else "uncertain"


def correction_kind(original: RiskLevel, final: RiskLevel) -> str | None:
    if original is RiskLevel.INCONCLUSIVE:
        return None if final is RiskLevel.INCONCLUSIVE else "resolved_inconclusive"
    if final is RiskLevel.INCONCLUSIVE or final is original:
        return None
    return "false_positive" if _RANK[final] < _RANK[original] else "false_negative"


def _message(status: ReviewStatus, final: RiskLevel | None, original: RiskLevel, note: str | None) -> str:
    if status is ReviewStatus.PENDING:
        return "Not verified by an administrator."
    if status is ReviewStatus.NEEDS_EVIDENCE:
        return "An administrator asked for more information." + (f" {note}" if note else "")
    if status is ReviewStatus.UNCERTAIN:
        text = "An administrator couldn't confirm either way."
    elif status is ReviewStatus.CORRECTED and final is not None:
        text = f"An administrator verified a different result: {final.value.title()} (the AI said {original.value.title()})."
    else:
        text = "An administrator verified the AI result."
    return text + (f" Note: {note}" if note else "") + " A verification is a person's judgement, not proof."


class ReviewStore:
    def __init__(self, path: str) -> None:
        self.path = path
        migrations.apply(path)
        # Raw text past its retention period goes at startup, and again after each decision.
        self.purge_raw()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        return connection

    # --- submissions -------------------------------------------------------------------------------------------------

    def record_submission(self, case_id: str, text: str | None, url: str | None) -> str:
        """Keep what was submitted, for the reviewer. The raw text is purged after review (purge_raw)."""
        digest = input_hash(text, url)
        with self._connect() as connection:
            connection.execute(
                "INSERT OR REPLACE INTO case_inputs (case_id, input_hash, raw_text, raw_url, redacted_text, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (case_id, digest, text, url, redact(text), _now()),
            )
        return digest

    def index(self, case: AnalysisResponse, owner_id: str | None, text: str | None, url: str | None, model_version: str | None) -> None:
        """Add the case to the results index the dashboards query (results.py)."""
        from backend.api.app.results import index_row, write_index

        with self._connect() as connection:
            write_index(connection, index_row(case, owner_id, text, url, model_version))

    def submission(self, case_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM case_inputs WHERE case_id = ?", (case_id,)).fetchone()
        return dict(row) if row else None

    def duplicates(self, case_id: str, limit: int = 20) -> list[str]:
        """Other cases with the same message and link."""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT b.case_id FROM case_inputs a JOIN case_inputs b ON a.input_hash = b.input_hash AND b.case_id != a.case_id "
                "WHERE a.case_id = ? ORDER BY b.created_at DESC LIMIT ?",
                (case_id, limit),
            ).fetchall()
        return [row["case_id"] for row in rows]

    def purge_raw(self, days: int | None = None) -> int:
        """Remove the raw text of cases decided more than ``days`` ago (SUBMISSION_RETENTION_DAYS, 30 by default)."""
        days = retention_days() if days is None else days
        cutoff = (datetime.now(UTC) - timedelta(days=days)).isoformat(timespec="seconds")
        with self._connect() as connection:
            connection.execute("PRAGMA secure_delete = ON")
            return connection.execute(
                "UPDATE case_inputs SET raw_text = NULL, raw_url = NULL, raw_purged_at = ? WHERE raw_purged_at IS NULL AND case_id IN "
                "(SELECT case_id FROM case_reviews WHERE status IN ('approved', 'corrected', 'uncertain') AND reviewed_at < ?)",
                (_now(), cutoff),
            ).rowcount

    def forget_case(self, case_id: str) -> None:
        """When a submitter deletes a case: its text goes, and its feedback is withdrawn. The audit trail stays."""
        with self._connect() as connection:
            connection.execute("PRAGMA secure_delete = ON")
            connection.execute("DELETE FROM case_inputs WHERE case_id = ?", (case_id,))
            connection.execute("DELETE FROM case_reviews WHERE case_id = ?", (case_id,))
            connection.execute("DELETE FROM case_index WHERE case_id = ?", (case_id,))
            from backend.api.app import user_feedback

            user_feedback.forget_case(connection, case_id)
            connection.execute(
                "UPDATE feedback SET sample_text = NULL, sample_url = NULL, data_state = 'withdrawn', state_reason = ?, state_changed_at = ? WHERE case_id = ?",
                ("The submitter deleted the case.", _now(), case_id),
            )

    # --- state -------------------------------------------------------------------------------------------------------

    def state(self, case: AnalysisResponse) -> ReviewState:
        return self.states([case]).get(case.case_id) or _pending(case.overall_risk)

    def states(self, cases: list[AnalysisResponse] | list[CaseSummary]) -> dict[str, ReviewState]:
        ids = [case.case_id for case in cases]
        found: dict[str, ReviewState] = {}
        with self._connect() as connection:
            for start in range(0, len(ids), 500):
                chunk = ids[start : start + 500]
                marks = ",".join("?" * len(chunk))
                for row in connection.execute(f"SELECT * FROM case_reviews WHERE case_id IN ({marks})", chunk):
                    found[row["case_id"]] = _state_from(row)
        return {case.case_id: found.get(case.case_id) or _pending(case.overall_risk) for case in cases}

    def history(self, case_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute("SELECT * FROM review_events WHERE case_id = ? ORDER BY version", (case_id,)).fetchall()
        return [dict(row) for row in rows]

    def queue(self, statuses: list[ReviewStatus], risk_level: RiskLevel | None, limit: int, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        """Cases in the given states, oldest first, so nothing waits forever."""
        marks = ",".join("?" * len(statuses))
        where = f"COALESCE(r.status, 'pending') IN ({marks})" + (" AND c.overall_risk = ?" if risk_level else "")
        arguments: list[Any] = [status.value for status in statuses] + ([risk_level.value] if risk_level else [])
        base = f"FROM cases c LEFT JOIN case_reviews r ON r.case_id = c.case_id LEFT JOIN case_inputs i ON i.case_id = c.case_id WHERE {where}"
        with self._connect() as connection:
            total = connection.execute(f"SELECT COUNT(*) {base}", arguments).fetchone()[0]
            rows = connection.execute(
                f"""SELECT c.case_id, c.created_at, c.overall_risk, c.summary, c.is_replay, c.owner_id,
                    COALESCE(r.status, 'pending') AS status, r.final_risk, r.version, i.input_hash,
                    (SELECT COUNT(*) FROM case_inputs d WHERE d.input_hash = i.input_hash AND d.case_id != c.case_id) AS duplicates
                    {base} ORDER BY c.created_at ASC LIMIT ? OFFSET ?""",
                [*arguments, limit, offset],
            ).fetchall()
        return [dict(row) for row in rows], total

    def decide(
        self,
        case: AnalysisResponse,
        decision: ReviewDecision,
        reviewer_id: str,
        owner_id: str | None,
        pipeline: dict[str, Any] | None = None,
        *,
        user_feedback_id: str | None = None,
        final_classification: str | None = None,
    ) -> tuple[ReviewState, dict[str, Any], dict[str, Any] | None]:
        """Record a decision. Returns the new state, the event, and the feedback record when one was written."""
        if owner_id is not None and owner_id == reviewer_id and not self_review_allowed():
            raise ReviewError(403, "A reviewer can't decide a case they submitted. Ask another reviewer.")
        original = case.overall_risk
        status, final = _resolve(decision, original)
        if decision.category is not None:
            _check_category(decision.category, final)
        from backend.api.app import audit, feedback
        from backend.api.app.decision import classify

        if final is not None and final_classification is None:
            final_classification = classify(final).value
        now = _now()
        event_id = str(uuid4())
        correction = correction_kind(original, final) if final is not None else None
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT version FROM case_reviews WHERE case_id = ?", (case.case_id,)).fetchone()
            current = row["version"] if row else 0
            if decision.expected_version is not None and decision.expected_version != current:
                raise ReviewError(409, "Someone else decided this case after you opened it. Reload it to see their decision.")
            version = current + 1
            event = {
                "id": event_id, "case_id": case.case_id, "action": decision.action.value, "status": status.value,
                "original_risk": original.value, "final_risk": final.value if final else None, "correction": correction,
                "reason": decision.reason, "category": decision.category.value if decision.category else None,
                "note_to_user": decision.note_to_user, "reviewer_id": reviewer_id, "created_at": now, "version": version,
                "final_classification": final_classification if final is not None else None,
            }
            connection.execute(
                f"INSERT INTO review_events ({', '.join(event)}) VALUES ({', '.join('?' * len(event))})", list(event.values())
            )
            connection.execute(
                """INSERT INTO case_reviews (case_id, status, final_risk, original_risk, correction, note_to_user, reviewer_id, reviewed_at,
                   version, final_classification) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(case_id) DO UPDATE SET status = excluded.status, final_risk = excluded.final_risk,
                   correction = excluded.correction, note_to_user = excluded.note_to_user, reviewer_id = excluded.reviewer_id,
                   reviewed_at = excluded.reviewed_at, version = excluded.version, final_classification = excluded.final_classification""",
                (case.case_id, status.value, event["final_risk"], original.value, correction, decision.note_to_user, reviewer_id, now, version,
                 event["final_classification"]),
            )
            audit.record(
                connection, actor_id=reviewer_id, actor_role="admin", action=f"case_{decision.action.value}", target_type="case",
                target_id=case.case_id,
                details={"status": status.value, "original_risk": original.value, "final_risk": event["final_risk"],
                         "final_classification": event["final_classification"], "reason": decision.reason, "user_feedback_id": user_feedback_id,
                         "self_review": owner_id is not None and owner_id == reviewer_id},
            )
            record = None
            if status in PUBLISHED_STATUSES and final is not None:
                inputs = connection.execute("SELECT * FROM case_inputs WHERE case_id = ?", (case.case_id,)).fetchone()
                record = feedback.build_record(connection, case, event, dict(inputs) if inputs else None, pipeline or {})
                record["user_feedback_id"] = user_feedback_id
                feedback.insert(connection, record)
        self.purge_raw()
        return self.state(case), event, record


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def retention_days() -> int:
    try:
        return max(1, int(os.getenv("SUBMISSION_RETENTION_DAYS", "")))
    except ValueError:
        return 30


def _pending(original: RiskLevel) -> ReviewState:
    return ReviewState(original_risk=original)


def _state_from(row: sqlite3.Row) -> ReviewState:
    status = ReviewStatus(row["status"])
    final = RiskLevel(row["final_risk"]) if row["final_risk"] else None
    original = RiskLevel(row["original_risk"])
    return ReviewState(
        status=status,
        published=status in PUBLISHED_STATUSES,
        final_risk=final,
        original_risk=original,
        final_classification=row["final_classification"],
        correction=row["correction"],
        note_to_user=row["note_to_user"],
        reviewed_at=datetime.fromisoformat(row["reviewed_at"]) if row["reviewed_at"] else None,
        version=row["version"],
        message=_message(status, final, original, row["note_to_user"]),
    )


def _resolve(decision: ReviewDecision, original: RiskLevel) -> tuple[ReviewStatus, RiskLevel | None]:
    action = decision.action
    if action is not ReviewAction.APPROVE and not decision.reason:
        raise ReviewError(422, "Give a reason. Every correction, uncertain mark and request for evidence records one.")
    if decision.reason is not None and len(decision.reason) < 5 and action is not ReviewAction.APPROVE:
        raise ReviewError(422, "Give a reason of at least a few words.")
    if action is ReviewAction.APPROVE:
        if decision.final_risk is not None and decision.final_risk is not original:
            raise ReviewError(422, "Approving keeps the automated level. To change it, correct the case instead.")
        return ReviewStatus.APPROVED, original
    if action is ReviewAction.CORRECT:
        if decision.final_risk is None:
            raise ReviewError(422, "Say which level the case should have.")
        if decision.final_risk is RiskLevel.INCONCLUSIVE:
            raise ReviewError(422, "To say it can't be decided, mark the case uncertain instead.")
        if decision.final_risk is original:
            raise ReviewError(422, "That is the automated level already. Approve the case instead.")
        return ReviewStatus.CORRECTED, decision.final_risk
    if action is ReviewAction.UNCERTAIN:
        return ReviewStatus.UNCERTAIN, RiskLevel.INCONCLUSIVE
    return ReviewStatus.NEEDS_EVIDENCE, None


def _check_category(category: LabelCategory, final: RiskLevel | None) -> None:
    label = final_label(final) if final is not None else None
    if label == "legitimate" and category in _HARMFUL or label == "fraudulent" and category in _HARMLESS:
        raise ReviewError(422, f"The category {category.value} contradicts the level {final.value if final else '-'}.")
    if label == "uncertain" and category not in (LabelCategory.UNCERTAIN,):
        raise ReviewError(422, "An uncertain case can only have the category uncertain.")


# --- what each reader is shown ----------------------------------------------------------------------------------------


def for_viewer(case: AnalysisResponse, state: ReviewState | None, *, admin: bool = False) -> AnalysisResponse:
    """The case as saved, with an administrator's published decision beside it. The AI result is never replaced."""
    case = three_way_case(case)
    if state is None or (not admin and not state.published):
        return case.model_copy(update={"review": None})
    if state.final_risk is RiskLevel.INCONCLUSIVE or state.final_classification is Classification.INCONCLUSIVE:
        state = state.model_copy(update={
            "final_risk": RiskLevel.MODERATE if state.final_risk is RiskLevel.INCONCLUSIVE else state.final_risk,
            "final_classification": Classification.SUSPICIOUS,
        })
    return case.model_copy(update={"review": state})


def three_way_case(case: AnalysisResponse) -> AnalysisResponse:
    """A saved case in the brief's three classes (Safe, Suspicious, Potentially Fraudulent), whenever it was saved."""
    from backend.api.app.decision import three_way

    update: dict[str, Any] = {}
    if case.final_assessment is not None:
        final = three_way(case.final_assessment)
        if final is not case.final_assessment:
            update["final_assessment"] = final
    if case.overall_risk is RiskLevel.INCONCLUSIVE:
        update["overall_risk"] = RiskLevel.MODERATE
    if case.classification is Classification.INCONCLUSIVE:
        update["classification"] = Classification.SUSPICIOUS
    return case.model_copy(update=update) if update else case


def summary_for_viewer(summary: CaseSummary, state: ReviewState) -> CaseSummary:
    update: dict[str, Any] = {"review_status": state.status}
    if summary.overall_risk is RiskLevel.INCONCLUSIVE:
        update["overall_risk"] = RiskLevel.MODERATE
    if summary.classification is Classification.INCONCLUSIVE:
        update["classification"] = Classification.SUSPICIOUS
    return summary.model_copy(update=update)


def pipeline_versions() -> dict[str, Any]:
    """Which model, tokenizer and preprocessing produced a result, kept with the case for feedback and monitoring."""
    from backend.text import scam_classifier

    info: dict[str, Any] = {"preprocessing_version": PREPROCESSING_VERSION}
    try:
        kind, folder = scam_classifier.active_model()
        info["model_kind"] = kind
        info["model_label"] = scam_classifier.active_model_label()
        if kind == "finetuned":
            files = (scam_classifier._read_json(scam_classifier.FINETUNE_RESULTS) or {}).get("files", {})
            info["model_version"] = files.get("model.safetensors", {}).get("sha256", "")[:16] or None
            info["tokenizer_version"] = files.get("tokenizer.json", {}).get("sha256", "")[:16] or None
            info["model_folder"] = folder.name if folder else None
        else:
            info["model_version"] = scam_classifier.MODEL_REVISION[:16]
            info["tokenizer_version"] = scam_classifier.MODEL_REVISION[:16]
    except Exception as exc:  # noqa: BLE001 - Versions are recorded for audit; failing to read one must not lose the case.
        info["error"] = type(exc).__name__
    return info


# Masking as in scam_classifier.mask, with normalise.for_reading (since 26 November 2026).
PREPROCESSING_VERSION = "mask+normalise-2026-11-26"


def dump(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)
