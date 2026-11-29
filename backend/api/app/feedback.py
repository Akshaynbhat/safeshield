"""Feedback from reviews, and the only way reviewed cases can reach training (since 28 November 2026).

Every published review writes one record. Each record is in one of these states:
  reviewed             a person decided the case. Not yet usable for anything else.
  training_approved    passed the checks below and a second reviewer approved it for training.
  evaluation_isolated  kept for measuring models. It can never become training data, nor can its duplicates.
  rejected             judged unusable, with a reason.
  withdrawn            the submitter deleted the case, so its text is gone.

A review is a person's judgement, not ground truth, so nothing here moves to training by itself. One record is about one
message: a genuine message from a domain says nothing about the domain, and nothing here changes how any domain is judged.

    python -m backend.api.app.feedback export --out local_data/feedback/2026-11-28 [--db cases.db]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any
from uuid import uuid4

from backend.api.app.auth import self_review_allowed
from backend.api.app.models import AnalysisResponse, RiskLevel

NEAR_DUPLICATE = 0.8
# More corrections than this by one reviewer within an hour is flagged for a second look, not refused.
BURST_CORRECTIONS = 20
_COMPARE_LIMIT = 2000


class DataState(StrEnum):
    REVIEWED = "reviewed"
    TRAINING_APPROVED = "training_approved"
    EVALUATION_ISOLATED = "evaluation_isolated"
    REJECTED = "rejected"
    WITHDRAWN = "withdrawn"


# Flags that keep a record out of training until they are resolved.
BLOCKING = ("contradicts", "incomplete", "uncertain_label", "near_evaluation", "duplicate_of_evaluation")
_ALLOWED = {
    DataState.REVIEWED: {DataState.TRAINING_APPROVED, DataState.EVALUATION_ISOLATED, DataState.REJECTED},
    DataState.TRAINING_APPROVED: {DataState.REJECTED},
    DataState.REJECTED: {DataState.REVIEWED},
    DataState.EVALUATION_ISOLATED: set(),
    DataState.WITHDRAWN: set(),
}


class FeedbackError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def shingles(text: str, size: int = 4) -> set[str]:
    clean = " ".join(text.casefold().split())
    return {clean[index : index + size] for index in range(max(1, len(clean) - size + 1))}


def similarity(left: set[str], right: set[str]) -> float:
    return len(left & right) / len(left | right) if left and right else 0.0


def _evidence(case: AnalysisResponse) -> dict[str, Any]:
    """What the automated checks found, without the message text beyond the rules' short quotes."""
    scam, link, unified = case.scam_analysis, case.link_analysis, case.unified_risk
    context = case.contextual_analysis
    return {
        "rules": [{"sign": item.sign, "category": item.category, "strength": item.strength} for item in scam.signs] if scam else [],
        "scam_score": scam.scam_score if scam else None,
        "model_score": scam.model_score if scam else None,
        "score_basis": scam.score_basis if scam else None,
        "link": {
            "host": link.requested_host,
            "assessment": link.assessment,
            "signs": [item.sign for item in link.signs],
            "threat_listed": link.threat_lists.listed,
            "url_model_score": link.url_model_score,
        }
        if link
        else None,
        "unified_score": unified.score if unified else None,
        # This project takes typed text and links. No text is read from pictures, so there is no OCR evidence.
        "ocr": None,
        "contextual": {
            "provider": context.provider,
            "status": context.status.value,
            "intent": context.intent,
            "suspicious": [item.kind for item in context.suspicious_indicators],
            "legitimate": [item.kind for item in context.legitimate_indicators],
            "contradictions": context.contradictions,
            "injection_suspected": context.injection_suspected,
        }
        if context
        else None,
    }


def build_record(
    connection: sqlite3.Connection, case: AnalysisResponse, event: dict[str, Any], inputs: dict[str, Any] | None, pipeline: dict[str, Any]
) -> dict[str, Any]:
    from backend.api.app.review import final_label, input_hash

    final = RiskLevel(event["final_risk"])
    digest = inputs["input_hash"] if inputs else input_hash(None, None)
    sample = inputs["redacted_text"] if inputs else None
    url = inputs["raw_url"] if inputs else None
    record = {
        "id": str(uuid4()),
        "case_id": case.case_id,
        "review_event_id": event["id"],
        "input_hash": digest,
        "sample_text": sample,
        "sample_url": url,
        "original_risk": case.overall_risk.value,
        "original_score": case.unified_risk.score if case.unified_risk else None,
        "final_risk": final.value,
        "final_label": final_label(final),
        "category": event["category"],
        "correction": event["correction"],
        "reason": event["reason"],
        "model_id": case.scam_analysis.model_id if case.scam_analysis else None,
        "model_version": pipeline.get("model_version"),
        "tokenizer_version": pipeline.get("tokenizer_version"),
        "preprocessing_version": pipeline.get("preprocessing_version"),
        "evidence_json": json.dumps(_evidence(case), sort_keys=True),
        "reviewer_id": event["reviewer_id"],
        "review_status": event["status"],
        "data_state": DataState.REVIEWED.value,
        "state_reason": None,
        "state_changed_by": None,
        "state_changed_at": None,
        "quality_flags": "[]",
        "created_at": event["created_at"],
    }
    record["quality_flags"] = json.dumps(quality_flags(connection, record))
    return record


def quality_flags(connection: sqlite3.Connection, record: dict[str, Any]) -> list[str]:
    """Checks a record against the others. Flags are kept with it and shown to whoever approves it."""
    flags: list[str] = []
    if not record["sample_text"] and not record["sample_url"]:
        flags.append("incomplete:no_sample")
    if record["sample_text"] and not record["model_id"]:
        flags.append("incomplete:no_model_recorded")
    if record["final_label"] == "uncertain":
        flags.append("uncertain_label")
    for row in connection.execute(
        "SELECT id, final_label, data_state FROM feedback WHERE input_hash = ? AND case_id != ? AND data_state != 'withdrawn'",
        (record["input_hash"], record["case_id"]),
    ):
        if row["data_state"] == DataState.EVALUATION_ISOLATED.value:
            flags.append(f"duplicate_of_evaluation:{row['id']}")
        elif row["final_label"] != record["final_label"]:
            flags.append(f"contradicts:{row['id']}")
        else:
            flags.append(f"duplicate_of:{row['id']}")
    # The same case reviewed again with a different answer.
    for row in connection.execute(
        "SELECT id, final_label FROM feedback WHERE case_id = ? AND data_state != 'withdrawn'", (record["case_id"],)
    ):
        if row["final_label"] != record["final_label"]:
            flags.append(f"contradicts:{row['id']}")
    if record["sample_text"]:
        mine = shingles(record["sample_text"])
        for row in connection.execute(
            "SELECT id, sample_text, data_state FROM feedback WHERE input_hash != ? AND sample_text IS NOT NULL AND data_state != 'withdrawn' "
            "ORDER BY created_at DESC LIMIT ?",
            (record["input_hash"], _COMPARE_LIMIT),
        ):
            if similarity(mine, shingles(row["sample_text"])) >= NEAR_DUPLICATE:
                kind = "near_evaluation" if row["data_state"] == DataState.EVALUATION_ISOLATED.value else "near_duplicate"
                flags.append(f"{kind}:{row['id']}")
    if record["correction"]:
        since = (datetime.fromisoformat(record["created_at"]) - timedelta(hours=1)).isoformat(timespec="seconds")
        recent = connection.execute(
            "SELECT COUNT(*) FROM feedback WHERE reviewer_id = ? AND correction IS NOT NULL AND created_at >= ?",
            (record["reviewer_id"], since),
        ).fetchone()[0]
        if recent >= BURST_CORRECTIONS:
            flags.append("reviewer_burst")
    return sorted(set(flags))


def insert(connection: sqlite3.Connection, record: dict[str, Any]) -> None:
    connection.execute(f"INSERT INTO feedback ({', '.join(record)}) VALUES ({', '.join('?' * len(record))})", list(record.values()))
    # A contradiction is marked on both records, so the earlier one can't be approved unnoticed either.
    for flag in json.loads(record["quality_flags"]):
        if flag.startswith("contradicts:"):
            other = flag.split(":", 1)[1]
            row = connection.execute("SELECT quality_flags FROM feedback WHERE id = ?", (other,)).fetchone()
            if row:
                flags = sorted(set(json.loads(row["quality_flags"])) | {f"contradicts:{record['id']}"})
                connection.execute("UPDATE feedback SET quality_flags = ? WHERE id = ?", (json.dumps(flags), other))


def _connect(path: str) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    return connection


def _public(row: sqlite3.Row) -> dict[str, Any]:
    out = dict(row)
    out["quality_flags"] = json.loads(out["quality_flags"])
    out["evidence"] = json.loads(out.pop("evidence_json"))
    return out


def list_records(path: str, state: DataState | None, limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
    where, arguments = ("WHERE data_state = ?", [state.value]) if state else ("", [])
    with _connect(path) as connection:
        total = connection.execute(f"SELECT COUNT(*) FROM feedback {where}", arguments).fetchone()[0]
        rows = connection.execute(f"SELECT * FROM feedback {where} ORDER BY created_at DESC LIMIT ? OFFSET ?", [*arguments, limit, offset]).fetchall()
    return [_public(row) for row in rows], total


def set_state(path: str, record_id: str, state: DataState, reason: str | None, who: str) -> dict[str, Any]:
    """Move a record between states. Training needs no blocking flag and a second person."""
    if not reason or len(reason.strip()) < 5:
        raise FeedbackError(422, "Give a reason for the change.")
    with _connect(path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute("SELECT * FROM feedback WHERE id = ?", (record_id,)).fetchone()
        if row is None:
            raise FeedbackError(404, "No such feedback record.")
        current = DataState(row["data_state"])
        if state not in _ALLOWED[current]:
            raise FeedbackError(409, f"A record that is {current.value} can't become {state.value}.")
        if state is DataState.TRAINING_APPROVED:
            if who == row["reviewer_id"] and not self_review_allowed():
                raise FeedbackError(403, "The reviewer who labelled a case can't also approve it for training. Ask another reviewer.")
            blocking = [flag for flag in json.loads(row["quality_flags"]) if flag.split(":", 1)[0] in BLOCKING]
            if blocking:
                raise FeedbackError(409, "This record can't be used for training while it is flagged: " + ", ".join(blocking))
            if not row["sample_text"]:
                raise FeedbackError(409, "This record has no text to train on.")
        if state is DataState.EVALUATION_ISOLATED:
            used = connection.execute(
                "SELECT id FROM feedback WHERE input_hash = ? AND id != ? AND data_state = 'training_approved'", (row["input_hash"], record_id)
            ).fetchone()
            if used:
                raise FeedbackError(409, f"The same message is already approved for training ({used['id']}), so it can't measure a model fairly.")
        connection.execute(
            "UPDATE feedback SET data_state = ?, state_reason = ?, state_changed_by = ?, state_changed_at = ? WHERE id = ?",
            (state.value, reason.strip(), who, datetime.now(UTC).isoformat(timespec="seconds"), record_id),
        )
        if state is DataState.EVALUATION_ISOLATED:
            # Its duplicates and near-duplicates can no longer be trained on.
            mine = shingles(row["sample_text"]) if row["sample_text"] else set()
            for other in connection.execute(
                "SELECT id, input_hash, sample_text, quality_flags FROM feedback WHERE id != ? AND data_state IN ('reviewed', 'rejected')", (record_id,)
            ).fetchall():
                kind = "duplicate_of_evaluation" if other["input_hash"] == row["input_hash"] else (
                    "near_evaluation" if other["sample_text"] and similarity(mine, shingles(other["sample_text"])) >= NEAR_DUPLICATE else None
                )
                if kind:
                    flags = sorted(set(json.loads(other["quality_flags"])) | {f"{kind}:{record_id}"})
                    connection.execute("UPDATE feedback SET quality_flags = ? WHERE id = ?", (json.dumps(flags), other["id"]))
        updated = connection.execute("SELECT * FROM feedback WHERE id = ?", (record_id,)).fetchone()
    return _public(updated)


def export(path: str, out: Path, *, created_by: str = "cli") -> dict[str, Any]:
    """Write the curated training rows and the isolated evaluation rows, with lineage and a manifest. Never overwrites.

    The folder's name is the dataset version: it is recorded in ``dataset_versions``, stamped on every exported sample,
    and written to the audit log."""
    if out.exists() and any(out.iterdir()):
        raise FeedbackError(409, f"{out} isn't empty. Choose a new folder, so earlier exports stay as they were.")
    with _connect(path) as connection:
        rows = [dict(row) for row in connection.execute(
            "SELECT * FROM feedback WHERE data_state IN ('training_approved', 'evaluation_isolated') ORDER BY created_at"
        )]
    isolated = [row for row in rows if row["data_state"] == DataState.EVALUATION_ISOLATED.value]
    isolated_hashes = {row["input_hash"] for row in isolated}
    isolated_shingles = [shingles(row["sample_text"]) for row in isolated if row["sample_text"]]
    labels: dict[str, set[str]] = {}
    for row in rows:
        labels.setdefault(row["input_hash"], set()).add(row["final_label"])
    training, dropped = [], []
    for row in rows:
        if row["data_state"] != DataState.TRAINING_APPROVED.value:
            continue
        if row["input_hash"] in isolated_hashes:
            dropped.append({"id": row["id"], "why": "same message as an evaluation row"})
        elif len(labels[row["input_hash"]]) > 1:
            dropped.append({"id": row["id"], "why": "the same message has conflicting labels"})
        elif row["sample_text"] and any(similarity(shingles(row["sample_text"]), other) >= NEAR_DUPLICATE for other in isolated_shingles):
            dropped.append({"id": row["id"], "why": "near-duplicate of an evaluation row"})
        elif row["final_label"] not in ("fraudulent", "legitimate"):
            dropped.append({"id": row["id"], "why": f"label {row['final_label']} isn't a training label"})
        else:
            training.append(row)
    out.mkdir(parents=True, exist_ok=True)
    files = {}
    for name, chosen in (("training.jsonl", training), ("evaluation_isolated.jsonl", isolated)):
        lines = [
            json.dumps({
                "text": row["sample_text"], "label": int(row["final_label"] == "fraudulent"), "final_label": row["final_label"],
                "category": row["category"], "source": "admin_feedback", "is_synthetic": False,
                "lineage": {key: row[key] for key in ("id", "case_id", "review_event_id", "input_hash", "reviewer_id", "state_changed_by",
                                                       "state_changed_at", "model_id", "model_version", "preprocessing_version")},
            }, sort_keys=True)
            for row in chosen
        ]
        body = ("\n".join(lines) + "\n") if lines else ""
        (out / name).write_text(body, encoding="utf-8")
        files[name] = {"rows": len(lines), "sha256": hashlib.sha256(body.encode()).hexdigest()}
    version = out.name
    manifest = {"version": version, "exported_at": datetime.now(UTC).isoformat(timespec="seconds"), "database": os.path.basename(path),
                "files": files, "dropped": dropped}
    body = json.dumps(manifest, indent=2)
    (out / "manifest.json").write_text(body, encoding="utf-8")
    from backend.api.app import audit

    with _connect(path) as connection:
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if "dataset_versions" in tables:
            connection.execute(
                "INSERT INTO dataset_versions (version, created_at, created_by, training_rows, evaluation_rows, manifest_sha256, path) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (version, manifest["exported_at"], created_by, len(training), len(isolated), hashlib.sha256(body.encode()).hexdigest(), str(out)),
            )
            for row in [*training, *isolated]:
                connection.execute("UPDATE feedback SET dataset_version = ? WHERE id = ?", (version, row["id"]))
            audit.record(connection, actor_id=None, actor_role=created_by, action="dataset_exported", target_type="dataset_version",
                         target_id=version, details={"training_rows": len(training), "evaluation_rows": len(isolated), "dropped": len(dropped)})
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("export",))
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--db", default=os.getenv("CASE_STORE_PATH", "cases.db"))
    args = parser.parse_args()
    manifest = export(args.db, args.out)
    print(json.dumps(manifest["files"], indent=2), f"\n{len(manifest['dropped'])} approved rows left out; see manifest.json.")


if __name__ == "__main__":
    main()
