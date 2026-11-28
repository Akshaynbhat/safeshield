"""Versioned, reversible changes to the case database (since 28 November 2026).

Each step only adds tables or columns, so code from before it still runs on a migrated database. Before a step changes a
database that already holds cases or accounts, the file is copied beside itself, and the copy is never deleted here.

    python -m backend.api.app.migrations status [--db cases.db]
    python -m backend.api.app.migrations down 0002 [--db cases.db]   (undo that step and every later one)
"""

from __future__ import annotations

import argparse
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path


@dataclass(frozen=True)
class Step:
    id: str
    name: str
    up: Callable[[sqlite3.Connection], bool]
    down: Callable[[sqlite3.Connection], None]


def _tables(connection: sqlite3.Connection) -> set[str]:
    return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def _columns(connection: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}


def _review_up(connection: sqlite3.Connection) -> bool:
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS case_reviews (
            case_id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            final_risk TEXT,
            original_risk TEXT NOT NULL,
            correction TEXT,
            note_to_user TEXT,
            reviewer_id TEXT,
            reviewed_at TEXT,
            version INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS review_events (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL,
            action TEXT NOT NULL,
            status TEXT NOT NULL,
            original_risk TEXT NOT NULL,
            final_risk TEXT,
            correction TEXT,
            reason TEXT,
            category TEXT,
            note_to_user TEXT,
            reviewer_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            version INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS review_events_case_idx ON review_events (case_id, created_at);
        CREATE TABLE IF NOT EXISTS case_inputs (
            case_id TEXT PRIMARY KEY,
            input_hash TEXT NOT NULL,
            raw_text TEXT,
            raw_url TEXT,
            redacted_text TEXT,
            created_at TEXT NOT NULL,
            raw_purged_at TEXT
        );
        CREATE INDEX IF NOT EXISTS case_inputs_hash_idx ON case_inputs (input_hash);
        CREATE TABLE IF NOT EXISTS feedback (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL,
            review_event_id TEXT NOT NULL UNIQUE,
            input_hash TEXT NOT NULL,
            sample_text TEXT,
            sample_url TEXT,
            original_risk TEXT NOT NULL,
            original_score REAL,
            final_risk TEXT NOT NULL,
            final_label TEXT NOT NULL,
            category TEXT,
            correction TEXT,
            reason TEXT,
            model_id TEXT,
            model_version TEXT,
            tokenizer_version TEXT,
            preprocessing_version TEXT,
            evidence_json TEXT NOT NULL,
            reviewer_id TEXT NOT NULL,
            review_status TEXT NOT NULL,
            data_state TEXT NOT NULL,
            state_reason TEXT,
            state_changed_by TEXT,
            state_changed_at TEXT,
            quality_flags TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS feedback_hash_idx ON feedback (input_hash);
        CREATE INDEX IF NOT EXISTS feedback_state_idx ON feedback (data_state, created_at);
        """
    )
    return True


def _review_down(connection: sqlite3.Connection) -> None:
    for table in ("feedback", "case_inputs", "review_events", "case_reviews"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def _roles_up(connection: sqlite3.Connection) -> bool:
    # The accounts table is made by AuthStore. Until it exists there is nothing to change, and the step waits.
    if "users" not in _tables(connection):
        return False
    if "role" not in _columns(connection, "users"):
        connection.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
    return True


def _roles_down(connection: sqlite3.Connection) -> None:
    if "users" in _tables(connection) and "role" in _columns(connection, "users"):
        connection.execute("ALTER TABLE users DROP COLUMN role")


def _feedback_up(connection: sqlite3.Connection) -> bool:
    """User feedback, its verification, an append-only audit log, dataset versions and an index for the dashboards."""
    if not {"cases", "case_details", "case_inputs", "case_reviews", "feedback"} <= _tables(connection):
        return False
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS case_index (
            case_id TEXT PRIMARY KEY REFERENCES cases (case_id) ON DELETE CASCADE,
            owner_id TEXT,
            owner_ref TEXT NOT NULL,
            created_at TEXT NOT NULL,
            submission_type TEXT NOT NULL,
            classification TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            level_rank INTEGER NOT NULL,
            risk_score REAL,
            fusion_level TEXT NOT NULL,
            category TEXT,
            language TEXT,
            model_version TEXT,
            preview TEXT,
            search_text TEXT,
            is_replay INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS case_index_owner_idx ON case_index (owner_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS case_index_created_idx ON case_index (created_at DESC);
        CREATE INDEX IF NOT EXISTS case_index_class_idx ON case_index (classification, risk_level);
        CREATE INDEX IF NOT EXISTS case_index_ref_idx ON case_index (owner_ref);

        CREATE TABLE IF NOT EXISTS user_feedback (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            verdict TEXT NOT NULL CHECK (verdict IN ('correct', 'incorrect')),
            suggested_classification TEXT,
            explanation TEXT,
            evidence TEXT,
            status TEXT NOT NULL CHECK (status IN ('PENDING_REVIEW', 'UNDER_REVIEW', 'APPROVED', 'REJECTED', 'UNCERTAIN',
                                                  'TRAINING_APPROVED', 'EVALUATION_LOCKED')),
            info_requested INTEGER NOT NULL DEFAULT 0,
            original_classification TEXT NOT NULL,
            original_risk_level TEXT NOT NULL,
            original_risk_score REAL,
            original_model_version TEXT,
            input_hash TEXT,
            flags TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            decided_by TEXT,
            decided_at TEXT,
            decision_explanation TEXT,
            verified_classification TEXT,
            verified_sample_id TEXT,
            training_decided_by TEXT,
            training_decided_at TEXT,
            withdrawn_at TEXT,
            UNIQUE (case_id, user_id)
        );
        CREATE INDEX IF NOT EXISTS user_feedback_status_idx ON user_feedback (status, created_at);
        CREATE INDEX IF NOT EXISTS user_feedback_user_idx ON user_feedback (user_id, created_at);
        CREATE INDEX IF NOT EXISTS user_feedback_hash_idx ON user_feedback (input_hash);

        CREATE TABLE IF NOT EXISTS feedback_messages (
            id TEXT PRIMARY KEY,
            feedback_id TEXT NOT NULL REFERENCES user_feedback (id),
            author_role TEXT NOT NULL,
            author_id TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS feedback_messages_idx ON feedback_messages (feedback_id, created_at);

        CREATE TABLE IF NOT EXISTS audit_log (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            at TEXT NOT NULL,
            actor_id TEXT,
            actor_role TEXT NOT NULL,
            action TEXT NOT NULL,
            target_type TEXT NOT NULL,
            target_id TEXT NOT NULL,
            details TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            hash TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS audit_target_idx ON audit_log (target_type, target_id);
        CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
            BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
        CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
            BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

        CREATE TABLE IF NOT EXISTS dataset_versions (
            version TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            created_by TEXT NOT NULL,
            training_rows INTEGER NOT NULL,
            evaluation_rows INTEGER NOT NULL,
            manifest_sha256 TEXT NOT NULL,
            path TEXT NOT NULL
        );
        """
    )
    for table, column in (("case_reviews", "final_classification"), ("review_events", "final_classification"),
                          ("feedback", "user_feedback_id"), ("feedback", "dataset_version")):
        if column not in _columns(connection, table):
            connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")
    from backend.api.app.results import backfill

    backfill(connection)
    return True


def _feedback_down(connection: sqlite3.Connection) -> None:
    connection.execute("DROP TRIGGER IF EXISTS audit_log_no_update")
    connection.execute("DROP TRIGGER IF EXISTS audit_log_no_delete")
    for table in ("dataset_versions", "audit_log", "feedback_messages", "user_feedback", "case_index"):
        connection.execute(f"DROP TABLE IF EXISTS {table}")
    for table, column in (("case_reviews", "final_classification"), ("review_events", "final_classification"),
                          ("feedback", "user_feedback_id"), ("feedback", "dataset_version")):
        if table in _tables(connection) and column in _columns(connection, table):
            connection.execute(f"ALTER TABLE {table} DROP COLUMN {column}")


STEPS = (
    Step("0001", "review queue, submissions and feedback", _review_up, _review_down),
    Step("0002", "account roles", _roles_up, _roles_down),
    Step("0003", "user feedback, verification, audit log, dataset versions, results index", _feedback_up, _feedback_down),
)


def _connect(path: str) -> sqlite3.Connection:
    return sqlite3.connect(path)


def _ensure_log(connection: sqlite3.Connection) -> None:
    connection.execute("CREATE TABLE IF NOT EXISTS schema_migrations (id TEXT PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)")


def applied(path: str) -> list[str]:
    with _connect(path) as connection:
        _ensure_log(connection)
        return [row[0] for row in connection.execute("SELECT id FROM schema_migrations ORDER BY id")]


def _holds_data(connection: sqlite3.Connection) -> bool:
    tables = _tables(connection)
    return any(
        table in tables and connection.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() is not None
        for table in ("cases", "users")
    )


def backup(path: str, label: str) -> Path | None:
    """Copy the database beside itself before it is changed. The name ends .db, so Git ignores it too."""
    source = Path(path)
    if not source.exists() or str(path) == ":memory:":
        return None
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    target = source.with_name(f"{source.stem}.backup-{label}-{stamp}{source.suffix or '.db'}")
    with _connect(path) as live, sqlite3.connect(target) as copy:
        live.backup(copy)
    return target


def apply(path: str) -> list[str]:
    """Apply every step not yet applied. Returns the ids applied now."""
    done = set(applied(path))
    pending = [step for step in STEPS if step.id not in done]
    if not pending:
        return []
    with _connect(path) as connection:
        needs_copy = _holds_data(connection)
    if needs_copy:
        backup(path, "pre-" + pending[0].id)
    now_applied = []
    with _connect(path) as connection:
        for step in pending:
            if step.up(connection):
                connection.execute(
                    "INSERT INTO schema_migrations (id, name, applied_at) VALUES (?, ?, ?)",
                    (step.id, step.name, datetime.now(UTC).isoformat(timespec="seconds")),
                )
                now_applied.append(step.id)
    return now_applied


def down(path: str, to_id: str) -> list[str]:
    """Undo step ``to_id`` and every step after it, newest first, after copying the database."""
    done = set(applied(path))
    targets = [step for step in reversed(STEPS) if step.id >= to_id and step.id in done]
    if not targets:
        return []
    backup(path, "pre-down-" + to_id)
    with _connect(path) as connection:
        for step in targets:
            step.down(connection)
            connection.execute("DELETE FROM schema_migrations WHERE id = ?", (step.id,))
    return [step.id for step in targets]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("status", "up", "down"))
    parser.add_argument("step", nargs="?")
    parser.add_argument("--db", default="cases.db")
    args = parser.parse_args()
    if args.command == "status":
        done = set(applied(args.db))
        for step in STEPS:
            print(f"{step.id} {'applied' if step.id in done else 'pending'}  {step.name}")
    elif args.command == "up":
        print("Applied:", ", ".join(apply(args.db)) or "nothing")
    else:
        if not args.step:
            parser.error("down needs the step to undo back to, such as 0002")
        print("Undone:", ", ".join(down(args.db, args.step)) or "nothing")


if __name__ == "__main__":
    main()
