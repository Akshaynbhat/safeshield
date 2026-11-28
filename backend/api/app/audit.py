"""An append-only audit trail of feedback and every administrative decision (28 November 2026).

Each entry carries the hash of the one before it, so a removed or edited entry breaks the chain (``verify``). The database
refuses UPDATE and DELETE on the table (triggers in migration 0003). Entries hold ids and decisions, never message text,
email addresses or passwords.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from typing import Any

GENESIS = "0" * 64


def _digest(prev: str, entry: dict[str, Any]) -> str:
    return hashlib.sha256((prev + json.dumps(entry, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()


def record(
    connection: sqlite3.Connection, *, actor_id: str | None, actor_role: str, action: str, target_type: str, target_id: str, details: dict[str, Any]
) -> None:
    """Write one entry inside the caller's transaction, so the decision and its record stand or fall together."""
    row = connection.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    prev = row[0] if row else GENESIS
    entry = {
        "at": datetime.now(UTC).isoformat(timespec="microseconds"),
        "actor_id": actor_id,
        "actor_role": actor_role,
        "action": action,
        "target_type": target_type,
        "target_id": target_id,
        "details": json.dumps(details, sort_keys=True, default=str),
    }
    connection.execute(
        "INSERT INTO audit_log (at, actor_id, actor_role, action, target_type, target_id, details, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (*entry.values(), prev, _digest(prev, entry)),
    )


def entries(
    connection: sqlite3.Connection, *, target_id: str | None = None, target_ids: list[str] | None = None, limit: int = 100, offset: int = 0
) -> list[dict[str, Any]]:
    connection.row_factory = sqlite3.Row
    wanted = target_ids or ([target_id] if target_id else [])
    where, args = (f"WHERE target_id IN ({','.join('?' * len(wanted))})", wanted) if wanted else ("", [])
    rows = connection.execute(f"SELECT * FROM audit_log {where} ORDER BY seq DESC LIMIT ? OFFSET ?", [*args, limit, offset]).fetchall()
    return [dict(row) | {"details": json.loads(row["details"])} for row in rows]


def verify(connection: sqlite3.Connection) -> dict[str, Any]:
    """Recompute the chain. Any edited, removed or inserted entry shows as the first broken sequence number."""
    connection.row_factory = sqlite3.Row
    prev, count = GENESIS, 0
    for row in connection.execute("SELECT * FROM audit_log ORDER BY seq"):
        entry = {key: row[key] for key in ("at", "actor_id", "actor_role", "action", "target_type", "target_id", "details")}
        if row["prev_hash"] != prev or row["hash"] != _digest(prev, entry):
            return {"intact": False, "broken_at": row["seq"], "entries": count}
        prev, count = row["hash"], count + 1
    return {"intact": True, "broken_at": None, "entries": count}
