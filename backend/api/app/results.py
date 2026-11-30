"""Indexed results for the dashboards: filtering, sorting, paging and counting happen in SQLite, not in the browser.

``case_index`` holds one row per saved case with the fields the tables and charts need. The prediction itself stays in
``cases.response_json``, saved once and never changed; this index is derived from it and can be rebuilt.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any

from backend.api.app.models import AnalysisResponse, Classification, RiskLevel

PAGE_SIZE_MAX = 100
SORTS = {"created_at": "i.created_at", "risk_score": "i.risk_score", "risk_level": "i.level_rank", "classification": "i.classification"}
_RANK = {"low": 0, "inconclusive": 1, "moderate": 2, "high": 3, "critical": 4}
FEEDBACK_NONE = "not_submitted"


def _language(text: str) -> str:
    if sum("ऀ" <= ch <= "ॿ" for ch in text) > 10:
        return "devanagari"
    if sum("ঀ" <= ch <= "ൿ" for ch in text) > 10:
        return "other_indian_script"
    return "latin" if text.strip() else "none"


def _masked(text: str) -> str:
    from backend.text.scam_classifier import mask

    return mask(text)


def index_row(case: AnalysisResponse, owner_id: str | None, text: str | None, url: str | None, model_version: str | None) -> dict[str, Any]:
    from backend.api.app.decision import classify

    final = case.final_assessment
    level = final.risk_level if final else case.overall_risk
    classification = case.classification or classify(level)
    kind = "replay" if case.is_replay else "text_and_url" if text and url else "url" if url and not text else "text"
    scam = case.scam_analysis
    category = (scam.categories[0] if scam and scam.categories else None) or (
        case.contextual_analysis.intent if case.contextual_analysis else None
    ) or ("link" if case.link_analysis else "none")
    masked = _masked(text) if text else ""
    preview = (masked or (case.link_analysis.requested_host if case.link_analysis else "") or url or "")[:160]
    score = final.risk_score if final else (case.unified_risk.score if case.unified_risk else None)
    return {
        "case_id": case.case_id,
        "owner_id": owner_id,
        "owner_ref": user_ref(owner_id),
        "created_at": case.created_at.isoformat(),
        "submission_type": kind,
        "classification": classification.value,
        "risk_level": level.value,
        "level_rank": _RANK[level.value],
        "risk_score": score,
        "fusion_level": (final.fusion_level if final else case.overall_risk).value,
        "category": category,
        "language": _language(text or ""),
        "model_version": model_version or (scam.model_id if scam else None) or "none",
        "preview": preview,
        "search_text": (masked + " " + case.summary + " " + (url or "")).casefold()[:4000],
        "is_replay": int(case.is_replay),
    }


def write_index(connection: sqlite3.Connection, row: dict[str, Any]) -> None:
    connection.execute(
        f"INSERT OR REPLACE INTO case_index ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", list(row.values())
    )


def backfill(connection: sqlite3.Connection) -> int:
    """Index every saved case that isn't indexed yet. Used by migration 0003."""
    connection.row_factory = sqlite3.Row
    rows = connection.execute(
        "SELECT c.case_id, c.owner_id, c.response_json, i.raw_text, i.raw_url, i.redacted_text, d.detail_json AS pipeline "
        "FROM cases c LEFT JOIN case_inputs i ON i.case_id = c.case_id "
        "LEFT JOIN case_details d ON d.case_id = c.case_id AND d.kind = 'pipeline' "
        "WHERE c.case_id NOT IN (SELECT case_id FROM case_index)"
    ).fetchall()
    for row in rows:
        case = AnalysisResponse.model_validate_json(row["response_json"])
        pipeline = json.loads(row["pipeline"]) if row["pipeline"] else {}
        text = row["raw_text"] or row["redacted_text"]
        write_index(connection, index_row(case, row["owner_id"], text, row["raw_url"], pipeline.get("model_version")))
    return len(rows)


def user_ref(user_id: str | None) -> str:
    """A short, stable identifier for admins, instead of an email address."""
    return "anonymous" if not user_id else "u-" + hashlib.sha256(user_id.encode()).hexdigest()[:10]


# --- queries ------------------------------------------------------------------------------------------------------------

_FEEDBACK_JOIN = (
    "LEFT JOIN user_feedback f ON f.id = (SELECT id FROM user_feedback WHERE case_id = i.case_id ORDER BY created_at DESC LIMIT 1) "
    "LEFT JOIN case_reviews r ON r.case_id = i.case_id "
    "LEFT JOIN feedback s ON s.id = (SELECT id FROM feedback WHERE case_id = i.case_id ORDER BY created_at DESC LIMIT 1)"
)


def _where(filters: dict[str, Any], *, owner: str | None, scoped: bool) -> tuple[str, list[Any]]:
    clauses, args = [], []
    if scoped:
        clauses.append("i.owner_id IS ?")
        args.append(owner)
    simple = {"classification": "i.classification", "risk_level": "i.risk_level", "submission_type": "i.submission_type",
              "language": "i.language", "category": "i.category", "model_version": "i.model_version"}
    # Older rows saved Inconclusive, which now reads as Suspicious at Moderate.
    folded = {("classification", "suspicious"): "inconclusive", ("risk_level", "moderate"): "inconclusive"}
    for key, column in simple.items():
        if filters.get(key):
            old = folded.get((key, filters[key]))
            clauses.append(f"{column} IN (?, ?)" if old else f"{column} = ?")
            args.extend([filters[key], old] if old else [filters[key]])
    if filters.get("user"):
        clauses.append("i.owner_ref = ?")
        args.append(filters["user"])
    if filters.get("date_from"):
        clauses.append("i.created_at >= ?")
        args.append(filters["date_from"])
    if filters.get("date_to"):
        clauses.append("i.created_at < ?")
        args.append(_next_day(filters["date_to"]))
    if filters.get("feedback_status"):
        if filters["feedback_status"] == FEEDBACK_NONE:
            clauses.append("f.id IS NULL")
        else:
            clauses.append("f.status = ?")
            args.append(filters["feedback_status"])
    if filters.get("verification_status"):
        if filters["verification_status"] == "unverified":
            clauses.append("r.case_id IS NULL")
        else:
            clauses.append("r.status = ?")
            args.append(filters["verification_status"])
    if filters.get("training"):
        if filters["training"] == "none":
            clauses.append("s.id IS NULL")
        else:
            clauses.append("s.data_state = ?")
            args.append(filters["training"])
    if filters.get("q"):
        clauses.append("i.search_text LIKE ? ESCAPE '\\'")
        args.append("%" + re.sub(r"([%_\\])", r"\\\1", filters["q"].casefold()[:200]) + "%")
    if not filters.get("include_replays"):
        clauses.append("i.is_replay = 0")
    return ("WHERE " + " AND ".join(f"({clause})" for clause in clauses)) if clauses else "", args


def _next_day(value: str) -> str:
    try:
        return (datetime.fromisoformat(value[:10]) + timedelta(days=1)).date().isoformat()
    except ValueError:
        return value


def query(
    connection: sqlite3.Connection, filters: dict[str, Any], *, owner: str | None, scoped: bool, page: int, page_size: int, sort: str, order: str
) -> dict[str, Any]:
    connection.row_factory = sqlite3.Row
    where, args = _where(filters, owner=owner, scoped=scoped)
    column = SORTS.get(sort, "i.created_at")
    direction = "ASC" if order == "asc" else "DESC"
    page_size = max(1, min(PAGE_SIZE_MAX, page_size))
    page = max(1, page)
    base = f"FROM case_index i {_FEEDBACK_JOIN} {where}"
    total = connection.execute(f"SELECT COUNT(*) {base}", args).fetchone()[0]
    rows = connection.execute(
        f"""SELECT i.case_id, i.owner_ref, i.created_at, i.submission_type, i.classification, i.risk_level, i.risk_score,
            i.fusion_level, i.category, i.language, i.model_version, i.preview, i.is_replay,
            f.status AS feedback_status, f.verdict AS feedback_verdict, r.status AS verification_status,
            r.final_classification AS verified_classification, s.data_state AS training_state
            {base} ORDER BY {column} {direction}, i.created_at DESC LIMIT ? OFFSET ?""",
        [*args, page_size, (page - 1) * page_size],
    ).fetchall()
    items = []
    for row in rows:
        item = dict(row)
        owner_ref = item.pop("owner_ref")
        if not scoped:
            item["user"] = owner_ref
        item["feedback_status"] = item["feedback_status"] or FEEDBACK_NONE
        item["is_replay"] = bool(item["is_replay"])
        if item.get("classification") == "inconclusive":
            item["classification"] = "suspicious"
        if item.get("risk_level") == "inconclusive":
            item["risk_level"] = "moderate"
        items.append(item)
    return {"items": items, "total": total, "page": page, "page_size": page_size, "pages": max(1, -(-total // page_size))}


EXPORT_MAX = 10_000
# Column title -> field of a query() row, in the order they are written.
EXPORT_COLUMNS = {
    "case_id": "case_id", "submitted_utc": "created_at", "type": "submission_type", "classification": "classification",
    "risk_level": "risk_level", "risk_score_0_100": "risk_score", "category": "category", "language": "language",
    "model_version": "model_version", "preview_masked": "preview", "demo_replay": "is_replay", "feedback_status": "feedback_status",
    "feedback_verdict": "feedback_verdict", "admin_verification": "verification_status", "admin_verified_classification": "verified_classification",
}
_FORMULA = ("=", "+", "-", "@", "\t", "\r")


def _cell(name: str, value: Any) -> str:
    if value is None:
        return ""
    if name == "risk_score_0_100":
        return str(round(float(value) * 100))
    if isinstance(value, bool):
        return "yes" if value else "no"
    text = str(value)
    # A cell starting with = + - @ is run as a formula by Excel and Sheets, so it is written as plain text.
    return "'" + text if text.startswith(_FORMULA) else text


def export_csv(
    connection: sqlite3.Connection, filters: dict[str, Any], *, owner: str | None, scoped: bool, sort: str = "created_at", order: str = "desc"
) -> tuple[str, int, bool]:
    """Every row the filters match (up to EXPORT_MAX) as CSV text. Returns (csv, rows written, cut short)."""
    import csv
    import io

    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(EXPORT_COLUMNS)
    written, page, total = 0, 1, 0
    while written < EXPORT_MAX:
        found = query(connection, filters, owner=owner, scoped=scoped, page=page, page_size=PAGE_SIZE_MAX, sort=sort, order=order)
        total = found["total"]
        for item in found["items"][: EXPORT_MAX - written]:
            writer.writerow([_cell(name, item.get(field)) for name, field in EXPORT_COLUMNS.items()])
            written += 1
        if page >= found["pages"]:
            break
        page += 1
    return out.getvalue(), written, total > written


def _counts(connection: sqlite3.Connection, column: str, where: str, args: list[Any]) -> dict[str, int]:
    return {str(row[0]): row[1] for row in connection.execute(f"SELECT {column}, COUNT(*) FROM case_index i {_FEEDBACK_JOIN} {where} GROUP BY 1", args)}


def analytics(connection: sqlite3.Connection, *, owner: str | None, scoped: bool, days: int = 30) -> dict[str, Any]:
    """Counts and series for the charts, from saved records. Replays are left out."""
    connection.row_factory = sqlite3.Row
    where, args = _where({}, owner=owner, scoped=scoped)
    since = (datetime.now(UTC) - timedelta(days=days - 1)).date().isoformat()
    per_day = {row[0]: row[1] for row in connection.execute(
        f"SELECT substr(i.created_at, 1, 10), COUNT(*) FROM case_index i {_FEEDBACK_JOIN} {where} AND i.created_at >= ? GROUP BY 1",
        [*args, since],
    )}
    start = datetime.fromisoformat(since)
    series = [{"date": (start + timedelta(days=offset)).date().isoformat(), "count": per_day.get((start + timedelta(days=offset)).date().isoformat(), 0)} for offset in range(days)]
    classification = _counts(connection, "i.classification", where, args)
    levels = _counts(connection, "i.risk_level", where, args)
    feedback = _counts(connection, f"COALESCE(f.status, '{FEEDBACK_NONE}')", where, args)
    total = sum(levels.values())
    out: dict[str, Any] = {
        "total": total,
        # Three classes (29 November 2026): older Inconclusive rows count as Suspicious, at Moderate.
        "classification": {name.value: classification.get(name.value, 0) + (classification.get("inconclusive", 0) if name is Classification.SUSPICIOUS else 0)
                           for name in Classification if name is not Classification.INCONCLUSIVE},
        "risk_level": {name.value: levels.get(name.value, 0) + (levels.get("inconclusive", 0) if name is RiskLevel.MODERATE else 0)
                       for name in RiskLevel if name is not RiskLevel.INCONCLUSIVE},
        "submission_type": _counts(connection, "i.submission_type", where, args),
        "feedback_status": feedback,
        "submissions_per_day": series,
        "feedback_submitted": total - feedback.get(FEEDBACK_NONE, 0),
        "feedback_awaiting_review": feedback.get("PENDING_REVIEW", 0) + feedback.get("UNDER_REVIEW", 0),
        "days": days,
    }
    if not scoped:
        out["category"] = _counts(connection, "i.category", where, args)
        out["language"] = _counts(connection, "i.language", where, args)
        out["model_version"] = _counts(connection, "i.model_version", where, args)
        buckets = _counts(connection, "CAST(MIN(i.risk_score, 0.999) * 10 AS INTEGER)", where + " AND i.risk_score IS NOT NULL", args)
        out["risk_score_histogram"] = [{"from": index / 10, "to": (index + 1) / 10, "count": buckets.get(str(index), 0)} for index in range(10)]
    return out
