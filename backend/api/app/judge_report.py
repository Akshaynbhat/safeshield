"""The investigation report, as sections both the dashboard and the PDF draw, so they can't disagree.

Everything here is read from what the checks stored. A value that wasn't recorded says so, and the
score arithmetic is recomputed from the stored components and compared with the stored result.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid5

from backend.api.app import risk
from backend.api.app.models import AnalysisResponse, ModuleStatus

NOT_RECORDED = "Not recorded"
_MAX_ROWS = 60
_NOT_RUN_WORDS = ("not requested", "not allowed", "not submitted", "stays offline")


def _link(text: Any, url: str | None) -> dict[str, str] | str:
    value = str(text) if text not in (None, "") else NOT_RECORDED
    try:
        safe = bool(url) and urlsplit(url).scheme in {"http", "https"}
    except ValueError:
        safe = False
    return {"text": value, "url": url} if safe and url else value


def _value(value: Any) -> str:
    if value is None or value == "" or value == [] or value == {}:
        return NOT_RECORDED
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return str(value)


def _stamp(value: Any) -> str:
    """Give the time in UTC and in this server's local zone, naming each."""
    if not value:
        return NOT_RECORDED
    try:
        moment = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
    except ValueError:
        return str(value)
    if moment.tzinfo is None:
        return f"{moment.isoformat()} (time zone not recorded)"
    local = moment.astimezone()
    return f"{moment.astimezone(UTC).isoformat(timespec='seconds')} | {local.strftime('%d %b %Y, %H:%M:%S %Z')}"


def _kv(rows: list[tuple[str, Any]], copy: tuple[str, ...] = ()) -> dict[str, Any]:
    return {
        "type": "kv",
        "rows": [
            {"label": label, "value": value if isinstance(value, dict) else _value(value), "copy": label in copy}
            for label, value in rows
        ],
    }


def _table(columns: list[str], rows: list[list[Any]], empty: str) -> dict[str, Any]:
    if not rows:
        return {"type": "text", "text": empty}
    return {"type": "table", "columns": columns, "rows": [[c if isinstance(c, dict) else _value(c) for c in row] for row in rows[:_MAX_ROWS]], "omitted": max(0, len(rows) - _MAX_ROWS)}


def _text(text: str) -> dict[str, str]:
    return {"type": "text", "text": text}


def _items(items: list[str], empty: str = "Nothing recorded.") -> dict[str, Any]:
    return {"type": "list", "items": items} if items else _text(empty)


def _section(number: int, title: str, blocks: list[dict[str, Any]]) -> dict[str, Any]:
    return {"id": f"s{number}", "title": f"{number}. {title}", "blocks": blocks}


class _Register:
    """Number each observation, so a claim can point at what supports it."""

    def __init__(self) -> None:
        self.rows: list[list[Any]] = []

    def add(self, module: str, observation: str, source: Any, when: Any, method: str, result: str, strength: Any = None, limits: str = "") -> str:
        evidence_id = f"E{len(self.rows) + 1}"
        self.rows.append([evidence_id, module, observation, source, _stamp(when) if when else "No time applies", method, result, strength if strength is not None else "Not measured", limits or "See section 11"])
        return evidence_id


def _status(name: str, module: Any, case: AnalysisResponse) -> tuple[str, str]:
    if module is None:
        return "Not run", "This case was saved before this check existed."
    reason = (module.limitations or [""])[0]
    if module.status is ModuleStatus.NOT_APPLICABLE:
        return "Not applicable", reason
    if module.status is ModuleStatus.UNAVAILABLE:
        return ("Not run" if any(word in reason.casefold() for word in _NOT_RUN_WORDS) else "Unavailable"), reason
    if name == "url" and case.link_analysis and case.link_analysis.live_failed:
        return "Partial", "Some live link checks could not finish."
    return "Complete", "It ran."


def _score_blocks(case: AnalysisResponse) -> tuple[list[dict[str, Any]], list[str]]:
    unified = case.unified_risk
    missing: list[str] = []
    if unified is None:
        return [_text("This case has no component breakdown, as it was saved before unified scoring or is a demonstration case. Its level can't be reconstructed here.")], ["Component breakdown for this case"]
    counted = [item for item in unified.components if item.counted]
    # The rule in risk._combine since 25 November 2026. Until 26 November this report recomputed the older one, which added
    # every component, so it called many stored scores "unexplained".
    contributions = [item.weight * (item.score or 0.0) for item in counted]
    rows = [
        [item.label, f"{item.score:.4f}" if item.score is not None else "None", item.weight, f"{value:.4f}", "yes" if value >= risk._WEAK else "no", _value(item.results_file)]
        for item, value in zip(counted, contributions, strict=True)
    ]
    recomputed = risk._combine(contributions)
    blocks: list[dict[str, Any]] = [
        _text(
            f"Formula: score = 1 - product of (1 - weight x component score), over the counted components at {risk._WEAK} or above. If none is, "
            f"the highest of them. Unless one reaches {risk._CRITICAL_FLOOR} or two reach {risk._HIGH_FLOOR}, the score stays below {risk._CRITICAL_FLOOR}. "
            "It's _combine in backend/api/app/risk.py. Scores are uncalibrated triage signals, not probabilities."
        ),
        _table(["Counted component", "Component score", "Weight", "Weight x score", "Combined", "Results file"], rows, "No component was counted."),
    ]
    stored = unified.score
    if rows:
        arithmetic = f"Arithmetic: {recomputed:.3f} by the formula above. Stored score: {stored if stored is not None else NOT_RECORDED}."
        if stored is not None and abs(stored - recomputed) > 0.001:
            arithmetic += " These differ, and the difference is unexplained."
            missing.append("Reason the stored score differs from the formula")
        blocks.append(_text(arithmetic))
    levels = ", ".join(f"{level.value} from {floor}" for floor, level in risk._THRESHOLDS)
    blocks.append(_text(f"Level thresholds: {levels}, otherwise low. A low score reads inconclusive when an unscored check needs review or nothing measured reached a result."))
    blocks.append(_table(
        ["Not scored", "Status", "Why", "Evidence raised"],
        [[item.label, item.status.value, item.note or NOT_RECORDED, len(item.evidence)] for item in unified.components if not item.counted],
        "Every component was counted.",
    ))
    blocks.append(_kv([("Trust score", unified.trust_score), ("How it was worked out", unified.trust_note)]))
    return blocks, missing


def _scam_score_lines(case: AnalysisResponse) -> list[dict[str, Any]]:
    """The scam score as the dashboard shows it, with what moved it and what it means."""
    scam = case.scam_analysis
    if scam is None or scam.scam_score is None:
        return []
    moved = "; ".join(f"{item.label} ({item.effect:+.2f})" for item in scam.factors)
    lines = [_text(f"Scam risk score: {scam.scam_score * 100:.1f} out of 100. {scam.score_meaning or ''}")]
    if moved:
        lines.append(_text(f"What moved it, in log-odds: {moved}."))
    if scam.influences:
        parts = "; ".join(f"{item.alone * 100:.0f} for {item.quote!r}" for item in scam.influences)
        lines.append(_text(f"Each part as the model scores it alone, out of 100: {parts}."))
    return lines


def build_sections(case: AnalysisResponse, submission: dict[str, Any] | None) -> dict[str, Any]:
    register = _Register()
    missing: list[str] = []
    unified = case.unified_risk
    synthetic = case.is_replay
    mode = "Synthetic demonstration or offline replay, not live evidence" if synthetic else "Live analysis"
    generated = datetime.now(UTC)

    # Evidence first, so the summary can cite it.
    claims = []
    for item in case.scam_analysis.signs if case.scam_analysis else []:
        claims.append(register.add("Scam rules", item.why, "Fixed rule", case.created_at, "Phrase rule", f"{item.strength} sign, found: {item.quote}", limits="A sign isn't proof of a scam."))
    link = case.link_analysis
    for item in link.signs if link else []:
        claims.append(register.add("Link", item.why, link.requested_host if link else None, case.created_at, "Link rules, feeds and live checks", f"{item.strength} sign", limits="A sign isn't proof."))
    if link and link.model_score is not None:
        claims.append(register.add("Link", "Link model scored the host name", "backend/text/link_model.npz", case.created_at, "Logistic regression on host text", f"{link.model_score:.3f}", limits="Reads the host name only."))
    for claim in case.claims:
        if claim.verdict and claim.verdict.value != "unverified":
            claims.append(register.add("Claims", claim.text[:160], "Public sources compared by model", case.created_at, "Source search and comparison model", claim.verdict.value, limits="A signal, not proof."))

    report_id = str(uuid5(NAMESPACE_URL, f"trustfeed-report:{case.case_id}"))
    overview = _section(1, "Case overview", [_kv([
        ("Case ID", case.case_id), ("Report ID", report_id), ("Risk level", case.overall_risk.value), ("Trust score", unified.trust_score if unified else None),
        ("Mode", mode), ("Report generated", _stamp(generated)),
    ], copy=("Case ID", "Report ID"))] + ([_text(f"SYNTHETIC OR REPLAY DATA: {case.replay_label or 'This case is a demonstration.'}")] if synthetic else []))
    cited = ", ".join(claims[:8]) or "no evidence item"
    summary = _section(2, "Executive summary", [_text(case.summary), _text(f"Supporting evidence: {cited}. See section 6.")])

    if submission is None:
        missing.append("Submission details, as this case was saved before they were recorded")
    sub = submission or {}
    submission_section = _section(3, "Submission details", [
        _kv([
            ("Submitted at", _stamp(sub.get("submitted_at"))), ("Analysis started", _stamp(sub.get("started_at"))), ("Analysis completed", _stamp(sub.get("completed_at"))),
            ("Input types", ", ".join(sub.get("inputs") or [])), ("Outside search allowed", sub.get("search_web")),
        ]),
        _text("These times are when this system received and analyzed the content. They aren't when the content was created."),
    ])

    score_blocks, score_missing = _score_blocks(case)
    missing += score_missing
    score_section = _section(4, "Score calculation and component breakdown", score_blocks)

    link_rows = []
    if link:
        for label, part in (("Lookalike", link.lookalike), ("Redirects", link.redirects), ("Domain age", link.domain), ("Page", link.page), ("Official site", link.official), ("Threat feeds", link.threat_lists)):
            link_rows.append([label, part.status.value, getattr(part, "reason", None) or "Ran"])
    text_section = _section(5, "Text and URL checks", [
        _table(["Statement", "Kind", "Verdict", "Why", "Sources"], [[c.text, c.kind, c.verdict.value if c.verdict else "unverified", c.rationale, len(c.sources)] for c in case.claims], "No text was submitted."),
        _table(["Source", "Claim", "Stance", "Date", "Why"], [[_link(s.title, s.url), c.text[:80], s.stance, f"{s.date} ({s.date_kind})" if s.date else None, s.explanation] for c in case.claims for s in c.sources], "No source was compared with a claim."),
        _text(f"Scam assessment: {case.scam_analysis.assessment}." if case.scam_analysis else "Scam rules didn't run, as no text was submitted."),
        *_scam_score_lines(case),
        _table(["Link check", "Status", "Note"], link_rows, "No link was submitted."),
        _kv([("Requested host", link.requested_host), ("Final host", link.redirects.final_host), ("Domain registered", link.domain.registered_on), ("Domain age in days", link.domain.age_days), ("Page title", link.page.title), ("Host model score", link.model_score), ("URL model score, which isn't a probability", link.url_model_score), ("Kind of host", link.host_kind), ("Address can't be judged", link.address_unjudgeable), ("Threat feeds read", ", ".join(link.threat_lists.sources)), ("Hosts in feeds", link.threat_lists.entries), ("On a feed", link.threat_lists.listed)]) if link else _text("No link details."),
    ])

    register_section = _section(6, "Evidence register", [_table(["ID", "Module", "Observation", "Source", "Time", "Method", "Result", "Strength", "Limits"], register.rows, "No evidence item was recorded.")])

    status_rows = []
    for name, component_name in (("text", "scam"), ("url", "link")):
        state, why = _status(name, case.modules.get(name), case)
        component = next((c for c in (unified.components if unified else []) if c.name == component_name), None)
        status_rows.append([name, state, why, "Scored" if component and component.counted else "Not scored"])
    for name, value in (("claims", case.claim_analysis), ("scam", case.scam_analysis)):
        status_rows.append([name, "Complete" if value else "Not applicable", "It ran." if value else "No text was submitted.", "Scored" if name == "scam" and value else "Not scored"])
    limits_section = _section(7, "Limitations and uncertainty", [
        _table(["Module", "Status", "Why", "Effect on the score"], status_rows, ""),
        _items(list(dict.fromkeys([*case.uncertainties, *(line for m in case.modules.values() for line in m.limitations)]))[:30]),
    ])

    conclusion = _section(8, "Conclusion and recommended actions", [
        _kv([("What was observed", f"{len(register.rows)} evidence items, listed in section 6."), ("What this suggests", f"This content reads {case.overall_risk.value} as a triage signal.")]),
        _text("What can't be concluded: this doesn't show who sent the content or anyone's intent. A high level isn't proof. A low level isn't proof of safety."),
        _text("Needs a person: the sender, the context, and any decision to act on this."),
        _items(case.recommended_actions, "No action was recorded."),
    ])

    missing_list = list(dict.fromkeys(missing))
    audit = _section(9, "Technical audit information", [
        _kv([("Report ID", report_id), ("Case saved", _stamp(case.created_at)), ("Report generated", _stamp(generated)), ("Evidence items", len(register.rows))]),
        _text("Missing from the backend, so not shown in this report:"),
        _items(missing_list, "Nothing is known to be missing."),
    ])
    return {
        "report_id": report_id,
        "generated_at": generated.isoformat(timespec="seconds"),
        "synthetic": synthetic,
        "missing_data": missing_list,
        "sections": [overview, summary, submission_section, score_section, text_section, register_section, limits_section, conclusion, audit],
    }


def _cell(cell: Any, styles: Any, style: str = "BodyText") -> Any:
    from xml.sax.saxutils import escape

    from reportlab.platypus import Paragraph

    if isinstance(cell, dict):
        return Paragraph(f'<a href="{escape(cell["url"], {chr(34): "&quot;"})}" color="#1a56b0">{escape(cell["text"])}</a>', styles[style])
    return Paragraph(escape(str(cell)), styles[style])


def render_report_pdf(report: dict[str, Any]) -> bytes:
    """Draw the same sections as the dashboard, with page numbers and clickable links."""
    from io import BytesIO
    from xml.sax.saxutils import escape

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle("Cell", parent=styles["BodyText"], fontSize=7.5, leading=9.5, wordWrap="CJK"))
    styles.add(ParagraphStyle("HeadCell", parent=styles["Cell"], fontName="Helvetica-Bold", textColor=colors.white))
    page = landscape(A4)
    width = page[0] - 30 * mm
    story: list[Any] = [Paragraph("TrustFeed investigation report", styles["Title"]), Paragraph("A triage signal for human review, not a factual verdict.", styles["BodyText"]), Spacer(1, 6)]
    for section in report["sections"]:
        story.append(Paragraph(escape(section["title"]), styles["Heading2"]))
        for block in section["blocks"]:
            if block["type"] == "text":
                story.append(Paragraph(escape(block["text"]), styles["BodyText"]))
            elif block["type"] == "list":
                story += [Paragraph("- " + escape(item), styles["BodyText"]) for item in block["items"]]
            elif block["type"] == "kv":
                rows = [[_cell(row["label"], styles, "Cell"), _cell(row["value"], styles, "Cell")] for row in block["rows"]]
                table = Table(rows, colWidths=[width * 0.27, width * 0.73])
                table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("BACKGROUND", (0, 0), (0, -1), colors.whitesmoke)]))
                story.append(table)
            elif block["type"] == "table":
                columns = len(block["columns"])
                rows = [[_cell(c, styles, "HeadCell") for c in block["columns"]]] + [[_cell(c, styles, "Cell") for c in row] for row in block["rows"]]
                table = Table(rows, colWidths=[width / columns] * columns, repeatRows=1)
                table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#27306b")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
                story.append(table)
                if block.get("omitted"):
                    story.append(Paragraph(f"{block['omitted']} more rows are left out here.", styles["BodyText"]))
            story.append(Spacer(1, 5))

    def footer(canvas: Any, document: Any) -> None:
        canvas.setFont("Helvetica", 7.5)
        canvas.drawString(15 * mm, 8 * mm, f"Report {report['report_id']} | Generated {report['generated_at']}" + (" | SYNTHETIC OR REPLAY DATA" if report["synthetic"] else ""))
        canvas.drawRightString(page[0] - 15 * mm, 8 * mm, f"Page {document.page}")

    buffer = BytesIO()
    SimpleDocTemplate(buffer, pagesize=page, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=12 * mm, bottomMargin=14 * mm, title="TrustFeed investigation report").build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()
