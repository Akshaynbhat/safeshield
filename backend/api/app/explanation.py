"""Builds the case explanation and the countermeasures from what the modules really found."""

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from backend.api.app.models import (
    AnalysisResponse,
    ExplanationCheck,
    ExplanationResponse,
    MissingCheck,
    ModuleResult,
    ModuleStatus,
    RiskComponent,
    RiskLevel,
)
from backend.api.app.risk import language_evidence
from backend.api.app.scam_records import RESULTS_BY_BASIS
from backend.text.links import link_checks
from backend.text.scam_score import BASE, FINETUNED, POINTS

_NOT_PROOF = "A score is a signal for review, not proof."
# The phrase list is shown and never scored. The link rules count toward the link checks from 0.30, up to Moderate.
_RULE_LABELS = {"text": "Language rules (shown, not scored)", "url": "Link rules"}
_ROOT = Path(__file__).resolve().parents[3]
# Below this a scored component adds nothing to the level (risk._combine).
_COUNTS_FROM = 0.3


def _module(case: AnalysisResponse, name: str) -> ModuleResult:
    """Read a module, as a case saved before that module existed won't have it."""
    return case.modules.get(name) or ModuleResult(
        status=ModuleStatus.NOT_APPLICABLE, limitations=["This case was saved before this check existed."]
    )


def _rule_check(name: str, module: ModuleResult) -> ExplanationCheck:
    # The text module also carries the scam signs, which the scam check below explains.
    evidence = language_evidence(module) if name == "text" else module.evidence
    found = len(evidence)
    if name == "text":
        result = f"{found} phrase(s) matched. Shown, but not scored, as the phrase list hasn't been measured on labelled data."
    elif module.score is not None:
        result = f"{found} pattern(s) matched, {module.score:.2f} points. From 0.30 they count toward the link checks, up to Moderate by themselves."
    else:
        result = "No score."
    return ExplanationCheck(
        check_id=f"{name}.rules",
        module=name,
        label=_RULE_LABELS[name],
        status=module.status.value,
        result=result,
        reasoning="; ".join(evidence) if found else "None of the fixed patterns matched.",
        limitations=[*module.limitations, _NOT_PROOF],
    )


@lru_cache(maxsize=4)
def _results(path: str) -> dict[str, Any]:
    try:
        return json.loads((_ROOT / path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _scam_benchmark(basis: str | None) -> dict[str, Any] | None:
    """What the results file says about this way of scoring, in a sentence. None when the file can't be read."""
    basis = basis or POINTS
    path = RESULTS_BY_BASIS.get(basis)
    data = _results(path) if path else {}
    try:
        if basis == FINETUNED:
            run = data["final_after"]
            moderate, high = run["moderate_or_above"]["confusion"], run["high_or_above"]["confusion"]
            scams, genuine = moderate["scam_flagged"] + moderate["scam_missed"], high["genuine_flagged"] + high["genuine_passed"]
            summary = (
                f"Measured through the whole app on {run['n']:,} real Indian messages kept out of training and tuning: {moderate['scam_flagged']} of "
                f"{scams} scams read Moderate or above, and {high['genuine_flagged']} of {genuine:,} genuine messages read High or above. "
                "One AI annotator labelled them, and the scam reports date from 2017 to 2023."
            )
        elif basis == BASE:
            parts = data["after_base_fallback"]["model_alone"]["by_category"]
            summary = (
                f"On the same real Indian messages, the public fallback model alone scored {parts['service']['high_or_above'] * 100:.0f}% of genuine service "
                f"messages and {parts['promo']['high_or_above'] * 100:.0f}% of adverts High or above, so here it counts as Moderate at most."
            )
        else:
            summary = (
                f"Rules alone were measured only on {data['examples']} hand-written examples by the rules' own author, "
                "so those figures are likely too high for real messages."
            )
    except (KeyError, TypeError):
        return None
    return {"results_file": path, "summary": summary}


def _scam_check(case: AnalysisResponse, component: RiskComponent | None) -> ExplanationCheck | None:
    """The check that scores a message: the model and the rules, as the risk level used them."""
    scam = case.scam_analysis
    if scam is None:
        return None
    source = {FINETUNED: "the fine-tuned model and the rules", BASE: "the public fallback model and the rules"}.get(scam.score_basis or POINTS, "the rules alone")
    result = f"Scored {scam.scam_score * 100:.1f} out of 100, from {source}." if scam.scam_score is not None else "No score."
    if component is not None and not component.counted:
        result += " Not counted toward the level."
    elif component is not None and component.score is not None and abs(component.score - (scam.scam_score or 0.0)) >= 0.0005:
        result += f" It counts as {component.score * 100:.1f} toward the level, for the reason below."
    reasoning = [component.note] if component is not None and component.note else []
    reasoning += list(component.evidence) if component is not None else [f"{item.why} Found: {item.quote!r}" for item in scam.signs]
    return ExplanationCheck(
        check_id="text.scam",
        module="text",
        label="Scam message checks",
        status=ModuleStatus.COMPLETE.value,
        result=result,
        reasoning=reasoning or ["No warning sign was found, and the model's score is shown above."],
        benchmark=_scam_benchmark(scam.score_basis),
        limitations=[*scam.limitations, _NOT_PROOF],
    )


def _component(case: AnalysisResponse, name: str) -> RiskComponent | None:
    return next((item for item in case.unified_risk.components if item.name == name), None) if case.unified_risk else None


def _counted(case: AnalysisResponse) -> list[RiskComponent]:
    return [item for item in case.unified_risk.components if item.counted and item.score is not None] if case.unified_risk else []


def _submitted(case: AnalysisResponse) -> list[str]:
    """Name the kinds of content received, without repeating the content."""
    kinds = {"text": "Text", "url": "A link"}
    submitted = [label for name, label in kinds.items() if _module(case, name).status is not ModuleStatus.NOT_APPLICABLE]
    return submitted or ["No content was submitted. This is a demonstration case."]


def _supports(case: AnalysisResponse) -> list[str]:
    """List what raises concern. Each item is a signal for review, not proof."""
    lines = [
        f"{item.label} counted {item.weight * (item.score or 0.0) * 100:.1f} out of 100 toward the level."
        for item in _counted(case)
        if item.weight * (item.score or 0.0) >= _COUNTS_FROM
    ]
    lines += [*_module(case, "text").evidence, *_module(case, "url").evidence]
    return lines


def _refutes(case: AnalysisResponse) -> list[str]:
    """List checks that found nothing."""
    if case.unified_risk is not None:
        # The checks that set the level, not the phrase list: a scam it misses can still be Critical.
        return [
            f"{item.label} found nothing that raises the level ({(item.score or 0.0) * 100:.1f} out of 100), which does not show the content is genuine."
            for item in _counted(case)
            if item.weight * (item.score or 0.0) < _COUNTS_FROM
        ]
    lines = []
    for name in ("text", "url"):
        module = _module(case, name)
        if module.status is ModuleStatus.COMPLETE and not module.evidence:
            lines.append(f"{_RULE_LABELS[name]} matched nothing, which does not show the content is genuine.")
    return lines


def _missing(case: AnalysisResponse, checks: list[ExplanationCheck]) -> list[MissingCheck]:
    covered = {check.module for check in checks}
    missing = []
    for name, module in case.modules.items():
        if name not in covered:
            reason = module.limitations[0] if module.limitations else f"This check is {module.status.value}."
            missing.append(MissingCheck(module=name, status=module.status.value, reason=reason))
    return missing


def build_explanation(case: AnalysisResponse) -> ExplanationResponse:
    """Merge every check that ran. Anything not run is listed as missing, never filled in."""
    scam = _scam_check(case, _component(case, "scam"))
    checks = [scam] if scam else []
    checks += [
        _rule_check(name, _module(case, name))
        for name in ("text", "url")
        if _module(case, name).status is ModuleStatus.COMPLETE
    ]
    if case.link_analysis:
        checks += [ExplanationCheck.model_validate(check) for check in link_checks(case.link_analysis)]
    return ExplanationResponse(
        case_id=case.case_id,
        what_was_submitted=_submitted(case),
        what_was_detected=[case.summary],
        supports=_supports(case),
        refutes=_refutes(case),
        uncertainties=case.uncertainties,
        checks=checks,
        missing_checks=_missing(case, checks),
    )


def build_countermeasures(case: AnalysisResponse) -> list[str]:
    """Choose next steps from what this case actually shows."""
    actions: list[str] = []
    text_evidence = " ".join(_module(case, "text").evidence)
    if "scam-pattern" in text_evidence:
        actions.append("Do not send money, passwords or one-time codes. Warn people who received this message.")
    if "health claim" in text_evidence:
        actions.append("Do not follow this health advice. Check it with a qualified doctor or a public health authority.")
    if "Urgency" in text_evidence or "conspiracy" in text_evidence:
        actions.append("Pause before forwarding. Pressure to share quickly is a common manipulation pattern.")
    url = _module(case, "url")
    if url.score and url.score >= 0.3:
        actions.append("Do not open this link or enter any details. Report it to the platform or a cybercrime authority.")
    if case.claims:
        actions.append("Check each listed claim with a trusted source. None has been verified by this tool.")
    if case.overall_risk in (RiskLevel.HIGH, RiskLevel.CRITICAL):
        actions.append("Prepare a short public correction once a person has confirmed the findings.")
    return actions or ["No specific signal was found. Check the content with a trusted source before relying on it."]
