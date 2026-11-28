"""Phase 10, continued: choose how the new classifier joins the app's link scoring, and its Moderate line, on validation only.

    .venv312\\Scripts\\python -m src.url_detection.training.select_fusion [--write]

Each validation URL is read exactly as the app reads it: its kind of host (host_kind), the existing URL model through
address.read_address, and the new classifier's calibrated score. Variants differ in what the new model may do on popular
and vetted domains, and in where its Moderate line sits. --write records the chosen lines in the model's metadata.json
(weights are not touched).
"""

from __future__ import annotations

import argparse
import json
import time
from typing import Any

import numpy as np

from src.url_detection.data_processing.common import REPORTS, write_json
from src.url_detection.fusion import HIGH_FLOOR, MODEL_CAP, MODERATE_FLOOR, MODERATE_TOP
from src.url_detection.inference import classifier, default_folder
from src.url_detection.training import metrics
from src.url_detection.training.benchmark import hard_negative_mask, tranco_top
from src.url_detection.training.data import load

POPULAR_POLICIES = ("capped_at_moderate_unless_legacy_agrees", "legacy_decides", "legacy_decides_popular_and_platforms")
MODERATE_FPRS = (0.04, 0.02, 0.015)
# What the app must not exceed, from its current behaviour on the same URLs.
LIMITS = {"high_fpr": 0.01, "moderate_fpr": 0.025, "hard_negative_high_fpr": 0.01,
          # No kind of host with at least 500 genuine URLs may see its Moderate-or-above false-positive rate rise by more
          # than this over the app today. Added after the first selection averaged away 18% on shared platforms. Relative,
          # because the existing model already flags 17% of genuine shared-platform pages Moderate (pre-existing).
          # 2 points: the per-kind check is there to catch a small group hidden by the average; the bulk (ordinary domains)
          # is where the gain is, and the overall limits above already bound it.
          "per_host_kind_moderate_fpr_increase": 0.02}
# The app's own tests require that a page on a shared platform is not flagged for being there
# (backend/api/tests/test_url_model.py), which only this policy keeps.
CONTRACT_POLICIES = {"legacy_decides_popular_and_platforms"}


def app_view(urls: list[str]) -> list[dict[str, Any]]:
    from backend.api.app.address import read_address
    from backend.text.host_kind import POPULAR, USER_CONTENT, VETTED

    model, reason = classifier()
    if model is None:
        raise SystemExit(reason)
    out = []
    for url in urls:
        address = read_address(url)
        verdict = model.score(url)
        out.append({"legacy": address.risk, "unjudgeable": address.unjudgeable, "shared": address.kind.kind == USER_CONTENT,
                    "popular": address.kind.kind in (POPULAR, VETTED), "kind": address.kind.kind,
                    "p": verdict.risk_score if verdict.status == "complete" else None})
    return out


def risks(views: list[dict[str, Any]], lines: dict[str, float], policy: str) -> np.ndarray:
    out = np.zeros(len(views), dtype=np.float32)
    for row, view in enumerate(views):
        legacy, p = view["legacy"], view["p"]
        new = 0.0
        if p is not None and not view["unjudgeable"]:
            high = lines["popular_high"] if view["popular"] else lines["high"]
            moderate = lines["popular_moderate"] if view["popular"] else lines["moderate"]
            if p >= high and not view["shared"]:
                new = min(MODEL_CAP, max(HIGH_FLOOR, p))
            elif p >= moderate:
                new = min(MODERATE_TOP, max(MODERATE_FLOOR, p))
        if policy == "legacy_decides_popular_and_platforms" and (view["popular"] or view["shared"]):
            new = 0.0
        elif view["popular"]:
            if policy == "legacy_decides":
                new = 0.0
            elif new >= HIGH_FLOOR and legacy < MODERATE_FLOOR:
                new = MODERATE_TOP
        out[row] = max(legacy, new)
    return out


def rates(risk: np.ndarray, labels: np.ndarray, line: float, mask: np.ndarray | None = None) -> dict[str, Any]:
    use = mask if mask is not None else np.ones_like(labels, dtype=bool)
    flagged = risk >= line
    malicious, benign = use & (labels == 1), use & (labels == 0)
    return {"recall": round(float(flagged[malicious].mean()), 4) if malicious.any() else None,
            "false_positive_rate": round(float(flagged[benign].mean()), 5) if benign.any() else None,
            "malicious": int(malicious.sum()), "benign": int(benign.sum())}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    started = time.perf_counter()
    valid = load("validation")
    labels = np.array(valid["label"], dtype=np.int8)
    views = app_view(valid["url"])
    hard = hard_negative_mask(valid, tranco_top(10_000))
    kinds = np.array([view["kind"] for view in views])
    probabilities = np.array([view["p"] if view["p"] is not None else 0.0 for view in views], dtype=np.float64)
    popular = np.array([view["popular"] for view in views])
    model, _ = classifier()
    assert model is not None
    trained = model.thresholds
    results: dict[str, Any] = {"validation_urls": int(labels.size), "hard_negatives": int(hard.sum()), "limits": LIMITS,
                               "host_kinds": {kind: int((kinds == kind).sum()) for kind in sorted(set(kinds.tolist()))}, "variants": {}}
    legacy = np.array([view["legacy"] for view in views], dtype=np.float32)
    results["current_app"] = {"high": rates(legacy, labels, HIGH_FLOOR), "moderate_or_above": rates(legacy, labels, MODERATE_FLOOR),
                              "hard_negatives_high": rates(legacy, labels, HIGH_FLOOR, hard), "hard_negatives_moderate": rates(legacy, labels, MODERATE_FLOOR, hard)}
    results["current_app"]["by_host_kind"] = {kind: {"high": rates(legacy, labels, HIGH_FLOOR, kinds == kind), "moderate_or_above": rates(legacy, labels, MODERATE_FLOOR, kinds == kind)}
                                              for kind in sorted(set(kinds.tolist()))}
    print(f"{'current app':58} {results['current_app']['high']} {results['current_app']['moderate_or_above']}", flush=True)
    best = None
    for target in MODERATE_FPRS:
        lines = dict(trained)
        lines["moderate"] = metrics.threshold_for_fpr(probabilities, labels, target)
        lines["popular_moderate"] = max(lines["moderate"], metrics.threshold_for_fpr(probabilities[popular], labels[popular], target))
        for policy in POPULAR_POLICIES:
            risk = risks(views, lines, policy)
            row = {"moderate_line_fpr_target": target, "popular_policy": policy, "lines": {k: round(float(v), 6) for k, v in lines.items() if isinstance(v, float)},
                   "high": rates(risk, labels, HIGH_FLOOR), "moderate_or_above": rates(risk, labels, MODERATE_FLOOR),
                   "hard_negatives_high": rates(risk, labels, HIGH_FLOOR, hard), "hard_negatives_moderate": rates(risk, labels, MODERATE_FLOOR, hard),
                   "by_host_kind": {kind: {"high": rates(risk, labels, HIGH_FLOOR, kinds == kind), "moderate_or_above": rates(risk, labels, MODERATE_FLOOR, kinds == kind)}
                                    for kind in sorted(set(kinds.tolist()))}}
            name = f"moderate@{target:g}|{policy}"
            worst_kind = max(((item["moderate_or_above"]["false_positive_rate"] or 0.0)
                              - (results["current_app"]["by_host_kind"][kind]["moderate_or_above"]["false_positive_rate"] or 0.0))
                             for kind, item in row["by_host_kind"].items() if item["moderate_or_above"]["benign"] >= 500)
            row["worst_host_kind_moderate_fpr_increase"] = round(worst_kind, 5)
            row["within_limits"] = (row["high"]["false_positive_rate"] <= LIMITS["high_fpr"] and row["moderate_or_above"]["false_positive_rate"] <= LIMITS["moderate_fpr"]
                                    and row["hard_negatives_high"]["false_positive_rate"] <= LIMITS["hard_negative_high_fpr"]
                                    and worst_kind <= LIMITS["per_host_kind_moderate_fpr_increase"] and policy in CONTRACT_POLICIES)
            results["variants"][name] = row
            print(f"{name:58} High {row['high']['recall']}/{row['high']['false_positive_rate']}  Mod+ {row['moderate_or_above']['recall']}/{row['moderate_or_above']['false_positive_rate']}"
                  f"  hard-neg High {row['hard_negatives_high']['false_positive_rate']} Mod+ {row['hard_negatives_moderate']['false_positive_rate']}  worst kind Mod+ rise {worst_kind:+.4f}  ok={row['within_limits']}", flush=True)
            key = (row["within_limits"], row["moderate_or_above"]["recall"], row["high"]["recall"])
            if best is None or key > best[0]:
                best = (key, name, row)
    assert best is not None
    if not best[0][0]:
        write_json(REPORTS / "fusion_selection.json", results | {"chosen": None})
        raise SystemExit("No variant is within the limits; nothing chosen and nothing written.")
    results["chosen"] = best[1]
    results["seconds"] = round(time.perf_counter() - started)
    write_json(REPORTS / "fusion_selection.json", results)
    print("chosen:", best[1], flush=True)
    if args.write:
        path = default_folder() / "metadata.json"
        metadata = json.loads(path.read_text(encoding="utf-8"))
        chosen = best[2]
        metadata["thresholds"].update({"moderate": chosen["lines"]["moderate"], "popular_moderate": chosen["lines"]["popular_moderate"],
                                       "moderate_rule": f"at most {chosen['moderate_line_fpr_target']:.1%} of validation benign URLs reach it"})
        metadata["app_fusion"] = {"popular_policy": chosen["popular_policy"], "chosen_on": "validation", "selection": "reports/url_pipeline/fusion_selection.json"}
        path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
        print("metadata updated:", path, flush=True)


if __name__ == "__main__":
    main()
