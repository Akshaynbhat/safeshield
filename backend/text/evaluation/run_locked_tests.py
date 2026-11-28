"""Score the deployed detectors on sets kept out of every tuning decision. Prints totals, never items.

    python -m backend.text.evaluation.run_locked_tests --label before --write

Sets:
  * test_b         - 400 messages published by the base model's author (MIT, pinned commit), written by
                     another model. The author measured v1.0 and v1.1 of the base model on it, so it is less
                     independent for the base model than for this project's fine-tune. Rows T001 to T006 are
                     left out, because they were printed by accident on 2026-11-25.
  * openphish      - the public OpenPhish feed saved on 2026-11-25: live phishing links, so only recall can
                     be measured. The feed itself is not looked up, so this tests detection, not listing.
  * genuine_2      - 40 genuine Indian links, hand-written before scoring: false alarms only.
  * platform_cases - 30 hand-written links on shared platforms, with the behaviour expected of each.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from backend.api.app.address import score_address
from backend.api.app.risk import build_unified_risk
from backend.text.analysis import analyze_url
from backend.text.evaluation.run_scam_model_eval import metrics
from backend.text.links import investigate_link
from backend.text.paths import DATA_ROOT
from backend.text.scam_classifier import (
    FINETUNED_DIR,
    HuggingFaceScamClassifier,
    calibrate,
)
from backend.text.scam_score import scam_score
from backend.text.scams import find_signs

HERE = Path(__file__).parent
CACHE = DATA_ROOT / "datasets"
RESULTS = HERE / "results" / "locked_tests.json"
SEEN_TEST_B = {f"T{n:03d}" for n in range(1, 7)}


def _level(score: float) -> str:
    return "critical" if score >= 0.8 else "high" if score >= 0.6 else "moderate" if score >= 0.3 else "low"


def test_b(kind: str = "finetuned") -> dict:
    path = CACHE / "scam-shield-test-b" / "messages.csv"
    rows = [row for row in csv.DictReader(io.StringIO(path.read_text(encoding="utf-8-sig"))) if row["id"] not in SEEN_TEST_B]
    texts, labels = [row["text"] for row in rows], [int(row["label"] == "scam") for row in rows]
    raw = HuggingFaceScamClassifier(path=FINETUNED_DIR if kind == "finetuned" else None).raw_scores(texts)
    assessments = [find_signs(text).assessment for text in texts]
    fused = [scam_score(text, a, value, kind).value for text, a, value in zip(texts, assessments, raw, strict=True)]
    out: dict = {"model": kind}
    for name, scores in (("model", [calibrate(value) for value in raw]), ("deployed_score", fused)):
        out[name] = {
            "at_0.5": metrics([s >= 0.5 for s in scores], labels, scores, probabilities=True),
            "safe_by_level": dict(Counter(_level(s) for s, y in zip(scores, labels, strict=True) if not y)),
            "scam_by_level": dict(Counter(_level(s) for s, y in zip(scores, labels, strict=True) if y)),
        }
        for difficulty in ("easy", "hard"):
            pick = [i for i, row in enumerate(rows) if row["difficulty"] == difficulty]
            out[name][difficulty] = metrics([scores[i] >= 0.5 for i in pick], [labels[i] for i in pick])
    out["rules"] = metrics([a == "warning_signs_found" for a in assessments], labels)
    return out


def link_level(url: str) -> str:
    url_result = analyze_url(url)
    analysis = investigate_link(url, offline_reason="Offline test.")
    score_address(analysis, url)
    unified = build_unified_risk(
        text=None, url=url_result, claims=None, claim_analysis=None, scam_analysis=None, link_analysis=analysis
    )
    return unified.level.value


def links() -> dict:
    feed = [line.strip() for line in (CACHE / "openphish" / "feed-2026-11-25.txt").read_text(encoding="utf-8").splitlines() if line.strip()]
    genuine = [line.strip() for line in (HERE / "indian_genuine_urls_2.txt").read_text(encoding="utf-8").splitlines() if line.strip() and line[0] != "#"]
    cases = [json.loads(line) for line in (HERE / "url_platform_cases.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    by_expect: dict[str, Counter] = {}
    for case in cases:
        if "url" in case:
            by_expect.setdefault(case["expect"], Counter())[link_level(case["url"])] += 1
    return {
        "openphish": {"n": len(feed), "levels": dict(Counter(link_level(url) for url in feed))},
        "genuine_2": {"n": len(genuine), "levels": dict(Counter(link_level(url) for url in genuine))},
        "platform_cases": {name: dict(counts) for name, counts in by_expect.items()},
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", required=True)
    parser.add_argument("--only", choices=("messages", "links"))
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    entry: dict = {"run_at": datetime.now(UTC).isoformat(timespec="seconds")}
    if args.only != "links":
        entry["test_b"] = test_b()
        entry["test_b_base_fallback"] = test_b("base")
    if args.only != "messages":
        entry["links"] = links()
    if args.write:
        saved = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else {}
        saved[args.label] = {**saved.get(args.label, {}), **entry}
        RESULTS.write_text(json.dumps(saved, indent=2) + "\n", encoding="utf-8")
    for which, name in (("test_b", "model"), ("test_b", "deployed_score"), ("test_b_base_fallback", "deployed_score")):
        if which in entry:
            part = entry[which][name]
            kept = ("recall", "false_positive_rate", "precision", "f1", "pr_auc", "brier", "ece")
            print(which, name, {key: part["at_0.5"][key] for key in kept}, "safe", part["safe_by_level"], "scam", part["scam_by_level"])
            print("  hard: FPR", part["hard"]["false_positive_rate"], "recall", part["hard"]["recall"])
    if "test_b" in entry:
        print("rules", {key: entry["test_b"]["rules"][key] for key in ("recall", "false_positive_rate")})
    if "links" in entry:
        print(json.dumps(entry["links"]))


if __name__ == "__main__":
    main()
