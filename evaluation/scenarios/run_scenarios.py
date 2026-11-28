"""Run the regression scenarios through the whole app, with whatever message model this machine has.

    .venv312\\Scripts\\python -m evaluation.scenarios.run_scenarios [--write]

Uses a throwaway case database and no network: the threat feed for S6 is a stand-in that lists one .example address.
The messages are invented (cases.json), so this shows behaviour on eight cases and measures nothing.
"""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).parent
ORDER = {"low": 0, "inconclusive": 0, "moderate": 1, "high": 2, "critical": 3}


def meets(expect: str, level: str) -> bool:
    rank = ORDER[level]
    return {
        "not_high": rank < 2,
        "at_least_moderate": rank >= 1,
        "at_least_high": rank >= 2,
        "critical": level == "critical",
        "inconclusive": level == "inconclusive",
    }[expect]


def run() -> dict:
    os.environ["CASE_STORE_PATH"] = str(Path(tempfile.mkdtemp(prefix="scenarios-")) / "cases.db")
    os.environ.setdefault("RATE_LIMITS", "off")
    os.environ["TEXT_SCAM_CLASSIFIER_WARMUP"] = "off"
    from fastapi.testclient import TestClient

    from backend.api.app import main, review
    from backend.text import scam_classifier
    from backend.text.links import ThreatFeeds
    from backend.text.safe_http import HttpResponse

    # Read as a reviewer would, since nothing here is reviewed.
    review.evaluation_run()
    cases = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))["cases"]
    client = TestClient(main.app)
    real_investigate, real_feeds = main.investigate_link, main.DEFAULT_FEEDS
    rows = []
    for case in cases:
        if case.get("listed_url"):
            feed = HttpResponse(url="", status=200, body=f"{case['listed_url']}\n".encode())
            main.DEFAULT_FEEDS = ThreatFeeds({"StandIn": "https://feed.example/"})
            main.investigate_link = lambda url, feed=feed, **kw: real_investigate(url, request=lambda *_a, **_k: feed, **kw)
            os.environ["LINK_THREAT_FEEDS"] = "on"
        else:
            main.DEFAULT_FEEDS, main.investigate_link = real_feeds, real_investigate
            os.environ["LINK_THREAT_FEEDS"] = "off"
        body = client.post("/api/cases/analyze", json={"text": case["text"]}).json()
        scam, context = body.get("scam_analysis") or {}, body.get("contextual_analysis") or {}
        level = body["overall_risk"]
        rows.append({
            "id": case["id"],
            "expect": case["expect"],
            "level": level,
            "meets": meets(case["expect"], level),
            "score": (body.get("unified_risk") or {}).get("score"),
            "scam_score": scam.get("scam_score"),
            "score_basis": scam.get("score_basis"),
            "rules": [item["sign"] for item in scam.get("signs", [])],
            "contextual_intent": context.get("intent"),
            "contextual_suspicious": [item["kind"] for item in context.get("suspicious_indicators", [])],
            "contextual_legitimate": [item["kind"] for item in context.get("legitimate_indicators", [])],
            "injection_suspected": context.get("injection_suspected"),
        })
    return {
        "run_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "model": scam_classifier.active_model_label(),
        "threat_feeds": "stand-in for S6 only; off otherwise",
        "met": sum(row["meets"] for row in rows),
        "of": len(rows),
        "cases": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="save to evaluation/scenarios/results.json")
    args = parser.parse_args()
    result = run()
    for row in result["cases"]:
        print(f"{'ok  ' if row['meets'] else 'MISS'} {row['id']:<38} {row['level']:<12} expect {row['expect']:<18} basis {row['score_basis']}")
    print(f"{result['met']} of {result['of']} as expected. Model: {result['model']}")
    if args.write:
        (HERE / "results.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
