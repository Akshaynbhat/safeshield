"""Phase 13: check the deployed path end to end against a running API, and keep the evidence.

    .venv312\\Scripts\\python -m src.url_detection.training.e2e_api --api http://127.0.0.1:8011

This process loads the saved model from disk on its own (weights checked by SHA-256), scores each address, then sends the
same address to POST /api/cases/analyze on a separately running server. It checks that the server reports the same
model version and score, that its fusion follows the app's host rules, and that the link component in the unified risk
carries it. Requests and responses are written to reports/url_pipeline/e2e/. Run the server offline (OFFLINE_MODE=1,
LINK_THREAT_FEEDS=off) so no link is opened. Addresses are invented on reserved names, or public home and sign-in pages.
"""

from __future__ import annotations

import argparse
import json
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from typing import Any

from src.url_detection.data_processing.common import REPORTS, write_json
from src.url_detection.inference import classifier

OUT = REPORTS / "e2e"
# (address, what the app should do with the classifier's verdict)
CASES: list[tuple[str, str]] = [
    ("http://paypal.com.secure-login.verify-account.example/webscr?cmd=_login", "counted"),
    ("http://192.0.2.15/sbi/netbanking/login.php", "counted"),
    ("https://secure-kyc-update-sbi.example/aadhaar/verify", "counted"),
    ("https://xn--pypal-4ve.example/signin", "counted"),
    ("https://docs.example/guide/getting-started", "either"),
    ("https://www.paypal.com/signin", "not_counted_popular"),
    ("https://pytorch.github.io/vision/stable/index.html", "not_counted_platform"),
    ("https://bit.ly/3xYzAbC", "not_counted_short_link"),
]


def post(api: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    request = urllib.request.Request(f"{api}/api/cases/analyze", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"{}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", default="http://127.0.0.1:8011")
    args = parser.parse_args()
    if not args.api.startswith(("http://127.0.0.1", "http://localhost")):
        raise SystemExit("Run this against a local server only.")
    started = time.perf_counter()
    model, reason = classifier()
    if model is None:
        raise SystemExit(reason)
    OUT.mkdir(parents=True, exist_ok=True)
    rows, failures = [], []
    for index, (url, expect) in enumerate(CASES, 1):
        local = model.score(url)
        status, body = post(args.api, {"url": url})
        write_json(OUT / f"case_{index:02d}.json", {"request": {"method": "POST", "path": "/api/cases/analyze", "body": {"url": url}},
                                                    "response_status": status, "response": body})
        verdict = (body.get("link_analysis") or {}).get("url_classifier") or {}
        link = next((item for item in (body.get("unified_risk") or {}).get("components", []) if item["name"] == "link"), {})
        checks = {
            "http_200": status == 200,
            "classifier_ran": verdict.get("status") == "complete",
            "same_model_version": verdict.get("model_version") == model.version,
            "same_score_as_fresh_process": local.risk_score is not None and verdict.get("risk_score") is not None and abs(verdict["risk_score"] - local.risk_score) < 1e-6,
            "same_level": verdict.get("level") == local.level,
            "has_evidence": bool(verdict.get("evidence")),
            "fusion_as_expected": {"counted": verdict.get("counted") is True and 0.3 <= (verdict.get("link_risk") or 0) <= 0.79,
                                   "either": True,
                                   "not_counted_popular": verdict.get("counted") is False and "popular" in (verdict.get("note") or ""),
                                   "not_counted_platform": verdict.get("counted") is False,
                                   "not_counted_short_link": verdict.get("counted") is False and "short link" in (verdict.get("note") or "")}[expect],
            "link_component_carries_it": (not verdict.get("counted")) or ((link.get("score") or 0) >= (verdict.get("link_risk") or 0)
                                                                         and any("dedicated URL model" in line for line in link.get("evidence", []))),
            # Since 29 November 2026 an address may read Critical only when a strong address rule and a URL model agree.
            "critical_only_when_a_rule_and_a_model_agree": body.get("overall_risk") != "critical" or any("agree" in line for line in link.get("evidence", [])),
        }
        row = {"case": index, "url": url, "expect": expect, "local_score": local.risk_score, "local_level": local.level,
               "api_score": verdict.get("risk_score"), "api_level": verdict.get("level"), "counted": verdict.get("counted"),
               "link_risk": verdict.get("link_risk"), "note": verdict.get("note"), "link_component_score": link.get("score"),
               "overall_risk": body.get("overall_risk"), "classification": body.get("classification"), "checks": checks}
        rows.append(row)
        failures += [f"case {index} {name}" for name, ok in checks.items() if not ok]
        print(f"{index:2} {'ok ' if all(checks.values()) else 'BAD'} {expect:24} local {local.risk_score} api {verdict.get('risk_score')} counted={verdict.get('counted')} link={link.get('score')} overall={body.get('overall_risk')}", flush=True)
    status, body = post(args.api, {"url": "not a url at all"})
    write_json(OUT / "case_invalid_url.json", {"request": {"method": "POST", "path": "/api/cases/analyze", "body": {"url": "not a url at all"}},
                                               "response_status": status, "response": body})
    rejected = status == 422
    if not rejected:
        failures.append("plain text accepted as a URL")
    print("plain text rejected with 422:", rejected, flush=True)
    write_json(OUT / "summary.json", {"at": datetime.now(UTC).isoformat(timespec="seconds"), "api": args.api, "model_version": model.version,
                                      "weights_sha256_checked_at_load": True, "cases": rows, "plain_text_rejected": rejected,
                                      "failures": failures, "passed": not failures, "seconds": round(time.perf_counter() - started, 1)})
    if failures:
        raise SystemExit("Failed: " + "; ".join(failures))
    print("all end-to-end checks passed", flush=True)


if __name__ == "__main__":
    main()
