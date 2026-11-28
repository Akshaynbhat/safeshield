"""End-to-end check of the email and website HTML models through a running local API, with saved evidence.

    .venv312\\Scripts\\python -m src.html_detection.training.e2e_api --api http://127.0.0.1:8011

This process loads both saved models itself (checksums verified) and scores each invented sample; the same sample is then
sent to POST /api/cases/analyze. Checks: the API reports the same model version and score; the reading is shown but never
counted in the unified risk; a flag holds the result above Low. Requests and responses go to reports/content_models/e2e/.
Samples are invented on reserved .example names; the server should run offline (OFFLINE_MODE=1).
"""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request
from datetime import UTC, datetime
from typing import Any

from src.email_detection import inference as email_inference
from src.html_detection import inference as html_inference
from src.url_detection.data_processing.common import ROOT, write_json

OUT = ROOT / "reports" / "content_models" / "e2e"
PHISH_EMAIL = """From: "Account Security" <alerts@secure-verify-login.example>
Reply-To: support@collect-desk.example
To: you@mail.example
Subject: Your account has been suspended - verify within 24 hours

Dear Customer,

We detected unusual activity on your account and it has been temporarily suspended. To restore access you must verify
your account details within 24 hours, or your account will be permanently closed.

Click here to verify your identity: http://secure-verify-login.example/account/verify

Account Security Team"""
PLAIN_EMAIL = """From: Priya <priya@team.example>
To: arjun@team.example
Subject: Re: notes from Tuesday's meeting
Date: Tue, 25 Nov 2026 10:12:00 +0530

Hi Arjun, thanks for sending the notes. I've added two points about the budget and the venue for next month's workshop.
Can we go over them on Thursday afternoon? Regards, Priya"""
PHISH_PAGE = """<!doctype html><html><head><title>Sign in to your account</title></head><body>
<div class="login-box"><h2>Verify your identity</h2><p>Your account has been limited. Sign in to restore access.</p>
<form action="https://collector.example/next.php" method="post"><input type="email" name="login_email" placeholder="Email">
<input type="password" name="pass" placeholder="Password"><input type="hidden" name="t" value="1"><button>Continue</button></form>
<a href="#">Forgot password?</a><a href="#">Help</a></div></body></html>"""
PLAIN_PAGE = """<!doctype html><html><head><title>Town library - opening hours</title><meta name="description" content="Opening hours and events"></head>
<body><header><a href="/">Home</a><a href="/events">Events</a><a href="/catalogue">Catalogue</a></header>
<h1>Opening hours</h1><p>The library opens at nine on weekdays and ten on Saturdays. Children's story time is on Wednesday mornings.</p>
<p>Membership is free for residents. Bring proof of address to the front desk.</p>
<footer><a href="/privacy">Privacy</a><a href="/terms">Terms</a><p>© Town Library</p></footer></body></html>"""


def post(api: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    request = urllib.request.Request(f"{api}/api/cases/analyze", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"{}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", default="http://127.0.0.1:8011")
    args = parser.parse_args()
    if not args.api.startswith(("http://127.0.0.1", "http://localhost")):
        raise SystemExit("Run this against a local server only.")
    email_model, reason = email_inference.classifier()
    html_model, reason2 = html_inference.classifier()
    if email_model is None or html_model is None:
        raise SystemExit(reason or reason2)
    OUT.mkdir(parents=True, exist_ok=True)
    cases = [
        ("email_phishing_via_email_field", {"email": PHISH_EMAIL}, "email", PHISH_EMAIL, None, True),
        ("email_genuine_via_email_field", {"email": PLAIN_EMAIL}, "email", PLAIN_EMAIL, None, False),
        ("email_phishing_pasted_as_text", {"text": PHISH_EMAIL}, "email", PHISH_EMAIL, None, True),
        ("page_phishing_with_address", {"html": PHISH_PAGE, "url": "https://secure-account-check.example/signin"}, "page", PHISH_PAGE,
         "https://secure-account-check.example/signin", True),
        ("page_phishing_without_address", {"html": PHISH_PAGE}, "page", PHISH_PAGE, None, True),
        ("page_genuine_with_address", {"html": PLAIN_PAGE, "url": "https://library.example/hours"}, "page", PLAIN_PAGE, "https://library.example/hours", False),
    ]
    rows, failures = [], []
    for name, body, kind, content, url, expect_flag in cases:
        local = email_model.score(email_inference.parse_bytes(content)) if kind == "email" else html_model.score(content, url)
        status, response = post(args.api, body)
        write_json(OUT / f"{name}.json", {"request": {"method": "POST", "path": "/api/cases/analyze", "body": body}, "response_status": status, "response": response})
        reading = response.get(f"{kind}_analysis") or {}
        component = next((c for c in (response.get("unified_risk") or {}).get("components", []) if c["name"] == f"{kind}_model"), {})
        flagged = reading.get("level") in ("high", "moderate")
        checks = {
            "http_200": status == 200,
            "model_ran": reading.get("status") == "complete",
            "same_version_as_fresh_load": reading.get("model_version") == (email_model.version if kind == "email" else html_model.version),
            "same_score_as_fresh_load": local.risk_score is not None and abs((reading.get("risk_score") or -1) - local.risk_score) < 1e-4,
            "flag_as_expected": flagged == expect_flag,
            "shown_not_counted": component.get("counted") is False and component.get("weight") == 0,
            "flag_holds_above_low": (not flagged) or response.get("overall_risk") != "low",
        }
        failures += [f"{name}: {check}" for check, ok in checks.items() if not ok]
        rows.append({"case": name, "level": reading.get("level"), "api_score": reading.get("risk_score"), "local_score": local.risk_score,
                     "overall_risk": response.get("overall_risk"), "indicators": reading.get("indicators"), "checks": checks})
        print(f"{'ok ' if all(checks.values()) else 'BAD'} {name:34} level={reading.get('level')} score={reading.get('risk_score')} overall={response.get('overall_risk')}", flush=True)
    write_json(OUT / "summary.json", {"at": datetime.now(UTC).isoformat(timespec="seconds"), "api": args.api, "email_model": email_model.version,
                                      "html_model": html_model.version, "cases": rows, "failures": failures, "passed": not failures})
    if failures:
        raise SystemExit("Failed: " + "; ".join(failures))
    print("all end-to-end checks passed")


if __name__ == "__main__":
    main()
