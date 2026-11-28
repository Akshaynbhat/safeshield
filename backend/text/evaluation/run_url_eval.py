"""Measure the link checks on an independent labelled URL set, offline, exactly as the API scores them.

    python -m backend.text.evaluation.run_url_eval [--write --label NAME]

Data: pirocheto/phishing-url test split (Hannousse & Yahiouche 2021, CC BY 4.0, pinned revision),
3,772 URLs, half phishing (PhishTank, OpenPhish) and half legitimate (Alexa, Yandex crawls).
It was built in 2020-21 by other people, so neither the rules nor the host model were tuned on it.

Mechanisms scored separately and as deployed:
  * address rules     - backend/text/analysis.py analyze_url score
  * offline link signs - lookalike brand, bait words and TLD signs from investigate_link, no requests
  * host model        - backend/text/link_model.py on the host name (flag line 0.8, as in the API)
  * URL model         - backend/text/url_model.py on the whole address (calibrated)
  * deployed          - the API's link risk component (backend/api/app/risk.py _link), without the URL
    model and with it, read through backend/api/app/address.py as the API does. The URL model's
    training excluded every registered domain in this dataset, and its regularisation, calibration and
    the line used in risk.py were chosen on the training source's validation split, never on this set.

Until 26 November 2026 this patched risk.popular_domain, which commit ba5af9a removed with the
popular-domain rule, and set the URL model's score by hand where the API now sets its risk by host
kind. So it couldn't run, and its "deployed" figures no longer described the API. The entries saved
before then are kept in the results file. ``--write`` adds a labelled run and changes nothing else.

Two small extra sets: indian_genuine_urls.txt (author-listed genuine URLs, false alarms only) and
link_examples.jsonl (hand-written by the rules' author, favours the rules).

Live checks (redirects, domain age, page content) and threat feeds are not run: the URLs are years
old, many are offline, and a feed listing would not test the detector.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from backend.api.app.address import mark_address, score_address
from backend.api.app.models import LinkAnalysis, ModuleResult
from backend.api.app.risk import LINK_MODEL_LINE, _link, load_weights
from backend.text.analysis import analyze_url
from backend.text.evaluation.run_scam_model_eval import _fetch, metrics
from backend.text.link_model import score_host
from backend.text.links import investigate_link
from backend.text.url_model import score_url

DATASET = ("pirocheto/phishing-url", "1375d450d4540205ac11781b807249c9509739cd")
HERE = Path(__file__).parent
RESULTS = HERE / "results" / "url_eval_independent.json"
LINES = (0.3, 0.6)


def load() -> tuple[list[tuple[str, int]], str]:
    import io

    import pyarrow.parquet as pq  # pyright: ignore[reportMissingImports]  # requirements-eval.txt

    data, digest = _fetch(*DATASET, "data/test.parquet")
    table = pq.read_table(io.BytesIO(data), columns=["url", "status"]).to_pylist()
    return [(row["url"], int(row["status"] == "phishing")) for row in table], digest


def deployed(url: str, weights, *, url_model: bool) -> tuple[float, ModuleResult, LinkAnalysis]:
    """The API's link component for one URL, offline: the calls main.py makes, with the URL model on or off."""
    url_result = analyze_url(url)
    analysis = investigate_link(url, offline_reason="Evaluation runs offline.")
    if url_model:
        score_address(analysis, url)
    else:
        mark_address(analysis, url)
        host = analysis.requested_host
        analysis.model_score = score_host(host) if host and not host.replace(".", "").isdigit() else None
    component = _link(analysis, url_result, weights)
    return component.score or 0.0, url_result, analysis


def flags(scores: list[float], labels: list[int]) -> dict:
    return {f"flag_at_{line}": metrics([s >= line for s in scores], labels, scores) for line in LINES}


def variants(urls: list[str], labels: list[int], weights) -> dict:
    return {
        "without_url_model": flags([deployed(u, weights, url_model=False)[0] for u in urls], labels),
        "with_url_model": flags([deployed(u, weights, url_model=True)[0] for u in urls], labels),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--label", help="the name this run is saved under, with --write")
    args = parser.parse_args()
    if args.write and not args.label:
        parser.error("--write needs --label, so that no earlier result is replaced")
    rows, digest = load()
    weights = load_weights()
    rows = [(url, label) for url, label in rows if urlsplit(url).hostname]
    urls = [url for url, _ in rows]
    labels = [label for _, label in rows]
    rule_scores, sign_flags, host_scores, url_scores = [], [], [], []
    for url in urls:
        _, url_result, analysis = deployed(url, weights, url_model=False)
        rule_scores.append(url_result.score or 0.0)
        sign_flags.append(bool(analysis.signs))
        host_scores.append(analysis.model_score if analysis.model_score is not None else 0.0)
        url_scores.append(score_url(url) or 0.0)

    genuine = [line.strip() for line in (HERE / "indian_genuine_urls.txt").read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
    examples = [json.loads(line) for line in (HERE / "link_examples.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]

    report: dict = {
        "evaluated_on": datetime.now(UTC).date().isoformat(),
        "dataset": {"id": DATASET[0], "revision": DATASET[1], "split": "test", "sha256": digest, "n": len(labels), "phishing": sum(labels)},
        "mechanisms": {
            "address_rules_at_0.3": metrics([s >= 0.3 for s in rule_scores], labels, rule_scores),
            "offline_link_signs_any": metrics(sign_flags, labels),
            f"host_model_at_{LINK_MODEL_LINE}": metrics([s >= LINK_MODEL_LINE for s in host_scores], labels, host_scores),
            "url_model_at_0.5": metrics([s >= 0.5 for s in url_scores], labels, url_scores, probabilities=True),
        },
        "deployed": variants(urls, labels, weights),
        "indian_genuine_urls": {"n": len(genuine), "note": "Author-listed genuine URLs; only false alarms can be measured.", **variants(genuine, [0] * len(genuine), weights)},
        "handwritten_link_examples": {
            "n": len(examples),
            "note": "Same author as the rules; favours the rules.",
            **variants([row["url"] for row in examples], [int(row["label"] != "ordinary") for row in examples], weights),
        },
        "caveats": [
            "Offline only: redirects, domain age, page content and threat feeds were not run, so the deployed figure is the address-only part of the link check.",
            "The host model's phishing training list (Phishing.Database) may share hosts with this set's PhishTank/OpenPhish URLs, which would flatter it.",
            "This set's legitimate URLs come mostly from popular sites, which the URL model reads with its own calibration (host kind 'popular').",
            "Half the set is phishing, far more than in real traffic, so precision here overstates real precision.",
            "URLs are from 2020-21; current phishing styles may differ.",
        ],
    }
    text = json.dumps(report, indent=2)
    print(text)
    if args.write:
        saved = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else {}
        saved.setdefault("runs", {})[args.label] = report
        RESULTS.write_text(json.dumps(saved, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
