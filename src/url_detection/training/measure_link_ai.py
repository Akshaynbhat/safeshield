"""Measure the AI reading of opened links (backend/api/app/link_ai.py) on labelled pages, before it may count for more.

    .venv312\\Scripts\\python -m src.url_detection.training.measure_link_ai --dry-run          # shows what would be sent
    .venv312\\Scripts\\python -m src.url_detection.training.measure_link_ai [--per-class 200]  # needs the API key

Pages: a seeded sample of the website HTML model's validation split (PhreshPhish, Jun - Sep 2025, domains and kits new to
training), half phishing and half genuine. Never the test split. Each page goes through what the app does with an opened
link: the page is read as text (backend/text/links.py), the address is scored by the URL models, and link_ai.read runs
with the same prompt and checks. Domain age and threat lists aren't looked up (offline), as in an app check that couldn't
reach them.

Needs CONTEXTUAL_AI_PROVIDER=openai and CONTEXTUAL_AI_API_KEY in the environment (.env, never committed). It sends each
page's title and a short masked excerpt of its text, and the checks' summary, to the configured model: these are public
dataset pages. Writes reports/url_pipeline/link_ai_measurement.json (no page text is written).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
from collections import Counter
from typing import Any

import pyarrow.compute as pc
import pyarrow.parquet as pq

from src.url_detection.data_processing.common import REPORTS, write_json

SEED = 20261129


def sample_ids(per_class: int) -> dict[str, str]:
    from src.html_detection.data.build import OUT

    table = pq.read_table(OUT / "pages.parquet", columns=["id", "label", "split", "source"])
    table = table.filter(pc.and_(pc.equal(table["split"], "validation"), pc.equal(table["source"], "phreshphish")))
    chosen: dict[str, str] = {}
    for label in ("phishing", "legitimate"):
        ids = [row for row, lab in zip(table["id"].to_pylist(), table["label"].to_pylist(), strict=True) if lab == label]
        ids.sort(key=lambda item: hashlib.blake2b(f"{SEED}:{item}".encode(), digest_size=8).digest())
        chosen.update({item: label for item in ids[:per_class]})
    return chosen


def pages(wanted: dict[str, str]):
    """(id, label, url, html) for the chosen pages, read from the downloaded PhreshPhish files."""
    from src.html_detection.data.build import PHRESH

    left = dict(wanted)
    for path in sorted(PHRESH.glob("train-*.parquet")):
        for batch in pq.ParquetFile(path).iter_batches(batch_size=500, columns=["sha256", "url", "html"]):
            for sha, url, html in zip(batch.column("sha256").to_pylist(), batch.column("url").to_pylist(), batch.column("html").to_pylist(), strict=True):
                if sha in left:
                    yield sha, left.pop(sha), url or "", html or ""
            if not left:
                return


def link_for(url: str, html: str):
    from backend.api.app.address import score_address
    from backend.api.app.models import LinkRedirects, ModuleStatus
    from backend.text.links import _page_record, _read_page, investigate_link
    from backend.text.safe_http import HttpResponse

    report = investigate_link(url, offline_reason="Measured offline: domain age and redirects weren't looked up.")
    response = HttpResponse(url, 200, {"content-type": "text/html; charset=utf-8"}, html[:1_000_000].encode("utf-8", "replace"))
    report.page = _page_record(response, _read_page(response), LinkRedirects(status=ModuleStatus.COMPLETE), url)
    score_address(report, url)
    return report


def main() -> None:
    from backend.api.app import link_ai
    from backend.api.app.link_ai import evidence
    from src.html_detection import inference as html_model

    parser = argparse.ArgumentParser()
    parser.add_argument("--per-class", type=int, default=200)
    parser.add_argument("--dry-run", action="store_true", help="print what would be sent for two pages; send nothing")
    parser.add_argument("--pause", type=float, default=1.5, help="seconds between calls, to stay inside free-tier limits")
    args = parser.parse_args()
    import sys

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # pages hold emoji the Windows console can't print
    wanted = sample_ids(2 if args.dry_run else args.per_class)
    if args.dry_run:
        for _, label, url, html in pages(wanted):
            trusted, page = evidence(link_for(url, html), url)
            print(f"--- {label}\nsummary: {json.dumps(trusted, ensure_ascii=False)[:1200]}\npage: {page[:600]}\n")
        return
    if not (os.getenv("CONTEXTUAL_AI_PROVIDER", "").strip() == "openai" and os.getenv("CONTEXTUAL_AI_API_KEY", "").strip()):
        raise SystemExit("Set CONTEXTUAL_AI_PROVIDER=openai and CONTEXTUAL_AI_API_KEY (in .env) first. Nothing was sent.")
    started = time.perf_counter()
    rows: list[dict[str, Any]] = []
    for index, (sha, label, url, html) in enumerate(pages(wanted), 1):
        report = link_for(url, html)
        reading = link_ai.read(report, url, outside_allowed=True)
        page_reading = html_model.classify(html, url)
        classifier = report.url_classifier
        rows.append({
            "id": sha, "label": label, "status": reading.status if reading else "not_run", "verdict": reading.verdict if reading else None,
            "confidence": reading.confidence if reading else None, "holds_low": bool(reading and reading.holds_low),
            "brand": reading.impersonated_brand if reading else None, "brand_verified": reading.brand_verified if reading else None,
            "set_aside": bool(reading and reading.note), "latency_ms": reading.latency_ms if reading else None,
            "url_model_high": bool(classifier and classifier.status == "complete" and classifier.level == "high"),
            "html_model_level": page_reading.level, "host_kind": report.host_kind,
        })
        if index % 25 == 0:
            print(f"{index} pages read", flush=True)
        time.sleep(args.pause)
    complete = [row for row in rows if row["status"] == "complete"]

    def rates(flag) -> dict[str, Any]:
        phish = [row for row in complete if row["label"] == "phishing"]
        legit = [row for row in complete if row["label"] == "legitimate"]
        tp, fp = sum(flag(row) for row in phish), sum(flag(row) for row in legit)
        return {"caught": tp, "of_phishing": len(phish), "recall": round(tp / max(1, len(phish)), 4), "false_alarms": fp, "of_genuine": len(legit),
                "false_positive_rate": round(fp / max(1, len(legit)), 4), "precision": round(tp / max(1, tp + fp), 4)}

    missed_by_models = [row for row in complete if row["label"] == "phishing" and not row["url_model_high"] and row["html_model_level"] == "none"]
    results = {
        "what": "link_ai.read on PhreshPhish validation pages (never the test split), as the app reads an opened link",
        "model": os.getenv("CONTEXTUAL_AI_MODEL", "") or "default (link_ai / contextual.DEFAULT_OPENAI_MODEL)",
        "pages": len(rows), "answered": len(complete), "status": dict(Counter(row["status"] for row in rows)),
        "verdicts": {label: dict(Counter(row["verdict"] for row in complete if row["label"] == label)) for label in ("phishing", "legitimate")},
        "holds_low (what the app uses)": rates(lambda row: row["holds_low"]),
        "verdict phishing only": rates(lambda row: row["verdict"] == "phishing"),
        "phishing missed by both URL and HTML models": {"pages": len(missed_by_models), "ai_holds_low": sum(row["holds_low"] for row in missed_by_models)},
        "claims set aside by the checks": sum(row["set_aside"] for row in complete),
        "median_latency_ms": sorted(row["latency_ms"] or 0 for row in complete)[len(complete) // 2] if complete else None,
        "seconds": round(time.perf_counter() - started),
        "rows": rows,
    }
    write_json(REPORTS / "link_ai_measurement.json", results)
    print(json.dumps({key: value for key, value in results.items() if key != "rows"}, indent=1))


if __name__ == "__main__":
    main()
