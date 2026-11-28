"""How the app reads addresses, on real links from domains kept out of training and tuning (buckets 7 to 9).

    python -m backend.text.evaluation.run_url_real_eval --label before --write

Scores each link as the app does (read_address), by address alone: threat lists, redirects, page checks and
domain age take no part, so the phishing figures are lower than the app's when those run. Prints totals only.

  * genuine: Common Crawl pages of November 2026 and PhreshPhish benign pages of late 2025, split by what the
    address looks like, plus each site's front page
  * phishing: PhreshPhish (late 2025), PhishTank since June 2026, Phishing.Database, and the OpenPhish feed of
    25 November 2026, which was never trained on
  * outside: pirocheto/phishing-url and Mitake, two collections this model was never trained on, without the domains
    that are in its own data. Genuine links there are mostly front pages and articles, with few login pages
"""

from __future__ import annotations

import argparse
import json
import random
import time
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

from backend.api.app.address import read_address
from backend.text.collect_url_data import TABLE
from backend.text.host_kind import ORDINARY, POPULAR, USER_CONTENT, VETTED

RESULTS = Path(__file__).parent / "results" / "url_real_eval.json"
LOCKED = (7, 8, 9)
PER_GROUP = 4000
HIGH, MODERATE = 0.6, 0.3


def path_type(url: str) -> str:
    from backend.text.train_url_model import path_type as kind

    return kind(url)


def groups(buckets: tuple[int, ...] = LOCKED) -> dict[str, list[str]]:
    import pyarrow.parquet as pq  # pyright: ignore[reportMissingImports]  # requirements-eval.txt

    rows = pq.read_table(TABLE).to_pydict()
    out: dict[str, list[str]] = defaultdict(list)
    fronts: set[str] = set()
    order = list(range(len(rows["url"])))
    random.Random(5).shuffle(order)
    per_domain: dict[tuple[str, int], int] = defaultdict(int)
    for i in order:
        url, label, source, host, kind = rows["url"][i], rows["label"][i], rows["source"][i], rows["host"][i], rows["kind"][i]
        if rows["bucket"][i] not in buckets:
            continue
        # One busy site must not decide a figure.
        per_domain[rows["domain"][i], label] += 1
        if per_domain[rows["domain"][i], label] > 3:
            continue
        place = {ORDINARY: "ordinary", POPULAR: "popular", VETTED: "vetted", USER_CONTENT: "platform"}.get(kind)
        if place is None:
            continue
        indian = host.endswith(".in")
        if label == 0:
            out[f"genuine/{place}/{path_type(url)}"].append(url)
            if indian:
                out[f"genuine .in/{place}/{path_type(url)}"].append(url)
            if host not in fronts and place in ("ordinary", "popular"):
                fronts.add(host)
                out[f"genuine/{place}/root"].append(f"https://{host}/")
        else:
            name = source if source != "phishtank" else ("phishtank since June 2026" if rows["date"][i] >= "2026-06" else "phishtank older")
            out[f"phishing/{place}/{name}"].append(url)
            if indian:
                out[f"phishing .in/{place}"].append(url)
            if place == "ordinary":
                out[f"phishing/ordinary/by path: {path_type(url)}"].append(url)
    return out


def outside() -> dict[str, list[str]]:
    import csv
    import io

    import pyarrow.parquet as pq  # pyright: ignore[reportMissingImports]  # requirements-eval.txt

    from backend.text.domains import registered_domain
    from backend.text.evaluation.run_scam_model_eval import _fetch
    from backend.text.host_kind import host_kind
    from backend.text.url_model import normalize

    known = set(pq.read_table(TABLE, columns=["domain"]).to_pydict()["domain"])
    rows: list[tuple[str, str, bool]] = []
    for split in ("train", "test"):
        table = pq.read_table(io.BytesIO(_fetch("pirocheto/phishing-url", "1375d450d4540205ac11781b807249c9509739cd", f"data/{split}.parquet")[0]), columns=["url", "status"]).to_pydict()
        rows += [("pirocheto", url, status == "phishing") for url, status in zip(table["url"], table["status"], strict=True)]
    data, _ = _fetch("Mitake/PhishingURLsANDBenignURLs", "1f939bad78f95b470c5d058dfb23c7fce35275b7", "PhishBenignDataset.csv")
    mitake = list(csv.DictReader(io.StringIO(data.decode("utf-8", "replace"))))
    rows += [("mitake", row["url"], row["label"].strip().casefold() in ("1", "phish", "phishing")) for row in random.Random(1).sample(mitake, 40_000)]
    out: dict[str, list[str]] = defaultdict(list)
    for source, url, bad in rows:
        host, _ = normalize(url)
        if host and registered_domain(host, private=True) not in known and host_kind(url).kind == ORDINARY:
            out[f"outside {source}/{'phishing' if bad else 'genuine'}/{path_type(url)}"].append(url)
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    entry: dict = {"run_at": datetime.now(UTC).isoformat(timespec="seconds"), "buckets": list(LOCKED), "groups": {}}
    started, scored = time.perf_counter(), 0
    for name, urls in sorted((groups() | outside()).items()):
        sample = random.Random(9).sample(urls, min(PER_GROUP, len(urls)))
        if len(sample) < 25:
            continue
        read = [read_address(url) for url in sample]
        scored += len(sample)
        risk = np.array([item.risk for item in read])
        entry["groups"][name] = {
            "n": len(sample),
            "high": round(float((risk >= HIGH).mean()), 4),
            "moderate_or_above": round(float((risk >= MODERATE).mean()), 4),
            "cannot_be_judged": round(float(np.mean([item.unjudgeable for item in read])), 4),
        }
        print(f"{name:52s}", entry["groups"][name])
    entry["milliseconds_per_link"] = round(1000 * (time.perf_counter() - started) / max(1, scored), 3)
    if args.write:
        saved = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else {}
        saved[args.label] = entry
        RESULTS.write_text(json.dumps(saved, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
