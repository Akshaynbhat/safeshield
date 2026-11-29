"""Gather real links for training and testing the URL model. Addresses only: no page is ever opened.

    python -m backend.text.collect_url_data

Sources, cached in local_data/datasets/urls_real and never committed:
  * PhreshPhish (CC BY 4.0): the url, label, brand and date columns. The pages (190 GB) aren't downloaded
  * Common Crawl, November 2026 index: genuine pages, sampled at random index blocks. Pages whose address
    has a login, account or payment word are all kept, and .in is sampled separately
  * Phishing.Database (MIT) active links, PhishTank verified links and the OpenPhish feed: phishing

Common Crawl pages aren't checked one by one. A link whose host is on a phishing list is dropped, but a
few hacked or unlisted phishing pages will remain among them, so false alarms are slightly overstated.

Shared platforms (host_kind user_content) and short links are left out of training. The phishing feeds hold
about 150,000 of them and the genuine sources under 2,000, so a model would only learn that every
platform page is phishing.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import random
import re
import time
import urllib.request
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from backend.text.domains import registered_domain
from backend.text.host_kind import host_kind
from backend.text.paths import DATA_ROOT
from backend.text.url_model import normalize

CACHE = DATA_ROOT / "datasets" / "urls_real"
TABLE = CACHE / "urls.parquet"
MANIFEST = CACHE / "manifest.json"
PHRESH = ("phreshphish/phreshphish", "main")
CRAWL = "https://data.commoncrawl.org/cc-index/collections/CC-MAIN-2026-47/indexes/"
FEEDS = {
    "phishing_database.txt": "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt",
    "phishtank.csv.gz": "https://data.phishtank.com/data/online-valid.csv.gz",
    "openphish.txt": "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
}
SEED = 20261125
IN_BLOCKS, OTHER_BLOCKS = 900, 1500
PAGES_PER_BLOCK = 12
DATABASE_ROWS = 120_000
MAX_URL = 400
ACTION = re.compile(
    r"log-?in|sign-?in|logon|log_in|sign_in|netbanking|net-banking|ebanking|payment|paybill|pay-bill|/pay\b|checkout|my-?account|/account"
    r"|verify|verification|kyc|customer-?portal|register|password|otp|/auth|secure",
    re.IGNORECASE,
)


def _get(url: str, headers: dict[str, str] | None = None, tries: int = 4) -> bytes:
    for attempt in range(tries):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "research-sampler", **(headers or {})})
            with urllib.request.urlopen(request, timeout=120) as reply:
                return reply.read()
        except OSError:
            if attempt == tries - 1:
                raise
            time.sleep(2 * (attempt + 1))
    raise OSError(url)


def _feed(name: str) -> Path:
    path = CACHE / name
    if not path.exists():
        path.write_bytes(_get(FEEDS[name]))
    return path


def _phresh() -> list[tuple[str, int, str, str]]:
    import pyarrow as pa  # pyright: ignore[reportMissingImports]  # requirements-eval.txt
    import pyarrow.parquet as pq  # pyright: ignore[reportMissingImports]  # requirements-eval.txt

    path = CACHE / "phresh.parquet"
    if not path.exists():
        from huggingface_hub import HfFileSystem  # pyright: ignore[reportMissingImports]

        fs = HfFileSystem(token=False)
        # ls gives dicts by default. The stubs also allow plain names.
        names = [item["name"] if isinstance(item, dict) else item for item in fs.ls(f"datasets/{PHRESH[0]}@{PHRESH[1]}/data")]

        def read(name: str):
            with fs.open(name, block_size=2**18) as handle:
                table = pq.ParquetFile(handle, pre_buffer=False).read(columns=["url", "label", "target", "date"])
            return table.append_column("split", pa.array(["test" if "test-" in name else "train"] * len(table)))

        with ThreadPoolExecutor(6) as pool:
            pq.write_table(pa.concat_tables(list(pool.map(read, names)), promote_options="default"), path)
    rows = pq.read_table(path).to_pydict()
    return [
        (url, int(label == "phish"), f"phresh_{split}", str(date))
        for url, label, split, date in zip(rows["url"], rows["label"], rows["split"], rows["date"], strict=True)
    ]


def _crawl() -> list[tuple[str, int, str, str]]:
    path = CACHE / "commoncrawl_sample.tsv"
    if not path.exists():
        rng = random.Random(SEED)
        inside, outside = [], []
        for line in _get(CRAWL + "cluster.idx").decode("utf-8", "replace").splitlines():
            part = line.split("\t")
            if len(part) >= 4:
                (inside if part[0].startswith("in,") else outside).append((part[1], int(part[2]), int(part[3])))
        jobs = [("in", block) for block in rng.sample(inside, IN_BLOCKS)] + [("any", block) for block in rng.sample(outside, OTHER_BLOCKS)]

        def block(job):
            region, (name, offset, length) = job
            try:
                raw = _get(CRAWL + name, {"Range": f"bytes={offset}-{offset + length - 1}"})
            except OSError:
                return []
            action, other = [], []
            for line in zlib.decompressobj(31).decompress(raw).decode("utf-8", "replace").splitlines():
                try:
                    row = json.loads(line[line.index("{") :])
                except ValueError:
                    continue
                url = row.get("url", "")
                if row.get("status") == "200" and "html" in (row.get("mime-detected") or row.get("mime") or "") and len(url) <= 300:
                    (action if ACTION.search(url.split("://", 1)[-1]) else other).append(url)
            return [(region, 1, url) for url in action] + [(region, 0, url) for url in random.Random(offset).sample(other, min(PAGES_PER_BLOCK, len(other)))]

        with ThreadPoolExecutor(8) as pool, path.open("w", encoding="utf-8", newline="\n") as out:
            for rows in pool.map(block, jobs):
                out.writelines(f"{region}\t{flag}\t{url}\n" for region, flag, url in rows)
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        region, flag, url = line.split("\t", 2)
        rows.append((url, 0, f"cc_{region}_{'login' if flag == '1' else 'page'}", "2026-11"))
    return rows


def _phishing_feeds() -> list[tuple[str, int, str, str]]:
    csv.field_size_limit(10**8)
    with gzip.open(_feed("phishtank.csv.gz"), "rt", encoding="utf-8", errors="replace") as handle:
        rows = [(row["url"], 1, "phishtank", row["submission_time"][:10]) for row in csv.DictReader(handle)]
    rows += [(line.strip(), 1, "openphish", "2026-11-25") for line in _feed("openphish.txt").read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
    listed = [line.strip() for line in _feed("phishing_database.txt").read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
    indian = [url for url in listed if ".in/" in url.casefold() or url.casefold().rstrip("/").endswith(".in")]
    return rows + [(url, 1, "pdb", "") for url in random.Random(4).sample(listed, min(DATABASE_ROWS, len(listed))) + indian]


def main() -> None:
    argparse.ArgumentParser(description=__doc__).parse_args()
    import pyarrow as pa  # pyright: ignore[reportMissingImports]  # requirements-eval.txt
    import pyarrow.parquet as pq  # pyright: ignore[reportMissingImports]  # requirements-eval.txt

    CACHE.mkdir(parents=True, exist_ok=True)
    phishing = _phishing_feeds()
    listed_hosts = {normalize(url)[0] for url, *_ in phishing}
    seen: set[tuple[str, str]] = set()
    columns: dict[str, list] = {name: [] for name in ("url", "label", "source", "date", "host", "domain", "kind", "bucket")}
    dropped = 0
    for url, label, source, date in [*_phresh(), *_crawl(), *phishing]:
        host, rest = normalize(url)
        if not host or len(url) > MAX_URL or (host, rest) in seen:
            continue
        kind = host_kind(url).kind
        if source.startswith("cc_") and host in listed_hosts and kind == "ordinary":
            dropped += 1
            continue
        seen.add((host, rest))
        domain = registered_domain(host, private=True)
        row = (url, label, source, date, host, domain, kind, zlib.crc32(domain.encode()) % 10)
        for name, value in zip(columns, row, strict=True):
            columns[name].append(value)
    pq.write_table(pa.table(columns), TABLE)
    counts = Counter(f"{source}|{kind}|{label}" for source, kind, label in zip(columns["source"], columns["kind"], columns["label"], strict=True))
    MANIFEST.write_text(
        json.dumps({"built": datetime.now(UTC).date().isoformat(), "rows": len(columns["url"]), "crawl_rows_on_a_phishing_list_dropped": dropped, "counts": dict(sorted(counts.items()))}, indent=2)
        + "\n",
        encoding="utf-8",
    )
    print(len(columns["url"]), "links, dropped", dropped, "crawled pages whose host is on a phishing list")


if __name__ == "__main__":
    main()
