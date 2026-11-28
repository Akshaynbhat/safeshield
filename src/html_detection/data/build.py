"""Website HTML data: read the downloaded PhreshPhish files and the local extra sources, extract features, group and split.

    .venv312\\Scripts\\python -m src.html_detection.data.build [--workers 8]

Pages are read as text with src/html_detection/dom.py; nothing is opened, rendered or run.

Sources:
- PhreshPhish (CC-BY-4.0), 5 train files (Jul 2024 - Sep 2025) and 3 test files (Sep - Dec 2025), downloaded on 29 Nov 2026.
  Labels phish / benign as published; target brand, date and language kept.
- ealvaradob webs.json (15,756 labelled pages, no address): a cross-dataset check only.
- The phish discovery database's unencrypted phishing pages and Phishpedia's 181 brand homepages (genuine): hard
  positives and hard negatives for evaluation only. Phishpedia's own data.zip is password-protected and was not opened.

Leakage control for PhreshPhish:
- exact duplicate HTML is merged; one page with two labels is excluded;
- groups join the same registered domain and near-duplicate pages (SimHash candidates confirmed by 5-word shingle Jaccard
  >= 0.8 on the visible text and title), so a domain or a phishing kit never spans train and validation;
- validation is the groups first seen in the train files' latest months (from 2025-06-01): new domains and kits;
- the test files are the independent test. A test page whose group joins a train or validation page is kept but marked
  ``seen_group``, and headline figures use unseen pages only.
- 15% of pages (by hash) are featurised as if their address were unknown, so the model handles both cases.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import tarfile
import time
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from src.email_detection.data.build import Groups, near_duplicate_pairs, simhash
from src.html_detection.dom import read_html
from src.html_detection.features import (
    FEATURE_NAMES,
    engineered,
    markup_text,
    model_text,
)
from src.url_detection.data_processing.common import ROOT, sha256, write_json

DATASETS = ROOT / "SafeShield_Email_HTML_Datasets"
PHRESH = DATASETS / "datasets" / "Website_HTML" / "PhreshPhish_download"
WEBS = ROOT / "safeshield_url_dataset_downloader" / "datasets" / "raw" / "urls" / "mixed" / "ealvaradob_phishing" / "webs.json"
OUT = ROOT / "data" / "processed" / "html"
REPORTS = ROOT / "reports" / "html_pipeline"
SEED = 20261129
VALIDATION_FROM = "2025-06-01"
MAX_HTML = 1_000_000
URL_HIDDEN_SHARE = 0.15


def unit(text: str) -> float:
    return int.from_bytes(hashlib.blake2b(f"{SEED}:{text}".encode(), digest_size=8).digest(), "big") / 2**64


def registered(url: str | None) -> str:
    from backend.text.domains import registered_domain
    from src.html_detection.dom import host_of

    host = host_of(url or "")
    try:
        return registered_domain(host) or host
    except Exception:  # noqa: BLE001
        return host


def featurise(item: tuple[str, str | None, str | None]) -> dict[str, Any]:
    """Worker: one page -> its features (with the address, and with it hidden), model text and a content fingerprint."""
    key, html, url = item
    html = (html or "")[:MAX_HTML]
    dom = read_html(html)
    text = model_text(dom)
    with_url = engineered(dom, url, len(html))
    without_url = engineered(dom, None, len(html))
    return {"key": key, "text": text, "markup": markup_text(dom), "features_url": [with_url[n] for n in FEATURE_NAMES], "features_no_url": [without_url[n] for n in FEATURE_NAMES],
            "simhash": simhash(text), "html_sha256": hashlib.sha256(html.encode("utf-8", "replace")).hexdigest(),
            "has_password": bool(with_url["password_inputs"]), "title": dom.title[:120]}


def phreshphish(workers: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for path in sorted(PHRESH.glob("*.parquet")):
            part = "train" if path.name.startswith("train") else "test"
            parquet = pq.ParquetFile(path)
            t = time.perf_counter()
            for batch in parquet.iter_batches(batch_size=400, columns=["sha256", "url", "label", "target", "date", "lang", "html"]):
                meta = batch.drop_columns(["html"]).to_pylist()
                items = [(m["sha256"], html, m["url"]) for m, html in zip(meta, batch.column("html").to_pylist(), strict=True)]
                for m, out in zip(meta, pool.map(featurise, items, chunksize=8), strict=True):
                    rows.append({"source": "phreshphish", "file": path.name, "part": part, "id": m["sha256"], "url": m["url"] or "",
                                 "label": "phishing" if m["label"] == "phish" else "legitimate", "original_label": m["label"],
                                 "target": m["target"] or "", "date": str(m["date"]) if m["date"] else "", "lang": m["lang"] or "",
                                 "domain": registered(m["url"]), **{k: v for k, v in out.items() if k != "key"}})
            print(path.name, len(rows), f"{time.perf_counter() - t:.0f}s", flush=True)
    return rows


def extras(workers: int) -> list[dict[str, Any]]:
    """Evaluation-only sources: webs.json, Phishpedia phishing pages and brand homepages."""
    items: list[tuple[dict[str, Any], tuple[str, str | None, str | None]]] = []
    if WEBS.exists():
        for index, record in enumerate(json.loads(WEBS.read_text(encoding="utf-8"))):
            label = "phishing" if str(record["label"]) == "1" else "legitimate"
            items.append(({"source": "ealvaradob_webs", "id": f"webs#{index}", "url": "", "label": label, "original_label": str(record["label"])},
                          (f"webs#{index}", record["text"], None)))
    archive_path = DATASETS / "phish_discovery_database-20261128T180805Z-1-001.zip"
    if archive_path.exists():
        with zipfile.ZipFile(archive_path) as archive:
            # PHISHPEDIA/data.zip is password-protected by its publishers (a guard against opening live phishing pages); it is
            # left closed. The other folders' pages are not encrypted and are read as text.
            infos = {info.filename: info for info in archive.infolist()}
            seen_html: set[bytes] = set()
            for name, info in sorted(infos.items()):
                if not name.endswith("/html.txt") or info.flag_bits & 0x1:
                    continue
                folder = name.rsplit("/", 1)[0]
                html_bytes = archive.read(name)
                if html_bytes in seen_html:
                    continue
                seen_html.add(html_bytes)
                info_name = folder + "/info.txt"
                address = archive.read(info_name).decode("utf-8", "replace").strip() if info_name in infos and not infos[info_name].flag_bits & 0x1 else ""
                items.append(({"source": "phish_discovery_phishing", "id": name, "url": address, "label": "phishing", "original_label": "phish (discovery database)"},
                              (name, html_bytes.decode("utf-8", "replace"), address or None)))
    tar_path = DATASETS / "targetlist_fit.tar"
    if tar_path.exists():
        with tarfile.open(tar_path) as archive:
            for member in archive:
                if member.name.endswith("homepage_html.txt"):
                    handle = archive.extractfile(member)
                    if handle is not None:
                        brand = member.name.split("/")[1]
                        items.append(({"source": "phishpedia_brand_homepages", "id": member.name, "url": "", "label": "legitimate", "original_label": f"{brand} homepage"},
                                      (member.name, handle.read().decode("utf-8", "replace"), None)))
    rows = []
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for (meta, _), out in zip(items, pool.map(featurise, [item for _, item in items], chunksize=8), strict=True):
            rows.append({**meta, "file": "", "part": "extra", "target": "", "date": "", "lang": "", "domain": registered(meta["url"]),
                         **{k: v for k, v in out.items() if k != "key"}})
    return rows


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()
    started = time.perf_counter()
    OUT.mkdir(parents=True, exist_ok=True)
    REPORTS.mkdir(parents=True, exist_ok=True)
    rows = phreshphish(args.workers)
    read = len(rows)
    dropped = Counter()
    by_html: dict[str, list[int]] = defaultdict(list)
    for index, row in enumerate(rows):
        by_html[row["html_sha256"]].append(index)
    keep = []
    for members in by_html.values():
        if len({rows[i]["label"] for i in members}) > 1:
            dropped["same HTML with both labels"] += len(members)
            continue
        if sum(len(rows[i]["text"].split()) for i in members[:1]) == 0 and not rows[members[0]]["features_url"][FEATURE_NAMES.index("n_inputs")]:
            dropped["empty page (no text, no inputs)"] += len(members)
            continue
        first = dict(rows[members[0]])
        first["duplicates"] = len(members) - 1
        first["date"] = min((rows[i]["date"] for i in members if rows[i]["date"]), default="")
        # A duplicate in both parts belongs to the earlier part's split rules (train), never to test.
        first["part"] = "train" if any(rows[i]["part"] == "train" for i in members) else "test"
        keep.append(first)
        dropped["exact duplicate merged"] += len(members) - 1
    rows = keep
    print("after exact dedupe", len(rows), dict(dropped), flush=True)

    groups = Groups(len(rows))
    by_domain: dict[str, int] = {}
    for index, row in enumerate(rows):
        if row["domain"]:
            if row["domain"] in by_domain:
                groups.join(by_domain[row["domain"]], index)
            else:
                by_domain[row["domain"]] = index
    pairs = near_duplicate_pairs([row["text"] for row in rows], [row["simhash"] for row in rows], min_words=40, jaccard=0.8)
    cross_label_pairs = 0
    for a, b in pairs:
        if rows[a]["label"] != rows[b]["label"]:
            # A genuine page and a phishing copy of it: keep them apart, so the model sees both, but count it.
            cross_label_pairs += 1
            continue
        groups.join(a, b)
    members_of: dict[int, list[int]] = defaultdict(list)
    for index in range(len(rows)):
        members_of[groups.find(index)].append(index)
    for root, members in members_of.items():
        parts = {rows[i]["part"] for i in members}
        # A group (a domain or a phishing kit) goes to validation only when it first appeared from VALIDATION_FROM on: new
        # campaigns, like the test files. Using its latest page instead let long-lived kits drag 2024 pages into validation.
        earliest = min((rows[i]["date"] for i in members if rows[i]["part"] == "train" and rows[i]["date"]), default="")
        for i in members:
            row = rows[i]
            row["group"] = f"g{root}"
            row["group_size"] = len(members)
            if row["part"] == "test":
                row["split"] = "test"
                row["seen_group"] = "train" in parts
            else:
                row["split"] = "validation" if earliest >= VALIDATION_FROM else "train"
                row["seen_group"] = False
            row["url_hidden"] = unit("hide:" + row["id"]) < URL_HIDDEN_SHARE
    extra_rows = extras(args.workers)
    for row in extra_rows:
        row.update({"group": f"x:{row['id']}", "group_size": 1, "split": row["source"], "seen_group": False, "url_hidden": not row["url"], "duplicates": 0})
    all_rows = rows + extra_rows
    for row in all_rows:
        row["features"] = row["features_no_url"] if row["url_hidden"] else row["features_url"]
        row.pop("simhash", None)  # unsigned 64-bit, only needed for grouping above
    pq.write_table(pa.Table.from_pylist(all_rows), OUT / "pages.parquet")
    manifest = {"seed": SEED, "file": "pages.parquet", "sha256": sha256(OUT / "pages.parquet"), "rows": len(all_rows), "feature_names": FEATURE_NAMES,
                "phreshphish_files": sorted(p.name for p in PHRESH.glob("*.parquet")), "validation_from": VALIDATION_FROM, "url_hidden_share": URL_HIDDEN_SHARE}
    write_json(OUT / "split_manifest.json", manifest)
    split_counts = Counter((row["split"], row["label"], bool(row.get("seen_group"))) for row in all_rows)
    sizes = sorted((len(m) for m in members_of.values()), reverse=True)
    results = {
        "phreshphish_read": read, "dropped_or_merged": dict(dropped), "after_dedupe": len(rows), "groups": len(members_of), "largest_groups": sizes[:10],
        "near_duplicate_pairs": len(pairs), "near_duplicate_pairs_across_labels": cross_label_pairs,
        "splits": {f"{split}|{label}|{'seen_group' if seen else 'unseen'}": n for (split, label, seen), n in sorted(split_counts.items())},
        "dates": {split: [min((r["date"] for r in rows if r["split"] == split and r["date"]), default=None), max((r["date"] for r in rows if r["split"] == split and r["date"]), default=None)]
                  for split in ("train", "validation", "test")},
        "languages": {split: dict(Counter(r["lang"] for r in rows if r["split"] == split).most_common(6)) for split in ("train", "validation", "test")},
        "top_targets": dict(Counter(r["target"] for r in rows if r["label"] == "phishing").most_common(15)),
        "password_pages": {label: round(sum(r["has_password"] for r in rows if r["label"] == label) / max(1, sum(r["label"] == label for r in rows)), 3) for label in ("phishing", "legitimate")},
        "extra_sources": dict(Counter((r["source"], r["label"]) for r in extra_rows).items()) and {f"{s}|{l}": n for (s, l), n in Counter((r["source"], r["label"]) for r in extra_rows).items()},
        "largest_group_makeup": [{"size": len(m), "labels": dict(Counter(rows[i]["label"] for i in m)),
                                  "top_domains": dict(Counter(rows[i]["domain"] for i in m).most_common(3)),
                                  "splits": dict(Counter(rows[i]["split"] for i in m))} for m in sorted(members_of.values(), key=len, reverse=True)[:6]],
        "manifest": manifest, "seconds": round(time.perf_counter() - started),
    }
    write_json(REPORTS / "build_results.json", results)
    for key, value in results["splits"].items():
        print(f"  {key:44} {value}")
    print("seconds", results["seconds"])


if __name__ == "__main__":
    main()
