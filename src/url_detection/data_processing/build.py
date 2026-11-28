"""Phases 3 to 6: normalise every URL source, validate label meanings, deduplicate across sources, and split.

    .venv312\\Scripts\\python -m src.url_detection.data_processing.build

Reads the raw downloads (never writes to them) and writes:
  data/processed/urls/normalized/<source>.parquet   one row per source record, original label kept
  data/processed/urls/merged.parquet                 one row per distinct URL, with every source that listed it
  data/processed/urls/splits/{train,validation,test}.parquet, plus synthetic_robustness.parquet
  reports/url_pipeline/{label_mapping,label_validation_report,deduplication_report,data_split_report}.md
The split is by registered domain, so no domain is in two splits. The current threat feeds (PhishTank, OpenPhish,
URLhaus, all 28 November 2026) never enter training or validation: they are kept for testing on new domains and time.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq

from backend.text.domains import registered_domain
from backend.text.url_model import normalize
from src.url_detection.data_processing.common import (
    DOWNLOADS,
    PROCESSED,
    REPORTS,
    SEED,
    rel,
    sha256,
    write_json,
)
from src.url_detection.data_processing.sources import BY_ID, READERS

NORMALIZED = PROCESSED / "normalized"
SPLITS = PROCESSED / "splits"
REAL_SOURCES = ["kaggle_malicious_phish", "phishing_legit_urls", "malicious_600k", "phiusiil", "ealvaradob_urls", "phishtank", "openphish", "urlhaus"]
FRESH = {"phishtank", "openphish", "urlhaus"}
MALICIOUS = {"phishing", "malware", "defacement", "other_malicious"}
TEST_SHARE, VALIDATION_SHARE = 15, 15
SCHEMA = pa.schema([
    ("url", pa.string()), ("url_key", pa.string()), ("host", pa.string()), ("registered_domain", pa.string()),
    ("label", pa.int8()), ("category", pa.string()), ("source_dataset", pa.string()), ("source_record_id", pa.string()),
    ("original_label", pa.string()), ("collection_timestamp", pa.string()), ("download_timestamp", pa.string()),
    ("download_timestamp_basis", pa.string()), ("label_confidence", pa.float32()), ("is_synthetic", pa.bool_()), ("extra", pa.string()),
])


@lru_cache(maxsize=2_000_000)
def domain_of(host: str) -> str:
    if not host:
        return ""
    try:
        return registered_domain(host, private=True) or host
    except Exception:  # noqa: BLE001 - A strange host gets itself as its group, never a crash.
        return host


def download_times() -> dict[str, tuple[str, str]]:
    registry = json.loads((DOWNLOADS / "datasets" / "manifests" / "url_dataset_registry.json").read_text(encoding="utf-8"))
    out = {item["dataset_id"]: (item.get("finished_at") or item.get("started_at"), "downloader registry finished_at") for item in registry
           if item.get("status", "").startswith("DOWNLOADED")}

    def mtime(path: Path) -> tuple[str, str]:
        return datetime.fromtimestamp(path.stat().st_mtime, UTC).isoformat(timespec="seconds"), "file modification time (added by hand)"

    out["kaggle_malicious_phish"] = mtime(DOWNLOADS / "archive (1).zip")
    out["phishing_legit_urls"] = mtime(DOWNLOADS / "archive (3).zip")
    out["urlhaus"] = mtime(DOWNLOADS / "datasets" / "raw" / "urls" / "urlhaus" / "recent.csv")
    out["ealvaradob_urls"] = out.get("ealvaradob_phishing", out.get("phiusiil", ("", "unknown")))
    for item in registry:
        if item["dataset_id"] == "ealvaradob_phishing" or "ealvaradob" in item.get("local_directory", ""):
            out["ealvaradob_urls"] = (item.get("finished_at"), "downloader registry finished_at")
    return out


# --- label validation ---------------------------------------------------------------------------------------------


def _key(url: str) -> str:
    host, rest = normalize(url)
    return f"{host}{rest}" if host else ""


def validate_ambiguous_labels() -> dict[str, Any]:
    """Decide what 0 and 1 mean in harisudhan411 and PhiUSIIL from evidence, not from column names.

    Evidence: (1) agreement with sources whose labels are stated (Kaggle's words, and the 2026 threat feeds) on the very
    same URLs; (2) how often each value's domain is among the 10,000 most popular (Tranco), which genuine sets favour.
    """
    reference: dict[str, int] = {}
    for source in ("kaggle_malicious_phish", "phishtank", "openphish", "urlhaus"):
        for _rid, url, label, _extra in READERS[source]():
            key = _key(url)
            if not key:
                continue
            if source == "kaggle_malicious_phish":
                value = 0 if label == "benign" else 1 if label in ("phishing", "malware", "defacement") else None
            else:
                value = 1
            if value is not None:
                reference[key] = value if key not in reference or reference[key] == value else -1
    # ealvaradob states its labels (1 phishing) and says its URLs come from harisudhan411, so it is a second reference
    # for that set only. Kaggle can't be one there: on the very URLs they share, Kaggle's labels are mostly wrong
    # (label_validation_report.md).
    derived: dict[str, int] = {}
    for _rid, url, label, _extra in READERS["ealvaradob_urls"]():
        key = _key(url)
        if key and label in ("0", "1"):
            derived[key] = int(label)
    top = set()
    for rank, domain, _label, _extra in READERS["tranco"]():
        if int(rank) > 10_000:
            break
        top.add(domain.casefold())
    out = {}
    for source in ("phishing_legit_urls", "phiusiil", "ealvaradob_urls", "malicious_600k"):
        agree: dict[str, Counter[str]] = defaultdict(Counter)
        with_derived: dict[str, Counter[str]] = defaultdict(Counter)
        popular: Counter[str] = Counter()
        totals: Counter[str] = Counter()
        for _rid, url, label, _extra in READERS[source]():
            key = _key(url)
            if not key:
                continue
            totals[label] += 1
            if domain_of(key.split("/")[0].split("?")[0]) in top:
                popular[label] += 1
            ref = reference.get(key)
            if ref in (0, 1):
                agree[label]["reference_malicious" if ref else "reference_benign"] += 1
            if source == "phishing_legit_urls" and key in derived:
                with_derived[label]["ealvaradob_phishing" if derived[key] else "ealvaradob_benign"] += 1
        out[source] = {
            label: {"records": totals[label], "share_on_top10k_domains": round(popular[label] / max(1, totals[label]), 4),
                    "overlap_with_reference": dict(agree[label]), "overlap_with_ealvaradob": dict(with_derived[label])}
            for label in sorted(totals)
        }
    return out


def decide_mappings(evidence: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Turn the evidence into mappings, refusing to map a value the evidence doesn't settle."""
    decided = {}
    for source in ("phishing_legit_urls", "phiusiil"):
        mapping = {}
        for label, info in evidence[source].items():
            overlap = info["overlap_with_reference"]
            if source == "phishing_legit_urls":
                derived = info["overlap_with_ealvaradob"]
                overlap = {"reference_malicious": derived.get("ealvaradob_phishing", 0), "reference_benign": derived.get("ealvaradob_benign", 0)}
            bad, good = overlap.get("reference_malicious", 0), overlap.get("reference_benign", 0)
            if bad + good >= 50 and max(bad, good) / (bad + good) >= 0.9:
                mapping[label] = "phishing" if bad > good else "benign"
        # Both values must map, to opposite classes, and the benign value must sit on popular domains more often, or
        # neither is used.
        # (Only where the label evidence is the derived set's: PhiUSIIL's genuine sites are less popular than the abused
        # hosting its phishing uses, and its direct evidence is unambiguous.)
        popular_ok = source != "phishing_legit_urls" or len(mapping) == 2 and all(
            evidence[source][label]["share_on_top10k_domains"] >= evidence[source][other]["share_on_top10k_domains"]
            for label, category in mapping.items() if category == "benign" for other in mapping if other != label
        )
        if len(mapping) == 2 and len(set(mapping.values())) == 2 and popular_ok:
            decided[source] = mapping
        else:
            decided[source] = {}
    return decided


# --- normalisation ---------------------------------------------------------------------------------------------------


def normalise_source(source_id: str, mapping: dict[str, str], when: tuple[str, str], synthetic: bool = False) -> dict[str, Any]:
    NORMALIZED.mkdir(parents=True, exist_ok=True)
    path = NORMALIZED / f"{source_id}.parquet"
    writer = pq.ParquetWriter(path, SCHEMA, compression="zstd")
    batch: dict[str, list[Any]] = {name: [] for name in SCHEMA.names}
    counts: Counter[str] = Counter()
    unmapped: Counter[str] = Counter()

    def flush() -> None:
        if batch["url"]:
            writer.write_table(pa.table(batch, schema=SCHEMA))
            for values in batch.values():
                values.clear()

    for record_id, url, original, extra in READERS[source_id]():
        text = url.strip()
        host, rest = normalize(text)
        category = mapping.get(original)
        if category is None:
            unmapped[original] += 1
            category = "unknown"
        label = 1 if category in MALICIOUS else 0 if category == "benign" else -1
        if not host:
            counts["dropped_unparseable"] += 1
            continue
        counts[category] += 1
        row = {
            "url": text, "url_key": f"{host}{rest}", "host": host, "registered_domain": domain_of(host), "label": label, "category": category,
            "source_dataset": source_id, "source_record_id": record_id, "original_label": original,
            "collection_timestamp": extra.pop("collection_timestamp", None), "download_timestamp": when[0], "download_timestamp_basis": when[1],
            "label_confidence": None, "is_synthetic": synthetic, "extra": json.dumps(extra) if extra else None,
        }
        for name, value in row.items():
            batch[name].append(value)
        if len(batch["url"]) >= 100_000:
            flush()
    flush()
    writer.close()
    return {"rows_by_category": dict(counts), "unmapped_original_labels": dict(unmapped), "file": rel(path), "sha256": sha256(path)}


# --- merge, near-duplicates and split -----------------------------------------------------------------------------------


def bucket(group: str) -> int:
    return int.from_bytes(hashlib.blake2b(f"{SEED}:{group}".encode(), digest_size=4).digest(), "big") % 100


def merge() -> tuple[pa.Table, dict[str, Any]]:
    tables = [pq.read_table(NORMALIZED / f"{source}.parquet", columns=["url", "url_key", "host", "registered_domain", "label", "category", "source_dataset"])
              for source in REAL_SOURCES]
    table = pa.concat_tables(tables)
    del tables
    rows_in = table.num_rows
    table = table.filter(pc.not_equal(table["label"], -1))
    unknown_dropped = rows_in - table.num_rows
    grouped = table.group_by("url_key", use_threads=False).aggregate([
        ("label", "min"), ("label", "max"), ("source_dataset", "distinct"), ("category", "distinct"), ("url", "first"),
        ("host", "first"), ("registered_domain", "first"), ("url", "count"),
    ])
    del table
    conflict = pc.not_equal(grouped["label_min"], grouped["label_max"])
    stats = {"records_in": rows_in, "unknown_label_dropped": unknown_dropped, "distinct_urls": grouped.num_rows,
             "cross_source_or_repeat_merged": rows_in - unknown_dropped - grouped.num_rows,
             "label_conflicts": int(pc.sum(conflict).as_py() or 0)}
    conflicts = grouped.filter(conflict)
    kept = grouped.filter(pc.invert(conflict))
    sources = kept["source_dataset_distinct"].to_pylist()
    categories = kept["category_distinct"].to_pylist()
    category = [cats[0] if len(cats) == 1 else ("other_malicious" if set(cats) <= MALICIOUS else "benign") for cats in categories]
    merged = pa.table({
        "url": kept["url_first"], "url_key": kept["url_key"], "host": kept["host_first"], "registered_domain": kept["registered_domain_first"],
        "label": kept["label_min"], "category": pa.array(category), "sources": pa.array([",".join(sorted(s)) for s in sources]),
        "source_count": pa.array([len(s) for s in sources], pa.int8()), "listings": kept["url_count"],
        "fresh_only": pa.array([set(s) <= FRESH for s in sources]),
    })
    # Which sources contributed the conflicts, and between which pairs.
    pairs: Counter[str] = Counter()
    for item in conflicts["source_dataset_distinct"].to_pylist():
        pairs[" + ".join(sorted(item))] += 1
    stats["conflict_source_sets"] = dict(pairs.most_common(15))
    overlap: Counter[str] = Counter()
    for item in sources:
        if len(item) > 1:
            overlap[" + ".join(sorted(item))] += 1
    stats["shared_url_source_sets"] = dict(overlap.most_common(20))
    return merged, stats


def near_duplicates(merged: pa.Table) -> dict[str, Any]:
    """URLs that differ only in their query string, or only by a trailing file name. Kept, but counted and split together."""
    keys = merged["url_key"].to_pylist()
    no_query = Counter(key.split("?", 1)[0] for key in keys)
    parent = Counter(key.split("?", 1)[0].rsplit("/", 1)[0] for key in keys if "/" in key)
    return {
        "groups_differing_only_by_query": sum(1 for count in no_query.values() if count > 1),
        "urls_in_those_groups": sum(count for count in no_query.values() if count > 1),
        "groups_sharing_a_parent_path": sum(1 for count in parent.values() if count > 1),
        "note": "Near-duplicates share a registered domain, and the split is by registered domain, so none crosses splits.",
    }


def split(merged: pa.Table) -> dict[str, Any]:
    SPLITS.mkdir(parents=True, exist_ok=True)
    domains = merged["registered_domain"].to_pylist()
    fresh_only = merged["fresh_only"].to_pylist()
    buckets = [bucket(domain) for domain in domains]
    base = ["test" if value < TEST_SHARE else "validation" if value < TEST_SHARE + VALIDATION_SHARE else "train" for value in buckets]
    # Domains that older sources put in training or validation. A current-feed URL on one of them would test a domain the
    # model has seen, so it is set aside; every other current-feed URL is test data, whatever its domain's bucket.
    seen = {domain for domain, part, fresh in zip(domains, base, fresh_only, strict=True) if not fresh and part != "test"}
    assign = []
    for domain, part, fresh in zip(domains, base, fresh_only, strict=True):
        if fresh:
            part = "excluded_fresh_on_seen_domain" if domain in seen else "test"
        assign.append(part)
    merged = merged.append_column("split", pa.array(assign)).append_column("domain_bucket", pa.array(buckets, pa.int8()))
    report: dict[str, Any] = {}
    for part in ("train", "validation", "test", "excluded_fresh_on_seen_domain"):
        subset = merged.filter(pc.equal(merged["split"], part))
        if part != "excluded_fresh_on_seen_domain":
            pq.write_table(subset, SPLITS / f"{part}.parquet", compression="zstd")
        labels = Counter(subset["label"].to_pylist())
        report[part] = {
            "urls": subset.num_rows, "benign": labels.get(0, 0), "malicious": labels.get(1, 0),
            "categories": dict(Counter(subset["category"].to_pylist())),
            "registered_domains": len(set(subset["registered_domain"].to_pylist())),
            "fresh_feed_only_urls": sum(subset["fresh_only"].to_pylist()),
            "by_source_listing": dict(Counter(source for item in subset["sources"].to_pylist() for source in item.split(","))),
        }
    # Proof that no registered domain crosses splits.
    crossing: dict[str, set[str]] = defaultdict(set)
    for domain, part in zip(domains, assign, strict=True):
        if part != "excluded_fresh_on_seen_domain":
            crossing[domain].add(part)
    report["domains_in_more_than_one_split"] = sum(1 for parts in crossing.values() if len(parts) > 1)
    sizes = Counter(domains)
    report["largest_domain_groups"] = sizes.most_common(12)
    write_json(SPLITS / "split_manifest.json", {
        "seed": SEED, "test_share": TEST_SHARE, "validation_share": VALIDATION_SHARE,
        "files": {part: {"sha256": sha256(SPLITS / f"{part}.parquet")} for part in ("train", "validation", "test")},
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
    })
    return report


def synthetic_set() -> int:
    table = pq.read_table(NORMALIZED / "phishing_link_pattern.parquet")
    table = table.filter(pc.not_equal(table["label"], -1))
    pq.write_table(table, SPLITS / "synthetic_robustness.parquet", compression="zstd")
    return table.num_rows


def scheme_artifacts() -> dict[str, Any]:
    """How each source wrote its URLs, by label. A difference here is how the data was collected, not the URLs."""
    out = {}
    for source in REAL_SOURCES:
        table = pq.read_table(NORMALIZED / f"{source}.parquet", columns=["url", "label"])
        urls, labels = table["url"].to_pylist(), table["label"].to_pylist()
        stats: dict[str, Counter[str]] = defaultdict(Counter)
        for url, label in zip(urls, labels, strict=True):
            if label == -1:
                continue
            name = "malicious" if label == 1 else "benign"
            head = url[:12].casefold()
            stats[name]["n"] += 1
            stats[name]["https"] += head.startswith("https://")
            stats[name]["http"] += head.startswith("http://")
            stats[name]["no_scheme"] += "://" not in head
            stats[name]["www"] += url.casefold().split("://", 1)[-1].startswith("www.")
            stats[name]["trailing_slash"] += url.endswith("/")
            stats[name]["bare_domain"] += "/" not in url.split("://", 1)[-1].rstrip("/")
        out[source] = {name: {k: (round(v / counts["n"], 3) if k != "n" else v) for k, v in counts.items()} for name, counts in stats.items()}
    return out


def main() -> None:
    started = time.perf_counter()
    when = download_times()
    print("validating label meanings ...", flush=True)
    evidence = validate_ambiguous_labels()
    decided = decide_mappings(evidence)
    mappings = {source: dict(BY_ID[source].label_map) for source in REAL_SOURCES + ["phishing_link_pattern"]}
    mappings["phishing_legit_urls"] = decided["phishing_legit_urls"]
    mappings["phiusiil"] = decided["phiusiil"]
    mappings["urlhaus"] = {"malware_download": "malware", "c2": "other_malicious"}
    print("mappings:", json.dumps({k: v for k, v in mappings.items() if k in ("phishing_legit_urls", "phiusiil")}), flush=True)
    normalised = {}
    for source in REAL_SOURCES + ["phishing_link_pattern"]:
        print(f"normalising {source} ...", flush=True)
        normalised[source] = normalise_source(source, mappings[source], when.get(source, ("", "unknown")), synthetic=source == "phishing_link_pattern")
    print("merging ...", flush=True)
    merged, merge_stats = merge()
    pq.write_table(merged, PROCESSED / "merged.parquet", compression="zstd")
    near = near_duplicates(merged)
    print("splitting ...", flush=True)
    split_report = split(merged)
    synthetic = synthetic_set()
    artifacts = scheme_artifacts()
    write_json(REPORTS / "build_results.json", {
        "label_evidence": evidence, "mappings": mappings, "normalised": normalised, "merge": merge_stats, "near_duplicates": near,
        "split": split_report, "synthetic_robustness_rows": synthetic, "scheme_artifacts": artifacts, "seconds": round(time.perf_counter() - started),
        "pid": os.getpid(),
    })
    print(f"done in {time.perf_counter() - started:.0f} s", flush=True)


if __name__ == "__main__":
    main()
