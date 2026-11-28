"""Phases 1 and 2: find every file in the download folder, check it, extract archives, and audit each dataset.

    .venv312\\Scripts\\python -m src.url_detection.data_processing.audit

Writes reports/url_pipeline/{dataset_manifest.csv, dataset_integrity.json, dataset_audit.md, data_quality_report.md,
individual_dataset_audits/*.md} and data/raw_extracted/. Raw files are only read; archives are kept as they are.
"""

from __future__ import annotations

import csv
import hashlib
import json
import shutil
import tarfile
import time
import zipfile
from collections import Counter
from typing import Any

from backend.text.url_model import normalize
from src.url_detection.data_processing.common import (
    DOWNLOADS,
    EXTRACTED,
    REPORTS,
    json_array_objects,
    rel,
    sha256,
    write_json,
)
from src.url_detection.data_processing.sources import (
    ISCX_FILES,
    READERS,
    SOURCES,
    Source,
)

AUDITS = REPORTS / "individual_dataset_audits"
DATA_SUFFIXES = {".csv", ".json", ".jsonl", ".txt", ".parquet", ".zip", ".gz", ".tar", ".svm", ".names"}


def defang(url: str) -> str:
    """Written URLs in reports can't be clicked by accident."""
    return url.replace("http", "hxxp").replace(".", "[.]")[:140]


def inventory() -> list[dict[str, Any]]:
    rows = []
    for path in sorted(p for p in DOWNLOADS.rglob("*") if p.is_file() and ".venv" not in p.parts):
        role = (
            "huggingface_cache_metadata" if ".cache" in path.parts else
            "downloader_manifest" if "manifests" in path.parts else
            "downloader_script" if path.suffix == ".py" or path.name == "requirements.txt" else
            "readme" if path.suffix == ".md" else
            "archive" if path.suffix in (".zip", ".gz") else
            "data"
        )
        with path.open("rb") as handle:
            head = handle.read(512).lower()
        rows.append({
            "path": rel(path), "bytes": path.stat().st_size, "sha256": sha256(path), "format": path.suffix.lstrip(".") or "none", "role": role,
            "looks_like_html": b"<html" in head or b"<!doctype html" in head, "empty": path.stat().st_size == 0,
        })
    return rows


def archives() -> list[dict[str, Any]]:
    out = []
    plans = [
        (DOWNLOADS / "archive (1).zip", "malicious_phish.csv", EXTRACTED / "kaggle_malicious_phish"),
        (DOWNLOADS / "archive (3).zip", "new_data_urls.csv", EXTRACTED / "phishing_legit_urls"),
    ]
    for archive, member, target in plans:
        with zipfile.ZipFile(archive) as bundle:
            bad = bundle.testzip()
            info = bundle.getinfo(member)
            destination = target / member
            if not destination.exists() or destination.stat().st_size != info.file_size:
                target.mkdir(parents=True, exist_ok=True)
                with bundle.open(member) as source, destination.open("wb") as sink:
                    shutil.copyfileobj(source, sink, 4 * 1024 * 1024)
            out.append({"archive": rel(archive), "member": member, "crc_ok": bad is None, "member_bytes": info.file_size,
                        "extracted_to": rel(destination), "extracted_sha256": sha256(destination), "status": "extracted"})
    # Tranco: the downloader already extracted it. Check that the copy matches the archive rather than count it twice.
    tranco_zip = DOWNLOADS / "datasets" / "raw" / "urls" / "benign" / "tranco" / "top-1m.csv.zip"
    tranco_csv = tranco_zip.parent / "extracted" / "top-1m.csv"
    with zipfile.ZipFile(tranco_zip) as bundle:
        info = bundle.getinfo("top-1m.csv")
        import zlib

        crc = 0
        with tranco_csv.open("rb") as handle:
            for block in iter(lambda: handle.read(4 * 1024 * 1024), b""):
                crc = zlib.crc32(block, crc)
        out.append({"archive": rel(tranco_zip), "member": "top-1m.csv", "crc_ok": bundle.testzip() is None, "member_bytes": info.file_size,
                    "extracted_to": rel(tranco_csv), "extracted_matches_archive": crc == info.CRC and tranco_csv.stat().st_size == info.file_size,
                    "status": "already extracted by the downloader; counted once"})
    # UCI URL Reputation: SVMlight feature vectors without URL strings. Every member is read through to check the gzip
    # stream and counted, but the 2 GB of vectors are not written out: nothing here can use them.
    uci = DOWNLOADS / "url+reputation.zip"
    target = EXTRACTED / "uci_url_reputation"
    target.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(uci) as bundle:
        bad = bundle.testzip()
        (target / "url.names").write_bytes(bundle.read("url.names"))
        members, total, days = 0, 0, 0
        with bundle.open("url_svmlight.tar.gz") as raw, tarfile.open(fileobj=raw, mode="r|gz") as tar:
            for member in tar:
                members += 1
                if member.isfile():
                    handle = tar.extractfile(member)
                    while handle is not None and handle.read(4 * 1024 * 1024):
                        pass
                    total += member.size
                    days += member.name.endswith(".svm")
    out.append({"archive": rel(uci), "member": "url_svmlight.tar.gz", "crc_ok": bad is None, "tar_members": members, "svm_day_files": days,
                "uncompressed_bytes": total, "extracted_to": rel(target / "url.names"),
                "status": "integrity checked by reading every member; vectors not written (no URL strings)"})
    return out


def iscx_audit() -> dict[str, Any]:
    files = []
    by_hash: dict[str, list[str]] = {}
    for path in ISCX_FILES:
        digest = sha256(path)
        by_hash.setdefault(digest, []).append(path.name)
        rows, classes, seen, duplicates, header = 0, Counter(), set(), 0, []
        with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.reader(handle)
            header = next(reader, [])
            for values in reader:
                rows += 1
                classes[values[-1] if values else ""] += 1
                key = hashlib.blake2b("\x1f".join(values).encode(), digest_size=8).digest()
                duplicates += key in seen
                seen.add(key)
        files.append({"file": path.name, "rows": rows, "columns": len(header), "has_url_column": any(c.lower() in ("url", "urls") for c in header),
                      "class_counts": dict(classes.most_common(8)), "duplicate_rows": duplicates})
    return {"files": files, "identical_file_groups": [names for names in by_hash.values() if len(names) > 1]}


def url_audit(source: Source) -> dict[str, Any]:
    started = time.perf_counter()
    count = missing_url = missing_label = malformed = with_scheme = html_like = 0
    labels: Counter[str] = Counter()
    raw_seen: set[bytes] = set()
    norm_seen: set[bytes] = set()
    raw_dup = norm_dup = 0
    lengths: list[int] = []
    samples: dict[str, list[str]] = {}
    for _record_id, url, label, _extra in READERS[source.id]():
        count += 1
        labels[label] += 1
        if not url.strip():
            missing_url += 1
            continue
        if not label:
            missing_label += 1
        text = url.strip()
        with_scheme += "://" in text[:12]
        html_like += "<" in text or ">" in text
        key = hashlib.blake2b(text.encode("utf-8", "replace"), digest_size=8).digest()
        raw_dup += key in raw_seen
        raw_seen.add(key)
        host, rest = normalize(text)
        if not host or " " in host or "." not in host and not host.replace(":", "").isdigit():
            malformed += 1
        norm = hashlib.blake2b(f"{host}{rest}".encode("utf-8", "replace"), digest_size=8).digest()
        norm_dup += norm in norm_seen
        norm_seen.add(norm)
        if len(lengths) < 200_000:
            lengths.append(len(text))
        if len(samples.setdefault(label, [])) < 4:
            samples[label].append(defang(text))
    lengths.sort()
    return {
        "records": count, "missing_url": missing_url, "missing_label": missing_label, "malformed_host": malformed,
        "with_scheme_share": round(with_scheme / max(1, count), 4), "contains_angle_brackets": html_like,
        "exact_duplicates": raw_dup, "normalized_duplicates": norm_dup, "unique_normalized": len(norm_seen),
        "original_labels": dict(labels.most_common(20)),
        "length_median": lengths[len(lengths) // 2] if lengths else None, "length_p99": lengths[int(len(lengths) * 0.99)] if lengths else None,
        "samples_defanged": samples, "seconds": round(time.perf_counter() - started, 1),
    }


def non_url_audit(source: Source) -> dict[str, Any]:
    files = {}
    for path in source.files:
        count, labels, url_like = 0, Counter(), 0
        try:
            for row in json_array_objects(path):
                count += 1
                labels[str(row.get("label"))] += 1
                text = str(row.get("text") or "")
                url_like += len(text) < 2048 and " " not in text.strip() and "." in text and "<" not in text
            status = "read completely"
        except ValueError as exc:
            status = f"failed: {exc}"
        files[path.name] = {"records": count, "labels": dict(labels), "url_like_records": url_like, "status": status}
    return {"files": files}


def _domain_list_audit() -> dict[str, Any]:
    count, malformed, ranks = 0, 0, []
    for rank, domain, _label, _extra in READERS["tranco"]():
        count += 1
        malformed += "." not in domain
        if count <= 3:
            ranks.append(f"{rank}: {domain}")
    return {"records": count, "malformed": malformed, "first": ranks}


def write_individual(source: Source, result: dict[str, Any]) -> None:
    lines = [
        f"# {source.name}", "", f"- Id: `{source.id}`", f"- Origin: {source.origin}", f"- Kind: {source.kind}",
        f"- Composition: {source.composition}", f"- Licence: {source.licence}", f"- Collection time: {source.collection}",
        f"- Files: {', '.join('`' + rel(path) + '`' for path in source.files)}", f"- Notes: {source.notes}", "",
        "## Measured", "", "```json", json.dumps({k: v for k, v in result.items() if k != "samples_defanged"}, indent=2, default=str), "```", "",
    ]
    if result.get("samples_defanged"):
        lines += ["## Sample records (defanged)", ""]
        for label, items in result["samples_defanged"].items():
            lines += [f"- label `{label}`: " + "; ".join(f"`{item}`" for item in items)]
        lines.append("")
    if source.label_map:
        lines += ["## Label mapping (declared, checked in label_validation_report.md)", ""]
        lines += [f"- `{key}` -> {value}" for key, value in source.label_map.items()]
    (AUDITS / f"{source.id}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    AUDITS.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    print("inventory and checksums ...", flush=True)
    files = inventory()
    print("archives ...", flush=True)
    archive_results = archives()
    results: dict[str, Any] = {}
    for source in SOURCES:
        print(f"auditing {source.id} ...", flush=True)
        if source.kind == "url":
            results[source.id] = url_audit(source)
        elif source.kind == "non_url":
            results[source.id] = non_url_audit(source)
        elif source.id == "tranco":
            results[source.id] = _domain_list_audit()
        elif source.id == "iscx_url_2016_features":
            results[source.id] = iscx_audit()
        else:
            results[source.id] = {"note": "see archive check"}
        write_individual(source, results[source.id])
    write_json(REPORTS / "dataset_integrity.json", {"generated_with": "src/url_detection/data_processing/audit.py", "files": files, "archives": archive_results})
    with (REPORTS / "dataset_manifest.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["dataset_id", "name", "origin", "kind", "local_files", "total_bytes", "records", "columns_or_fields", "label_field", "status", "usable_for_url_model"])
        size = {row["path"]: row["bytes"] for row in files}
        for source in SOURCES:
            result = results[source.id]
            records = result.get("records") or sum(f.get("rows", f.get("records", 0)) for f in (result.get("files") or {}).values()) if isinstance(result.get("files"), dict) else result.get("records")
            if source.id == "iscx_url_2016_features":
                records = sum(item["rows"] for item in result["files"])
            fields = {"kaggle_malicious_phish": "url,type", "phishing_legit_urls": "url,status", "malicious_600k": "url,labels", "phiusiil": "URL + 54 features; targets.csv label",
                      "ealvaradob_urls": "text,label", "ealvaradob_other": "text,label", "phishtank": "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target",
                      "openphish": "one URL per line", "urlhaus": ",".join(_URLHAUS), "tranco": "rank,domain", "phishing_link_pattern": "id,url,...,label,description",
                      "iscx_url_2016_features": "lexical features,class", "uci_url_reputation": "SVMlight vectors"}[source.id]
            usable = {"url": "yes" if source.id != "phishing_link_pattern" else "robustness only (synthetic)", "non_url": "no (not URLs)",
                      "domain_list": "reference only", "feature_only": "no (no URL strings)"}[source.kind]
            writer.writerow([source.id, source.name, source.origin, source.kind, ";".join(rel(p) for p in source.files),
                             sum(size.get(rel(p), 0) for p in source.files), records, fields, "", "read", usable])
    write_json(REPORTS / "dataset_audit_results.json", results)
    print(f"done in {time.perf_counter() - started:.0f} s", flush=True)


_URLHAUS = ["id", "dateadded", "url", "url_status", "last_online", "threat", "tags", "urlhaus_link", "reporter"]


if __name__ == "__main__":
    main()
