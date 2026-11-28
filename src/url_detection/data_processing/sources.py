"""Every dataset found in the download folder: how to read it, what its labels mean, and where it came from.

Label meanings are checked against the data in label_validation (labels.py), never taken on trust. Datasets without URL
strings are listed so the audit covers them, but they can't train or test a URL-string model.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.url_detection.data_processing.common import (
    DOWNLOADS,
    EXTRACTED,
    RAW,
    csv_rows,
    json_array_objects,
    jsonl_rows,
)

# A row from a source: (source record id, url, original label as written, extra provenance).
Row = tuple[str, str, str, dict[str, Any]]


@dataclass
class Source:
    id: str
    name: str
    origin: str
    kind: str  # url, feature_only, domain_list, non_url
    files: list[Path]
    licence: str
    composition: str  # real observations, compilation, threat feed, synthetic, ...
    # Original label -> (category, confidence note). Category is benign, phishing, malware, defacement, other_malicious or unknown.
    label_map: dict[str, str] = field(default_factory=dict)
    notes: str = ""
    collection: str = "unknown"


def _kaggle() -> Iterator[Row]:
    path = EXTRACTED / "kaggle_malicious_phish" / "malicious_phish.csv"
    for index, row in enumerate(csv_rows(path)):
        yield str(index), row.get("url") or "", (row.get("type") or "").strip(), {}


def _harisudhan() -> Iterator[Row]:
    path = EXTRACTED / "phishing_legit_urls" / "new_data_urls.csv"
    for index, row in enumerate(csv_rows(path)):
        yield str(index), row.get("url") or "", (row.get("status") or "").strip(), {}


def _malicious_600k() -> Iterator[Row]:
    for split in ("train", "val", "test"):
        for index, row in enumerate(csv_rows(RAW / "malicious" / "malicious_600k" / f"{split}.csv")):
            yield f"{split}:{index}", row.get("url") or "", (row.get("labels") or "").strip(), {"source_split": split}


def _phiusiil() -> Iterator[Row]:
    folder = RAW / "mixed" / "phiusiil"
    with (folder / "targets.csv").open("r", encoding="utf-8", newline="") as labels:
        next(labels)
        for index, row in enumerate(csv_rows(folder / "features.csv")):
            label = next(labels, "").strip()
            yield str(index), row.get("URL") or "", label, {}


def _ealvaradob() -> Iterator[Row]:
    for index, row in enumerate(json_array_objects(RAW / "mixed" / "ealvaradob_phishing" / "urls.json")):
        yield str(index), str(row.get("text") or ""), str(row.get("label")), {}


def _phishtank() -> Iterator[Row]:
    for row in csv_rows(RAW / "malicious" / "phishtank" / "online-valid.csv"):
        yield row.get("phish_id") or "", row.get("url") or "", f"verified={row.get('verified')}", {
            "collection_timestamp": row.get("submission_time") or None, "verified_at": row.get("verification_time") or None,
            "online": row.get("online"), "target": row.get("target"),
        }


def _openphish() -> Iterator[Row]:
    with (RAW / "threat_feeds" / "openphish" / "feed.txt").open("r", encoding="utf-8", errors="replace") as handle:
        for index, line in enumerate(handle):
            if line.strip():
                yield str(index), line.strip(), "listed", {}


_URLHAUS_COLUMNS = ["id", "dateadded", "url", "url_status", "last_online", "threat", "tags", "urlhaus_link", "reporter"]


def _urlhaus() -> Iterator[Row]:
    import csv

    path = RAW / "urlhaus" / "recent.csv"
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        lines = (line for line in handle if not line.startswith("#") and line.strip())
        for values in csv.reader(lines):
            row = dict(zip(_URLHAUS_COLUMNS, values, strict=False))
            yield row.get("id") or "", row.get("url") or "", row.get("threat") or "", {
                "collection_timestamp": row.get("dateadded") or None, "url_status": row.get("url_status"), "tags": row.get("tags"),
            }


def _tranco() -> Iterator[Row]:
    with (RAW / "benign" / "tranco" / "extracted" / "top-1m.csv").open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            rank, _, domain = line.strip().partition(",")
            if domain:
                yield rank, domain, "listed", {"rank": int(rank)}


def _link_pattern() -> Iterator[Row]:
    for row in jsonl_rows(RAW / "malicious" / "phishing_link_pattern" / "advanced phishing link pattern dataset.jsonl"):
        yield str(row.get("id")), str(row.get("url") or ""), str(row.get("label") or ""), {"description": row.get("description")}


READERS = {
    "kaggle_malicious_phish": _kaggle,
    "phishing_legit_urls": _harisudhan,
    "malicious_600k": _malicious_600k,
    "phiusiil": _phiusiil,
    "ealvaradob_urls": _ealvaradob,
    "phishtank": _phishtank,
    "openphish": _openphish,
    "urlhaus": _urlhaus,
    "tranco": _tranco,
    "phishing_link_pattern": _link_pattern,
}

ISCX_FILES = sorted(p for p in DOWNLOADS.glob("*.csv"))

SOURCES = [
    Source("kaggle_malicious_phish", "Malicious URLs dataset (Kaggle, sid321axn)", "https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset",
           "url", [DOWNLOADS / "archive (1).zip"], "CC0 per its Kaggle page (not re-read here)", "compilation of earlier sets (ISCX-URL-2016, PhishTank, PhishStorm, malware domain lists)",
           {"benign": "benign", "phishing": "phishing", "malware": "malware", "defacement": "defacement"},
           "Arrived as 'archive (1).zip'. The downloader's registry marks the Kaggle source as failed; this file was added by hand."),
    Source("phishing_legit_urls", "Phishing and legitimate URLs (Kaggle, harisudhan411)", "https://www.kaggle.com/datasets/harisudhan411/phishing-and-legitimate-urls",
           "url", [DOWNLOADS / "archive (3).zip"], "not stated in the files", "compilation (JPCERT, Kaggle sets, GitHub lists)",
           {}, "Arrived as 'archive (3).zip' with column 'status'. Its meaning is decided from the data (labels.py)."),
    Source("malicious_600k", "malicious-600k (Hugging Face, bgspaditya)", "https://huggingface.co/datasets/bgspaditya/malicious-600k",
           "url", [RAW / "malicious" / "malicious_600k" / name for name in ("train.csv", "val.csv", "test.csv")], "MIT (README)", "compilation; mapping in README",
           {"0": "benign", "1": "defacement", "2": "malware", "3": "phishing"}, "Its own train/val/test split is ignored: splits are rebuilt across all sources."),
    Source("phiusiil", "PhiUSIIL Phishing URL dataset (UCI 967)", "https://archive.ics.uci.edu/dataset/967",
           "url", [RAW / "mixed" / "phiusiil" / name for name in ("features.csv", "targets.csv")], "CC BY 4.0 (UCI)", "real URLs with page features; legitimate from top sites, phishing from feeds",
           {}, "targets.csv is aligned to features.csv by row. Label meaning decided from the data (labels.py)."),
    Source("ealvaradob_urls", "Phishing dataset, URL part (Hugging Face, ealvaradob)", "https://huggingface.co/datasets/ealvaradob/phishing-dataset",
           "url", [RAW / "mixed" / "ealvaradob_phishing" / "urls.json"], "Apache-2.0 (README)", "compilation; its README says the URLs come from the harisudhan411 Kaggle set",
           {"1": "phishing", "0": "benign"}, "Class-balanced by its author, so its class mix is not natural."),
    Source("ealvaradob_other", "Phishing dataset, other parts (texts, webs, combined)", "https://huggingface.co/datasets/ealvaradob/phishing-dataset",
           "non_url", [RAW / "mixed" / "ealvaradob_phishing" / name for name in ("texts.json", "webs.json", "combined_full.json", "combined_reduced.json")],
           "Apache-2.0", "emails, SMS, HTML pages, and a mix including the URL part", {}, "Not URL data (or duplicates urls.json): audited, not used."),
    Source("phishtank", "PhishTank online-valid feed", "https://data.phishtank.com/data/online-valid.csv", "url",
           [RAW / "malicious" / "phishtank" / "online-valid.csv"], "free with attribution", "threat feed: community-reported, verified, online when downloaded",
           {"verified=yes": "phishing"}, "Downloaded 28 November 2026.", "submission_time per row"),
    Source("openphish", "OpenPhish community feed", "https://openphish.com/feed.txt", "url",
           [RAW / "threat_feeds" / "openphish" / "feed.txt"], "community feed terms", "threat feed: automatic detection, current only", {"listed": "phishing"},
           "No per-row dates.", "about 28 November 2026 (download time)"),
    Source("urlhaus", "URLhaus recent URLs", "https://urlhaus.abuse.ch/downloads/csv_recent/", "url",
           [RAW / "urlhaus" / "recent.csv"], "CC0 (abuse.ch terms in file header)", "threat feed: malware distribution URLs, reported",
           {"malware_download": "malware"}, "Present on disk although the downloader's registry lists URLhaus as failed (410 from another endpoint). Offline URLs stay malicious.",
           "dateadded per row"),
    Source("tranco", "Tranco top 1M domains", "https://tranco-list.eu/", "domain_list",
           [RAW / "benign" / "tranco" / "top-1m.csv.zip", RAW / "benign" / "tranco" / "extracted" / "top-1m.csv"], "free (Tranco terms)",
           "domain popularity ranking, not URLs, not a safety list", {"listed": "unknown"},
           "Popular is not safe: the list includes ad, tracking and abused hosting domains. Used only to name popular domains in the hard-negative analysis."),
    Source("phishing_link_pattern", "Phishing Link Pattern dataset (Hugging Face, darkknight25)", "https://huggingface.co/datasets/darkknight25/Phishing_Link_Pattern_Dataset",
           "url", [RAW / "malicious" / "phishing_link_pattern" / "advanced phishing link pattern dataset.jsonl"], "MIT (README)",
           "synthetic: written examples with descriptions, not observed URLs", {"legitimate": "benign", "phishing": "phishing"},
           "Used only as a labelled synthetic robustness set, never for training or as real-world evidence."),
    Source("iscx_url_2016_features", "ISCX-URL-2016 lexical feature files", "https://www.unb.ca/cic/datasets/url-2016.html", "feature_only",
           ISCX_FILES, "CIC terms", "precomputed lexical features; no URL strings", {}, "Can't train or test a URL-string model. Several files are duplicates."),
    Source("uci_url_reputation", "UCI URL Reputation (ICML-09)", "https://archive.ics.uci.edu/dataset/187", "feature_only",
           [DOWNLOADS / "url+reputation.zip"], "UCI terms", "anonymised SVMlight feature vectors, 2008-09; no URL strings", {},
           "Can't train or test a URL-string model."),
]

BY_ID = {source.id: source for source in SOURCES}
