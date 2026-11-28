"""Loading the splits. Reading the independent test split needs a stated purpose, and every read is logged.

Training, tuning, calibration, threshold choice and model selection use train and validation only. The test split is
read only by evaluate.py, once the model is final; reports/url_pipeline/test_access_log.jsonl shows each read.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

import pyarrow.parquet as pq

from src.url_detection.data_processing.common import PROCESSED, REPORTS, SEED

SPLITS = PROCESSED / "splits"
COLUMNS = ["url", "url_key", "host", "registered_domain", "label", "category", "sources", "fresh_only"]
ACCESS_LOG = REPORTS / "test_access_log.jsonl"


def load(name: str, *, purpose: str | None = None, columns: list[str] | None = None) -> dict[str, list[Any]]:
    if name == "test":
        if purpose != "final independent evaluation":
            raise PermissionError("The test split is read only for the final independent evaluation.")
        ACCESS_LOG.parent.mkdir(parents=True, exist_ok=True)
        with ACCESS_LOG.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"at": datetime.now(UTC).isoformat(timespec="seconds"), "purpose": purpose}) + "\n")
    table = pq.read_table(SPLITS / f"{name}.parquet", columns=columns or COLUMNS)
    return {column: table[column].to_pylist() for column in table.column_names}


def primary_source(sources: str) -> str:
    return min(sources.split(","))


def stratified_sample(data: dict[str, list[Any]], size: int) -> list[int]:
    """Indices of a deterministic sample with the label and source mix of the whole. Picked by hashing each URL, so the
    same rows are chosen on every run and for every model."""
    total = len(data["url_key"])
    if size >= total:
        return list(range(total))
    share = size / total
    out = []
    for index, key in enumerate(data["url_key"]):
        value = int.from_bytes(hashlib.blake2b(f"{SEED}:sample:{key}".encode(), digest_size=4).digest(), "big") / 2**32
        if value < share:
            out.append(index)
    return out
