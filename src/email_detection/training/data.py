"""Loading the email splits. The test split needs a stated purpose, and every read of it is logged, as for the URL model."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import numpy as np
import pyarrow.compute as pc
import pyarrow.parquet as pq

from src.email_detection.data.build import OUT, REPORTS
from src.email_detection.features import FEATURE_NAMES

ACCESS_LOG = REPORTS / "test_access_log.jsonl"
# html_body is left out of the model: 94% of the phishing corpus is HTML mail and 1.3% of the legitimate corpora, so it
# would only say which corpus a message came from. It is still shown as evidence.
MODEL_FEATURES = [name for name in FEATURE_NAMES if name != "html_body"]
MODEL_FEATURE_INDEX = [FEATURE_NAMES.index(name) for name in MODEL_FEATURES]


def load(split: str, *, purpose: str | None = None) -> dict[str, Any]:
    if split == "test":
        if purpose != "final independent evaluation":
            raise PermissionError("The email test split is read only for the final independent evaluation.")
        ACCESS_LOG.parent.mkdir(parents=True, exist_ok=True)
        with ACCESS_LOG.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"at": datetime.now(UTC).isoformat(timespec="seconds"), "purpose": purpose}) + "\n")
    table = pq.read_table(OUT / "messages.parquet")
    table = table.filter(pc.equal(table["split"], split))
    data = {name: table[name].to_pylist() for name in table.column_names}
    data["y"] = np.array([1 if label == "phishing" else 0 for label in data["label"]], dtype=np.int8)
    data["X_eng"] = np.array(data["features"], dtype=np.float32)[:, MODEL_FEATURE_INDEX] if data["features"] else np.zeros((0, len(MODEL_FEATURES)), np.float32)
    return data


def hard_negative_masks(data: dict[str, Any]) -> dict[str, np.ndarray]:
    """Legitimate mail that looks like phishing on the surface."""
    features = np.array(data["features"], dtype=np.float32)
    column = {name: index for index, name in enumerate(FEATURE_NAMES)}
    legit = data["y"] == 0
    return {
        "legitimate_with_links": legit & (features[:, column["n_links"]] > 0),
        "legitimate_with_urgent_or_account_words": legit & ((features[:, column["urgency"]] > 0) | (features[:, column["credentials"]] > 0)),
        "legitimate_with_payment_words": legit & (features[:, column["payment"]] > 0),
        "legitimate_html": legit & (features[:, column["html_body"]] > 0),
        "spamassassin_hard_ham": legit & np.array(["hard_ham" in sub for sub in data["sub_source"]]),
    }
