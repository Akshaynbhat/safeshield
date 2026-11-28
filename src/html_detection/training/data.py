"""Loading the website HTML splits. The test split needs a stated purpose and every read is logged."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import numpy as np
import pyarrow.compute as pc
import pyarrow.parquet as pq

from src.html_detection.data.build import OUT, REPORTS
from src.html_detection.features import BRANDS, FEATURE_NAMES

ACCESS_LOG = REPORTS / "test_access_log.jsonl"
COLUMNS = ["id", "url", "label", "source", "target", "date", "lang", "domain", "text", "markup", "features", "split", "seen_group", "url_hidden", "group", "title"]


def load(split: str, *, purpose: str | None = None) -> dict[str, Any]:
    if split == "test":
        if purpose != "final independent evaluation":
            raise PermissionError("The HTML test split is read only for the final independent evaluation.")
        ACCESS_LOG.parent.mkdir(parents=True, exist_ok=True)
        with ACCESS_LOG.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"at": datetime.now(UTC).isoformat(timespec="seconds"), "purpose": purpose}) + "\n")
    table = pq.read_table(OUT / "pages.parquet", columns=COLUMNS)
    table = table.filter(pc.equal(table["split"], split))
    data = {name: table[name].to_pylist() for name in table.column_names}
    data["y"] = np.array([1 if label == "phishing" else 0 for label in data["label"]], dtype=np.int8)
    data["X_eng"] = np.array(data["features"], dtype=np.float32).reshape(-1, len(FEATURE_NAMES))
    return data


def hard_masks(data: dict[str, Any]) -> dict[str, np.ndarray]:
    """Genuine pages that look like phishing on the surface, and phishing that doesn't."""
    X = data["X_eng"]
    col = {name: index for index, name in enumerate(FEATURE_NAMES)}
    legit, phish = data["y"] == 0, data["y"] == 1
    titles = [str(title or "").casefold() for title in data["title"]]
    branded = np.array([any(brand in title for brand in BRANDS) for title in titles])
    login = (X[:, col["password_inputs"]] > 0)
    return {
        "legitimate_with_password_field": legit & login,
        "legitimate_login_words": legit & (X[:, col["credential_words"]] >= 3),
        "legitimate_branded_title": legit & branded,
        "legitimate_on_free_hosts": legit & (X[:, col["free_host"]] > 0),
        "legitimate_address_hidden": legit & np.array(data["url_hidden"]),
        "phishing_without_password_field": phish & ~login,
        "phishing_address_hidden": phish & np.array(data["url_hidden"]),
        "phishing_non_english": phish & np.array([(lang or "en") != "en" for lang in data["lang"]]),
    }
