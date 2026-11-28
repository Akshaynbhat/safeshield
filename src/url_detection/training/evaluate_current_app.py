"""Supplement to evaluate.py: the app's link risk from the address alone as it was before the new classifier.

    .venv312\\Scripts\\python -m src.url_detection.training.evaluate_current_app

evaluate.py reported the older model's raw score at its own line, not the app's link risk with its host rules. This reads
the same frozen test split once more (the read is logged) to give the before-and-after on equal terms. Nothing is tuned:
no line, rule or weight is chosen from it. Writes reports/url_pipeline/current_app_test_baseline.json.
"""

from __future__ import annotations

import json
import time
from collections import defaultdict
from typing import Any

import numpy as np

from src.url_detection.data_processing.common import REPORTS, write_json
from src.url_detection.fusion import HIGH_FLOOR, MODERATE_FLOOR
from src.url_detection.training import metrics
from src.url_detection.training.data import load


def main() -> None:
    from backend.api.app.address import read_address

    started = time.perf_counter()
    test = load("test", purpose="final independent evaluation")
    labels = np.array(test["label"], dtype=np.int8)
    risk, kinds = [], []
    for url in test["url"]:
        address = read_address(url)
        risk.append(address.risk)
        kinds.append(address.kind.kind)
    before = np.array(risk, dtype=np.float32)
    kinds_arr = np.array(kinds)
    fresh = np.array(test["fresh_only"])

    def rates(mask: np.ndarray) -> dict[str, Any]:
        return {"n": int(mask.sum()), "malicious": int(labels[mask].sum()),
                "high": metrics.at_threshold(before[mask], labels[mask], HIGH_FLOOR),
                "moderate_or_above": metrics.at_threshold(before[mask], labels[mask], MODERATE_FLOOR)}

    def mask_of(rows: list[int]) -> np.ndarray:
        mask = np.zeros(labels.size, dtype=bool)
        mask[rows] = True
        return mask

    groups: dict[str, list[int]] = defaultdict(list)
    for row, sources in enumerate(test["sources"]):
        for source in sources.split(","):
            groups[source].append(row)
    after = json.loads((REPORTS / "evaluation_results.json").read_text(encoding="utf-8"))
    results = {
        "what": "App link risk from the address alone before the new classifier (address.read_address), on the test split",
        "lines": {"high": HIGH_FLOOR, "moderate": MODERATE_FLOOR},
        "overall": rates(np.ones_like(labels, dtype=bool)),
        "per_category": {category: rates(np.array([c == category for c in test["category"]]) | (labels == 0))
                         for category in ("phishing", "malware", "defacement")},
        "per_source": {source: rates(mask_of(rows)) for source, rows in sorted(groups.items())},
        "current_feeds_only_new_domains": rates(fresh),
        "older_sources_only": rates(~fresh),
        "by_host_kind": {kind: rates(kinds_arr == kind) for kind in sorted(set(kinds))},
        "with_classifier_from": "reports/url_pipeline/evaluation_results.json (run 2)",
        "with_classifier_overall": {"high": after["overall"]["app_high"], "moderate_or_above": after["overall"]["app_moderate_or_above"]},
        "seconds": round(time.perf_counter() - started),
    }
    write_json(REPORTS / "current_app_test_baseline.json", results)
    overall = results["overall"]
    print("before High", overall["high"]["recall"], overall["high"]["false_positive_rate"], "Mod+", overall["moderate_or_above"]["recall"], overall["moderate_or_above"]["false_positive_rate"])


if __name__ == "__main__":
    main()
