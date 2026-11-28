"""Phase 11: the independent evaluation on the untouched test split. Run once the model and its lines are final.

    .venv312\\Scripts\\python -m src.url_detection.training.evaluate

Reloads the saved model from disk through the same code the app uses (src/url_detection/inference.py), in this process.
Writes reports/url_pipeline/{evaluation_results.json, confusion_matrix.png} and the raw material for the evaluation, error
and robustness reports. Every read of the test split is logged in test_access_log.jsonl.
"""

from __future__ import annotations

import json
import random
import time
import tracemalloc
from collections import Counter, defaultdict
from typing import Any

import numpy as np

from src.url_detection.data_processing.audit import defang
from src.url_detection.data_processing.common import MODELS, REPORTS, SEED, write_json
from src.url_detection.fusion import HIGH_FLOOR, MODERATE_FLOOR, fuse
from src.url_detection.inference import classifier, default_folder
from src.url_detection.training import metrics
from src.url_detection.training.benchmark import tranco_top
from src.url_detection.training.data import load
from src.url_detection.training.robustness_cases import CASES

WORDS = ("login", "signin", "account", "verify", "secure", "payment", "pay", "update", "auth", "password", "billing", "bank", "wallet")


def confusion_png(counts: dict[str, int], path, title: str) -> None:
    from PIL import Image, ImageDraw, ImageFont

    image = Image.new("RGB", (560, 420), "white")
    draw = ImageDraw.Draw(image)
    try:
        font = ImageFont.truetype("arial.ttf", 16)
        small = ImageFont.truetype("arial.ttf", 13)
    except OSError:
        font = small = ImageFont.load_default()
    draw.text((20, 14), title, fill="black", font=font)
    cells = [("tn", "fp"), ("fn", "tp")]
    total = max(1, sum(counts.values()))
    draw.text((210, 52), "Predicted benign", fill="black", font=small)
    draw.text((385, 52), "Predicted malicious", fill="black", font=small)
    for row, actual in enumerate(("Actually benign", "Actually malicious")):
        draw.text((20, 130 + row * 150), actual, fill="black", font=small)
        for column, key in enumerate(cells[row]):
            value = counts[key]
            share = value / total
            shade = int(255 - 180 * min(1.0, share * 2))
            colour = (shade, shade, 255) if key in ("tn", "tp") else (255, shade, shade)
            x, y = 190 + column * 175, 80 + row * 150
            draw.rectangle([x, y, x + 165, y + 140], fill=colour, outline="black")
            draw.text((x + 12, y + 45), f"{key.upper()}  {value:,}", fill="black", font=font)
            draw.text((x + 12, y + 75), f"{share:.1%} of all", fill="black", font=small)
    image.save(path)


def main() -> None:
    started = time.perf_counter()
    from backend.api.app.address import read_address
    from backend.text.host_kind import POPULAR, USER_CONTENT, VETTED
    from backend.text.url_model import raw_score

    tracemalloc.start()
    model, reason = classifier()
    load_peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    if model is None:
        raise SystemExit(reason)
    test = load("test", purpose="final independent evaluation")
    labels = np.array(test["label"], dtype=np.int8)
    top10k, top100k = tranco_top(10_000), tranco_top(100_000)
    probabilities, legacy_raw, fused, kinds, popular_flags = [], [], [], [], []
    t = time.perf_counter()
    for url in test["url"]:
        address = read_address(url)
        popular = address.kind.kind in (POPULAR, VETTED)
        verdict = model.score(url, popular=popular)
        probabilities.append(verdict.risk_score if verdict.status == "complete" else 0.0)
        legacy_raw.append(raw_score(url) or 0.0)
        fused.append(fuse(address.risk, verdict, unjudgeable=address.unjudgeable, shared_platform=address.kind.kind == USER_CONTENT, popular=popular).risk)
        kinds.append(address.kind.kind)
        popular_flags.append(popular)
    scoring_seconds = time.perf_counter() - t
    p = np.array(probabilities)
    legacy = np.array(legacy_raw)
    app = np.array(fused, dtype=np.float32)
    kinds_arr = np.array(kinds)
    popular_arr = np.array(popular_flags)
    lines = model.thresholds
    high = np.where(popular_arr, lines["popular_high"], lines["high"])
    flagged_high = p >= high
    standalone = metrics.at_threshold(flagged_high.astype(np.float32), labels, 0.5)
    standalone_moderate = metrics.at_threshold((p >= np.where(popular_arr, lines["popular_moderate"], lines["moderate"])).astype(np.float32), labels, 0.5)
    legacy_threshold_valid = json.loads((REPORTS / "baseline_results.json").read_text(encoding="utf-8"))["models"]["E_legacy"]["at_threshold"]["threshold"]

    sources_per_row = [item.split(",") for item in test["sources"]]
    fresh = np.array(test["fresh_only"])
    groups: dict[str, list[int]] = defaultdict(list)
    for row, sources in enumerate(sources_per_row):
        for source in sources:
            groups[source].append(row)

    def subset(mask: np.ndarray) -> dict[str, Any]:
        return {"n": int(mask.sum()), "malicious": int(labels[mask].sum()), **metrics.ranking(p[mask], labels[mask]),
                "standalone_high": metrics.at_threshold(flagged_high[mask].astype(np.float32), labels[mask], 0.5),
                "app_high": metrics.at_threshold(app[mask], labels[mask], HIGH_FLOOR), "app_moderate_or_above": metrics.at_threshold(app[mask], labels[mask], MODERATE_FLOOR),
                "current_app_model_at_its_validation_line": metrics.at_threshold(legacy[mask], labels[mask], legacy_threshold_valid)}

    keys = test["url_key"]
    domains = test["registered_domain"]
    has_word = np.array([any(word in key for word in WORDS) for key in keys])
    hard_negative_sets = {
        "popular_domain_with_sensitive_words": (labels == 0) & np.array([d in top10k for d in domains]) & has_word,
        "any_benign_with_sensitive_words": (labels == 0) & has_word,
        "benign_shortened_links": (labels == 0) & (kinds_arr == "shortener"),
        "benign_long_urls_over_150_chars": (labels == 0) & np.array([len(u) > 150 for u in test["url"]]),
        "benign_on_shared_platforms": (labels == 0) & (kinds_arr == "user_content"),
    }
    hard_positive_sets = {
        "malicious_on_top100k_domains": (labels == 1) & np.array([d in top100k for d in domains]),
        "malicious_short_without_sensitive_words": (labels == 1) & ~has_word & np.array([len(k) < 35 for k in keys]) & ~np.array(["/" in k for k in keys]),
        "malicious_https_from_current_feeds": (labels == 1) & fresh & np.array([u.casefold().startswith("https://") for u in test["url"]]),
        "malicious_on_shared_platforms": (labels == 1) & (kinds_arr == "user_content"),
    }

    def flagged_share(mask: np.ndarray, scores: np.ndarray, line: float | np.ndarray) -> float | None:
        line_values = line[mask] if isinstance(line, np.ndarray) else line
        return round(float((scores[mask] >= line_values).mean()), 4) if mask.any() else None

    def hard_rows(sets: dict[str, np.ndarray]) -> dict[str, Any]:
        return {name: {"n": int(mask.sum()), "standalone_high": flagged_share(mask, p, high), "app_high": flagged_share(mask, app, HIGH_FLOOR),
                       "app_moderate_or_above": flagged_share(mask, app, MODERATE_FLOOR), "current_app_model": flagged_share(mask, legacy, legacy_threshold_valid)}
                for name, mask in sets.items()}

    # Speed and memory, scoring one URL at a time as a request would.
    sample = test["url"][:2000]
    tracemalloc.start()
    t = time.perf_counter()
    for url in sample:
        model.score(url)
    per_url_ms = (time.perf_counter() - t) * 1000 / len(sample)
    score_peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()

    # Error analysis on the app's High decisions.
    rng = random.Random(SEED)
    fp_rows = [row for row in range(len(labels)) if labels[row] == 0 and app[row] >= HIGH_FLOOR]
    fn_rows = [row for row in range(len(labels)) if labels[row] == 1 and app[row] < MODERATE_FLOOR]

    def pattern(rows: list[int]) -> dict[str, Any]:
        lengths = Counter("<30" if len(keys[r]) < 30 else "30-59" if len(keys[r]) < 60 else "60-119" if len(keys[r]) < 120 else "120+" for r in rows)
        return {"n": len(rows), "category": dict(Counter(test["category"][r] for r in rows).most_common()),
                "first_source": dict(Counter(min(sources_per_row[r]) for r in rows).most_common()),
                "host_kind": dict(Counter(kinds[r] for r in rows).most_common()), "length": dict(lengths),
                "has_sensitive_word": sum(bool(has_word[r]) for r in rows), "bare_domain": sum("/" not in keys[r] and "?" not in keys[r] for r in rows),
                "top_tlds": dict(Counter(keys[r].split("/")[0].split("?")[0].rsplit(".", 1)[-1] for r in rows).most_common(10)),
                "top_domains": dict(Counter(domains[r] for r in rows).most_common(10))}

    errors = {"false_positives_app_high": pattern(fp_rows), "false_negatives_app_below_moderate": pattern(fn_rows),
              "false_positive_samples": [defang(keys[r]) + f"  (p={p[r]:.3f}, {test['sources'][r]})" for r in rng.sample(fp_rows, min(40, len(fp_rows)))],
              "false_negative_samples": [defang(keys[r]) + f"  (p={p[r]:.3f}, {test['category'][r]}, {test['sources'][r]})" for r in rng.sample(fn_rows, min(40, len(fn_rows)))]}

    # Synthetic robustness: the labelled synthetic set, and the hand-written cases. Neither is real-world evidence.
    synthetic = load("synthetic_robustness", columns=["url", "label"])
    synthetic_p = np.array([model.score(url).risk_score or 0.0 for url in synthetic["url"]])
    synthetic_labels = np.array(synthetic["label"], dtype=np.int8)
    case_rows = []
    for url, expected, probe in CASES:
        try:
            address = read_address(url)
            popular = address.kind.kind in (POPULAR, VETTED)
            verdict = model.score(url, popular=popular)
            app_risk = fuse(address.risk, verdict, unjudgeable=address.unjudgeable, shared_platform=address.kind.kind == USER_CONTENT, popular=popular).risk
            outcome = "high" if app_risk >= HIGH_FLOOR else "moderate" if app_risk >= MODERATE_FLOOR else "none"
            case_rows.append({"url": defang(url[:90]), "probe": probe, "expected": expected, "status": verdict.status, "model_score": verdict.risk_score,
                              "model_level": verdict.level, "host_kind": address.kind.kind, "app_link_level": outcome, "crashed": False})
        except Exception as exc:  # noqa: BLE001 - A crash is a finding, recorded rather than raised.
            case_rows.append({"url": defang(url[:90]), "probe": probe, "expected": expected, "crashed": True, "error": type(exc).__name__})

    results = {
        "model": model.version, "model_folder": str(default_folder()), "evaluated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "test_rows": int(labels.size), "test_malicious": int(labels.sum()), "thresholds": lines,
        "overall": {**metrics.ranking(p, labels), "standalone_high": standalone, "standalone_moderate": standalone_moderate,
                    "calibration": {key: value for key, value in metrics.calibration(p, labels).items() if key != "bins"},
                    "app_high": metrics.at_threshold(app, labels, HIGH_FLOOR), "app_moderate_or_above": metrics.at_threshold(app, labels, MODERATE_FLOOR),
                    "current_app_model": {**metrics.ranking(legacy, labels), "at_its_validation_line": metrics.at_threshold(legacy, labels, legacy_threshold_valid)}},
        "per_category": {category: subset(np.array([c == category for c in test["category"]]) | (labels == 0) if category != "benign" else (labels == 0))
                         for category in ("phishing", "malware", "defacement")},
        "per_source": {source: subset(np.isin(np.arange(len(labels)), rows)) for source, rows in groups.items() if len(rows) >= 30},
        "current_feeds_only_new_domains": subset(fresh),
        "older_sources_only": subset(~fresh),
        "by_host_kind": {kind: {"n": int((kinds_arr == kind).sum()), "app_high": metrics.at_threshold(app[kinds_arr == kind], labels[kinds_arr == kind], HIGH_FLOOR)}
                         for kind in sorted(set(kinds))},
        "hard_negatives": hard_rows(hard_negative_sets), "hard_positives": hard_rows(hard_positive_sets),
        "speed": {"single_url_ms_pure_python": round(per_url_ms, 3), "whole_test_seconds_with_app_reading": round(scoring_seconds, 1)},
        "memory": {"weights_file_bytes": (default_folder() / "model.npz").stat().st_size, "python_peak_bytes_loading": load_peak,
                   "python_peak_bytes_scoring_2000": score_peak},
        "errors": errors,
        "synthetic_link_pattern": {"n": int(synthetic_labels.size), **metrics.ranking(synthetic_p, synthetic_labels),
                                   "at_high": metrics.at_threshold(synthetic_p, synthetic_labels, lines["high"])},
        "robustness_cases": case_rows,
        "seconds": round(time.perf_counter() - started),
    }
    confusion_png({key: results["overall"]["app_high"][key] for key in ("tn", "fp", "fn", "tp")}, REPORTS / "confusion_matrix.png",
                  f"App link risk at High, independent test ({labels.size:,} URLs)")
    write_json(REPORTS / "evaluation_results.json", results)
    print(json.dumps({k: results[k] for k in ("test_rows", "test_malicious")} | {"overall": results["overall"]}, indent=1, default=str))
    _ = MODELS


if __name__ == "__main__":
    main()
