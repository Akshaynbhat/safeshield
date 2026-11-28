"""Phases 9 and 10: train the selected model on the full training split, calibrate it and choose thresholds on validation.

    .venv312\\Scripts\\python -m src.url_detection.training.train

Model: character 3-5-gram TF-IDF (2^20 hashed features) + logistic regression (SGD, averaged), selected in Phase 8
(model_selection.md). Writes models/url_detection/<version>/ (weights in model.npz, never over an existing version) and
reports/url_pipeline/{training_metrics.json, training_report.md}. The test split is not read.
"""

from __future__ import annotations

import gc
import json
import platform
import time
from datetime import UTC, datetime
from typing import Any

import numpy as np

from src.url_detection.data_processing.common import (
    MODELS,
    PROCESSED,
    REPORTS,
    SEED,
    sha256,
    write_json,
)
from src.url_detection.features import char_hashing as ch
from src.url_detection.training import metrics
from src.url_detection.training.benchmark import hashed, tranco_top
from src.url_detection.training.data import load, primary_source

VERSION = "url-charlr-2026.11.28"
ALPHAS = (3e-7, 1e-6)
EPOCHS = 20
HIGH_FPR, MODERATE_FPR = 0.01, 0.04


def popular_mask(domains: list[str], top: set[str]) -> np.ndarray:
    return np.array([domain in top for domain in domains])


def platt(margins: np.ndarray, labels: np.ndarray) -> tuple[float, float]:
    from sklearn.linear_model import LogisticRegression

    model = LogisticRegression(C=1e6, max_iter=1000)
    model.fit(margins.reshape(-1, 1), labels)
    return float(model.coef_[0][0]), float(model.intercept_[0])


def main() -> None:
    target = MODELS / VERSION
    if (target / "model.npz").exists():
        raise SystemExit(f"{target} exists. A trained version is never overwritten; change VERSION.")
    started = time.perf_counter()
    import sklearn
    from sklearn.feature_extraction.text import TfidfTransformer
    from sklearn.linear_model import SGDClassifier

    train = load("train", columns=["url_key", "label"])
    y_train = np.array(train["label"], dtype=np.int8)
    t = time.perf_counter()
    tfidf = TfidfTransformer(sublinear_tf=True)
    x_train = tfidf.fit_transform(hashed(train["url_key"])).astype(np.float32)
    del train
    gc.collect()
    vector_seconds = time.perf_counter() - t
    print(f"train {x_train.shape[0]} rows, nnz {x_train.nnz}, vectorised in {vector_seconds:.0f} s", flush=True)
    valid = load("validation")
    y_valid = np.array(valid["label"], dtype=np.int8)
    x_valid = tfidf.transform(hashed(valid["url_key"])).astype(np.float32)

    candidates: dict[str, Any] = {}
    best = None
    for alpha in ALPHAS:
        t = time.perf_counter()
        model = SGDClassifier(loss="log_loss", alpha=alpha, max_iter=EPOCHS, tol=1e-5, random_state=SEED, average=True)
        model.fit(x_train, y_train)
        seconds = time.perf_counter() - t
        margins = model.decision_function(x_valid)
        threshold = metrics.threshold_for_fpr(margins, y_valid, HIGH_FPR)
        result = {"alpha": alpha, "epochs_run": int(model.n_iter_), "seconds": round(seconds, 1), **metrics.summary(margins, y_valid, threshold)}
        candidates[f"alpha_{alpha:g}"] = result
        print(f"alpha {alpha:g}: PR-AUC {result['pr_auc']} recall@1% {result['at_threshold']['recall']} ({seconds:.0f} s)", flush=True)
        key = (result["at_threshold"]["recall"], result["pr_auc"])
        if best is None or key > best[0]:
            best = (key, alpha, model, margins, seconds)
    assert best is not None
    _, alpha, model, margins, fit_seconds = best
    del x_train
    gc.collect()

    # Calibration: fitted on one half of validation (by domain hash), checked on the other, so the check isn't on the
    # data the fit saw. Thresholds then come from the whole validation split, on the calibrated scale.
    halves = np.array([hash_half(domain) for domain in valid["registered_domain"]])
    a, b = platt(margins[halves == 0], y_valid[halves == 0])
    probabilities = 1 / (1 + np.exp(-(a * margins + b)))
    raw_probabilities = 1 / (1 + np.exp(-margins))
    calibration = {
        "method": "Platt scaling on the model's margin, fitted on half of validation",
        "platt": {"a": a, "b": b},
        "held_out_half_uncalibrated": metrics.calibration(raw_probabilities[halves == 1], y_valid[halves == 1]),
        "held_out_half_calibrated": metrics.calibration(probabilities[halves == 1], y_valid[halves == 1]),
        "note": "Calibrated where about half the validation URLs are malicious. It is not the chance that a URL a person receives is "
                "malicious, which depends on how common malicious URLs are among those they see.",
    }
    top = tranco_top(10_000)
    popular = popular_mask(valid["registered_domain"], top)
    high = metrics.threshold_for_fpr(probabilities, y_valid, HIGH_FPR)
    moderate = metrics.threshold_for_fpr(probabilities, y_valid, MODERATE_FPR)
    # Popular domains host many genuine login and payment pages; a stricter line keeps them to the same false-positive rate.
    popular_high = max(high, metrics.threshold_for_fpr(probabilities[popular], y_valid[popular], HIGH_FPR)) if (popular & (y_valid == 0)).sum() >= 200 else high
    popular_moderate = max(moderate, metrics.threshold_for_fpr(probabilities[popular], y_valid[popular], MODERATE_FPR)) if (popular & (y_valid == 0)).sum() >= 200 else moderate
    thresholds = {
        "high": round(high, 6), "moderate": round(moderate, 6), "popular_high": round(popular_high, 6), "popular_moderate": round(popular_moderate, 6),
        "chosen_on": "validation", "rule": f"high: at most {HIGH_FPR:.0%} of validation benign URLs reach it; moderate: {MODERATE_FPR:.0%}. "
                                          "Popular domains (Tranco top 10k) get lines set the same way on their own benign URLs.",
    }
    validation = {
        "overall": metrics.summary(probabilities, y_valid, high),
        "at_moderate": metrics.at_threshold(probabilities, y_valid, moderate),
        "popular_domain_benign": {"n": int((popular & (y_valid == 0)).sum()),
                                  "false_positive_rate_at_global_high": round(float((probabilities[popular & (y_valid == 0)] >= high).mean()), 4),
                                  "false_positive_rate_at_popular_high": round(float((probabilities[popular & (y_valid == 0)] >= popular_high).mean()), 4)},
        "per_category": metrics.by_group(probabilities, y_valid, valid["category"], high),
        "per_source": metrics.by_group(probabilities, y_valid, [primary_source(item) for item in valid["sources"]], high),
    }

    target.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(target / "model.npz", idf=tfidf.idf_.astype(np.float32), coef=model.coef_[0].astype(np.float32),
                        intercept=np.array([model.intercept_[0]], dtype=np.float32), platt=np.array([a, b], dtype=np.float64))
    import lightgbm
    import pyarrow

    manifest = json.loads((PROCESSED / "splits" / "split_manifest.json").read_text(encoding="utf-8"))
    metadata = {
        "version": VERSION, "created_at": datetime.now(UTC).isoformat(timespec="seconds"), "status": "candidate",
        "model": "character 3-5-gram TF-IDF (hashed, 2^20) + logistic regression (SGD, log loss, averaged)",
        "input": "normalised address: backend.text.url_model.normalize, host + path + query, lower case, no scheme, no www., no closing slash",
        "vectorizer": {"analyzer": "char", "ngram_range": [ch.MIN_N, ch.MAX_N], "n_features": ch.N_FEATURES, "alternate_sign": False,
                       "lowercase": False, "sublinear_tf": True, "norm": "l2", "hash": "MurmurHash3 x86 32, seed 0 (src/url_detection/features/char_hashing.py)"},
        "hyperparameters": {"alpha": alpha, "epochs_max": EPOCHS, "tol": 1e-5, "average": True, "seed": SEED, "candidates": list(ALPHAS)},
        "thresholds": thresholds, "calibration": {"platt": {"a": a, "b": b}},
        "dataset": {"split_manifest": manifest, "train_rows": int(y_train.size), "train_malicious": int(y_train.sum()),
                    "validation_rows": int(y_valid.size), "label_policy": "reports/url_pipeline/label_mapping.md"},
        "weights_sha256": sha256(target / "model.npz"),
        "environment": {"python": platform.python_version(), "numpy": np.__version__, "scikit-learn": sklearn.__version__,
                        "pyarrow": pyarrow.__version__, "lightgbm": lightgbm.__version__, "machine": platform.platform(), "processor": platform.processor()},
        "training_seconds": {"vectorising": round(vector_seconds, 1), "fitting_selected": round(fit_seconds, 1), "total": round(time.perf_counter() - started, 1)},
        "hardware_note": "Trained on the CPU: a linear model on sparse features gains nothing from the RTX 4050.",
    }
    write_json(target / "metadata.json", metadata)
    write_json(REPORTS / "training_metrics.json", {"version": VERSION, "candidates": candidates, "selected_alpha": alpha, "calibration": calibration,
                                                   "thresholds": thresholds, "validation": validation})
    print(json.dumps({"version": VERSION, "alpha": alpha, "thresholds": thresholds, "validation_overall": validation["overall"],
                      "popular": validation["popular_domain_benign"], "ece_before_after": (calibration["held_out_half_uncalibrated"]["ece"], calibration["held_out_half_calibrated"]["ece"])}, indent=1))


def hash_half(domain: str) -> int:
    import hashlib

    return hashlib.blake2b(f"{SEED}:calibration:{domain}".encode(), digest_size=1).digest()[0] % 2


if __name__ == "__main__":
    main()
