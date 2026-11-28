"""Phase 8: compare URL classifiers on the same training sample and the same validation split. The test split isn't read.

    .venv312\\Scripts\\python -m src.url_detection.training.benchmark [--sample 300000]

A  character 3-5-gram TF-IDF (hashed) + logistic regression (SGD)
B  the same features + linear SVM
C  LightGBM on engineered URL features
D  A's features and the engineered features together + logistic regression
E  the link model the app uses today (backend/text/url_model.py), as it stands, for reference

Every model reads the normalised address (no scheme, no "www.", no closing slash), because how a source wrote URLs
differs by label (data_quality_report.md) and a model would learn the source instead of the URL.
"""

from __future__ import annotations

import argparse
import gc
import json
import math
import time
import tracemalloc
from typing import Any

import numpy as np

from src.url_detection.data_processing.common import REPORTS, SEED, write_json
from src.url_detection.features import char_hashing as ch
from src.url_detection.features.url_features import (
    FEATURE_NAMES,
    SCHEME_FEATURES,
    extract,
)
from src.url_detection.training import metrics
from src.url_detection.training.data import load, primary_source, stratified_sample

ENGINEERED = [name for name in FEATURE_NAMES if name not in SCHEME_FEATURES]
TARGET_FPR = 0.01


def hashed(texts: list[str]):
    from sklearn.feature_extraction.text import HashingVectorizer

    vectorizer = HashingVectorizer(analyzer="char", ngram_range=(ch.MIN_N, ch.MAX_N), n_features=ch.N_FEATURES,
                                   alternate_sign=False, lowercase=False, norm=None, dtype=np.float32)
    return vectorizer.transform(texts)


def engineered(texts: list[str]) -> np.ndarray:
    out = np.empty((len(texts), len(ENGINEERED)), dtype=np.float32)
    for row, text in enumerate(texts):
        values = extract(text)
        out[row] = [values[name] for name in ENGINEERED]
    return out


def scale(matrix: np.ndarray) -> np.ndarray:
    return np.log1p(np.maximum(matrix, 0)).astype(np.float32)


def hard_negative_mask(data: dict[str, list[Any]], top: set[str]) -> np.ndarray:
    words = ("login", "signin", "account", "verify", "secure", "payment", "pay", "update", "auth", "password", "billing")
    return np.array([label == 0 and domain in top and any(word in key for word in words)
                     for label, domain, key in zip(data["label"], data["registered_domain"], data["url_key"], strict=True)])


def tranco_top(limit: int) -> set[str]:
    from src.url_detection.data_processing.sources import READERS

    out = set()
    for rank, domain, _label, _extra in READERS["tranco"]():
        if int(rank) > limit:
            break
        out.add(domain.casefold())
    return out


def evaluate(name: str, scores: np.ndarray, valid: dict[str, list[Any]], labels: np.ndarray, hard: np.ndarray, extra: dict[str, Any]) -> dict[str, Any]:
    threshold = metrics.threshold_for_fpr(scores, labels, TARGET_FPR)
    out = {
        "model": name, **metrics.summary(scores, labels, threshold),
        "per_category": metrics.by_group(scores, labels, valid["category"], threshold),
        "per_source": metrics.by_group(scores, labels, [primary_source(item) for item in valid["sources"]], threshold),
        "hard_negatives": {"n": int(hard.sum()), "false_positive_rate": round(float((scores[hard] >= threshold).mean()), 4) if hard.any() else None},
        **extra,
    }
    print(f"{name:40} PR-AUC {out['pr_auc']}  recall@FPR1% {out['at_threshold']['recall']}  hard-neg FPR {out['hard_negatives']['false_positive_rate']}", flush=True)
    return out


def single_latency(function, texts: list[str], repeat: int = 300) -> float:
    started = time.perf_counter()
    for text in texts[:repeat]:
        function(text)
    return round((time.perf_counter() - started) * 1000 / min(repeat, len(texts)), 3)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample", type=int, default=300_000)
    args = parser.parse_args()
    started = time.perf_counter()
    train = load("train")
    picked = stratified_sample(train, args.sample)
    train = {key: [values[i] for i in picked] for key, values in train.items()}
    valid = load("validation")
    y_train = np.array(train["label"], dtype=np.int8)
    y_valid = np.array(valid["label"], dtype=np.int8)
    top = tranco_top(10_000)
    hard = hard_negative_mask(valid, top)
    print(f"train sample {len(y_train)} ({y_train.mean():.3f} malicious), validation {len(y_valid)} ({y_valid.mean():.3f}), hard negatives {int(hard.sum())}", flush=True)
    results: dict[str, Any] = {"train_sample": len(y_train), "validation": len(y_valid), "target_fpr": TARGET_FPR, "seed": SEED, "models": {}}

    t = time.perf_counter()
    from sklearn.feature_extraction.text import TfidfTransformer

    x_train_counts, x_valid_counts = hashed(train["url_key"]), hashed(valid["url_key"])
    tfidf = TfidfTransformer(sublinear_tf=True)
    x_train = tfidf.fit_transform(x_train_counts).astype(np.float32)
    x_valid = tfidf.transform(x_valid_counts).astype(np.float32)
    del x_train_counts, x_valid_counts
    gc.collect()
    vector_seconds = round(time.perf_counter() - t, 1)
    print(f"char TF-IDF built in {vector_seconds} s, nnz train {x_train.nnz}", flush=True)
    idf = tfidf.idf_.astype(np.float32)

    from sklearn.linear_model import SGDClassifier
    from sklearn.svm import LinearSVC

    best: dict[str, Any] = {}
    for alpha in (1e-6, 3e-6, 1e-5):
        t = time.perf_counter()
        model = SGDClassifier(loss="log_loss", alpha=alpha, max_iter=15, tol=1e-4, random_state=SEED, average=True)
        model.fit(x_train, y_train)
        seconds = time.perf_counter() - t
        scores = model.predict_proba(x_valid)[:, 1]
        coef, bias = model.coef_[0].astype(np.float32), float(model.intercept_[0])
        latency = single_latency(lambda text, c=coef, b=bias: b + sum(c[i] * v for i, v in ch.tfidf(text, idf).items()), valid["url_key"])
        result = evaluate(f"A char-TFIDF + logistic (alpha {alpha:g})", scores, valid, y_valid, hard,
                          {"train_seconds": round(seconds + vector_seconds, 1), "single_url_ms_pure_python": latency, "artifact_bytes": coef.nbytes + idf.nbytes})
        results["models"][f"A_alpha_{alpha:g}"] = result
        if not best.get("A") or result["at_threshold"]["recall"] > best["A"]["at_threshold"]["recall"]:
            best["A"] = result
    for c_value in (0.1, 0.5):
        t = time.perf_counter()
        svm = LinearSVC(C=c_value, random_state=SEED, max_iter=2000)
        svm.fit(x_train, y_train)
        seconds = time.perf_counter() - t
        scores = svm.decision_function(x_valid)
        results["models"][f"B_C_{c_value:g}"] = evaluate(f"B char-TFIDF + linear SVM (C {c_value:g})", scores, valid, y_valid, hard,
                                                        {"train_seconds": round(seconds + vector_seconds, 1), "artifact_bytes": int(svm.coef_.size * 4 + idf.nbytes)})
        del svm

    t = time.perf_counter()
    f_train, f_valid = engineered(train["url_key"]), engineered(valid["url_key"])
    feature_seconds = round(time.perf_counter() - t, 1)
    print(f"engineered features in {feature_seconds} s", flush=True)
    import lightgbm as lgb

    t = time.perf_counter()
    booster = lgb.train(
        {"objective": "binary", "learning_rate": 0.05, "num_leaves": 63, "min_data_in_leaf": 50, "feature_fraction": 0.9, "bagging_fraction": 0.8,
         "bagging_freq": 1, "seed": SEED, "verbose": -1, "num_threads": 6},
        lgb.Dataset(f_train, y_train, feature_name=ENGINEERED), num_boost_round=2000,
        valid_sets=[lgb.Dataset(f_valid, y_valid, feature_name=ENGINEERED)], callbacks=[lgb.early_stopping(50, verbose=False)],
    )
    seconds = time.perf_counter() - t
    scores = booster.predict(f_valid, num_iteration=booster.best_iteration)
    gain = dict(zip(ENGINEERED, booster.feature_importance("gain").tolist(), strict=True))
    tracemalloc.start()
    latency = single_latency(lambda text: booster.predict(np.array([[extract(text)[n] for n in ENGINEERED]], dtype=np.float32)), valid["url_key"], 200)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    results["models"]["C_lightgbm"] = evaluate("C LightGBM on engineered features", scores, valid, y_valid, hard, {
        "train_seconds": round(seconds + feature_seconds, 1), "best_iteration": booster.best_iteration, "single_url_ms": latency,
        "single_url_peak_python_bytes": peak, "top_features_by_gain": dict(sorted(gain.items(), key=lambda kv: -kv[1])[:12]),
    })

    from scipy.sparse import csr_matrix, hstack

    t = time.perf_counter()
    combined_train = hstack([x_train, csr_matrix(scale(f_train))]).tocsr()
    combined_valid = hstack([x_valid, csr_matrix(scale(f_valid))]).tocsr()
    for alpha in (3e-6, 1e-5):
        model = SGDClassifier(loss="log_loss", alpha=alpha, max_iter=15, tol=1e-4, random_state=SEED, average=True)
        model.fit(combined_train, y_train)
        scores = model.predict_proba(combined_valid)[:, 1]
        results["models"][f"D_alpha_{alpha:g}"] = evaluate(f"D char-TFIDF + engineered, logistic (alpha {alpha:g})", scores, valid, y_valid, hard,
                                                           {"train_seconds": round(time.perf_counter() - t + vector_seconds + feature_seconds, 1)})
    del combined_train, combined_valid
    gc.collect()

    from backend.text import url_model

    t = time.perf_counter()
    legacy = np.array([url_model.raw_score(url) or 0.0 for url in valid["url"]], dtype=np.float32)
    results["models"]["E_legacy"] = evaluate("E current app URL model (reference)", legacy, valid, y_valid, hard, {
        "note": "Trained 25 Nov on PhreshPhish, PhishTank (to 25 Nov 2026), Phishing.Database and Common Crawl; some validation URLs may be in its training data.",
        "single_url_ms": round((time.perf_counter() - t) * 1000 / len(legacy), 3),
    })
    results["seconds"] = round(time.perf_counter() - started)
    write_json(REPORTS / "baseline_results.json", results)
    print(json.dumps({key: {"pr_auc": value["pr_auc"], "recall@1%": value["at_threshold"]["recall"], "hard_neg_fpr": value["hard_negatives"]["false_positive_rate"]}
                      for key, value in results["models"].items()}, indent=1))
    _ = math


if __name__ == "__main__":
    main()
