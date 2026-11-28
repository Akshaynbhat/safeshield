"""Train the chosen website HTML model, calibrate it and set its lines, on train and validation only.

    .venv312\\Scripts\\python -m src.html_detection.training.train [--no-markup]

Chosen in baseline_results.json: a stacked hybrid.
- text model: word 1-2-gram + character 3-5-gram TF-IDF of the page's text, logistic regression (C 8);
- markup model: TF-IDF of class / id / input names, script and form-target files, logistic regression (C 4);
- LightGBM on the 54 structural features plus both models' scores. On train those scores are out-of-fold (5 folds by
  group), so the booster never learns from a text model that saw the same domain or kit;
- Platt scaling on one half of validation (by group); High at most 1% of validation genuine pages, Moderate at most 3%.
Saves models/html_detection/<version>/{model.npz, trees.json.gz, metadata.json} (refuses to overwrite).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import platform
import time
from datetime import UTC, datetime
from typing import Any

import numpy as np
from scipy import sparse
from sklearn.linear_model import LogisticRegression

from src.html_detection.data.build import OUT, REPORTS, SEED
from src.html_detection.features import FEATURE_NAMES
from src.html_detection.training.benchmark import (
    lgbm,
    markup_vectorizer,
    oof_text_scores,
    text_vectorizers,
)
from src.html_detection.training.data import hard_masks, load
from src.url_detection.data_processing.common import ROOT, sha256, write_json
from src.url_detection.training import metrics

VERSION = "html-hybrid-2026.11.29"
MODELS = ROOT / "models" / "html_detection"
TEXT_C, MARKUP_C = 8.0, 4.0
HIGH_FPR, MODERATE_FPR = 0.01, 0.03


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-markup", action="store_true")
    parser.add_argument("--leaves", type=int, default=63)
    parser.add_argument("--trees", type=int, default=800)
    args = parser.parse_args()
    started = time.perf_counter()
    folder = MODELS / VERSION
    if (folder / "model.npz").exists():
        raise SystemExit(f"{folder} already has a model; a new version needs a new name.")
    train, valid = load("train"), load("validation")
    words, chars = text_vectorizers()
    T_tr = sparse.hstack([words.fit_transform(train["text"]), chars.fit_transform(train["text"])]).tocsr()
    T_va = sparse.hstack([words.transform(valid["text"]), chars.transform(valid["text"])]).tocsr()
    text_model = LogisticRegression(C=TEXT_C, max_iter=2000, class_weight="balanced", solver="liblinear").fit(T_tr, train["y"])
    columns_tr = [train["X_eng"], oof_text_scores(T_tr, train["y"], train["group"], TEXT_C)]
    columns_va = [valid["X_eng"], text_model.predict_proba(T_va)[:, 1]]
    names = [*FEATURE_NAMES, "text_model_score"]
    markup = markup_model = None
    if not args.no_markup:
        markup = markup_vectorizer()
        M_tr, M_va = markup.fit_transform(train["markup"]), markup.transform(valid["markup"])
        markup_model = LogisticRegression(C=MARKUP_C, max_iter=2000, class_weight="balanced", solver="liblinear").fit(M_tr, train["y"])
        columns_tr.append(oof_text_scores(M_tr, train["y"], train["group"], MARKUP_C))
        columns_va.append(markup_model.predict_proba(M_va)[:, 1])
        names.append("markup_model_score")
    H_tr, H_va = np.column_stack(columns_tr), np.column_stack(columns_va)
    booster = lgbm(num_leaves=args.leaves, n_estimators=args.trees).fit(H_tr, train["y"], feature_name=names)
    raw_valid = booster.predict(H_va, raw_score=True)
    half = np.array([int(hashlib.blake2b(f"{SEED}:{g}".encode(), digest_size=4).hexdigest(), 16) % 2 for g in valid["group"]], dtype=bool)
    platt = LogisticRegression(C=1e6, max_iter=1000).fit(raw_valid[half].reshape(-1, 1), valid["y"][half])
    a, b = float(platt.coef_[0][0]), float(platt.intercept_[0])
    p_valid = 1.0 / (1.0 + np.exp(-(a * raw_valid + b)))
    uncalibrated = 1.0 / (1.0 + np.exp(-raw_valid))
    high = metrics.threshold_for_fpr(p_valid, valid["y"], HIGH_FPR)
    moderate = metrics.threshold_for_fpr(p_valid, valid["y"], MODERATE_FPR)
    hard = hard_masks(valid)
    importance = dict(sorted(zip(names, booster.booster_.feature_importance("gain").round(1).tolist(), strict=True), key=lambda kv: -kv[1])[:25])
    validation = {"overall": metrics.summary(p_valid, valid["y"], high), "at_moderate": metrics.at_threshold(p_valid, valid["y"], moderate),
                  "hard": {name: {"n": int(m.sum()), "high": round(float((p_valid[m] >= high).mean()), 4) if m.any() else None,
                                  "moderate_or_above": round(float((p_valid[m] >= moderate).mean()), 4) if m.any() else None} for name, m in hard.items()},
                  "calibration_held_out_half": {"before": metrics.calibration(uncalibrated[~half], valid["y"][~half]),
                                                "after": metrics.calibration(p_valid[~half], valid["y"][~half])},
                  "gain_importance_top25": importance}
    folder.mkdir(parents=True, exist_ok=True)

    def vocab(vectorizer) -> np.ndarray:
        return np.array(sorted(vectorizer.vocabulary_, key=vectorizer.vocabulary_.get))

    arrays: dict[str, Any] = {"word_vocab": vocab(words), "char_vocab": vocab(chars), "word_idf": words.idf_.astype(np.float32), "char_idf": chars.idf_.astype(np.float32),
                              "text_coef": text_model.coef_[0].astype(np.float32), "text_intercept": np.array([text_model.intercept_[0]], np.float32)}
    if markup is not None and markup_model is not None:
        arrays |= {"markup_vocab": vocab(markup), "markup_idf": markup.idf_.astype(np.float32), "markup_coef": markup_model.coef_[0].astype(np.float32),
                   "markup_intercept": np.array([markup_model.intercept_[0]], np.float32)}
    np.savez_compressed(folder / "model.npz", **arrays)
    with gzip.open(folder / "trees.json.gz", "wt", encoding="utf-8") as handle:
        json.dump(booster.booster_.dump_model(), handle)
    import lightgbm
    import sklearn

    metadata = {
        "version": VERSION, "created_at": datetime.now(UTC).isoformat(timespec="seconds"), "status": "candidate",
        "model": "LightGBM on 54 structural features + a page-text TF-IDF logistic regression score" + ("" if args.no_markup else " + a markup-token TF-IDF logistic regression score"),
        "input": "page HTML read statically by src/html_detection/dom.py; the page's address when known (url_known feature)",
        "stack_features": names, "text": {"word": {"ngram_range": [1, 2], "token_pattern": r"(?u)\b[^\W\d_][\w'-]{1,30}\b", "size": len(arrays["word_vocab"])},
                                          "char_wb": {"ngram_range": [3, 5], "size": len(arrays["char_vocab"])}, "C": TEXT_C},
        "markup": None if args.no_markup else {"token_pattern": r"\S+", "lowercase": False, "size": len(arrays["markup_vocab"]), "C": MARKUP_C},
        "booster": {"num_leaves": args.leaves, "n_estimators": args.trees, "trees": len(booster.booster_.dump_model()["tree_info"])},
        "calibration": {"platt": {"a": a, "b": b}},
        "thresholds": {"high": round(float(high), 6), "moderate": round(float(moderate), 6), "chosen_on": "validation",
                       "rule": f"high: at most {HIGH_FPR:.0%} of validation genuine pages reach it; moderate: at most {MODERATE_FPR:.0%}"},
        "dataset": {"split_manifest": json.loads((OUT / "split_manifest.json").read_text(encoding="utf-8")), "train_rows": len(train["y"]),
                    "train_phishing": int(train["y"].sum()), "validation_rows": len(valid["y"])},
        "environment": {"python": platform.python_version(), "numpy": np.__version__, "scikit-learn": sklearn.__version__, "lightgbm": lightgbm.__version__},
        "weights_sha256": sha256(folder / "model.npz"), "trees_sha256": sha256(folder / "trees.json.gz"),
        "training_seconds": round(time.perf_counter() - started),
    }
    (folder / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    write_json(REPORTS / "training_metrics.json", {"version": VERSION, "thresholds": metadata["thresholds"], "calibration": metadata["calibration"], "validation": validation})
    o = validation["overall"]
    print(f"saved {folder}: PR-AUC {o['pr_auc']} ROC {o['roc_auc']} High recall {o['at_threshold']['recall']} FPR {o['at_threshold']['false_positive_rate']}; "
          f"Moderate recall {validation['at_moderate']['recall']} FPR {validation['at_moderate']['false_positive_rate']}")
    print("ECE before/after", validation["calibration_held_out_half"]["before"]["ece"], validation["calibration_held_out_half"]["after"]["ece"])
    print(validation["hard"])
    print(importance)


if __name__ == "__main__":
    main()
