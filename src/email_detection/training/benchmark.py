"""Email candidates on train -> validation. The test split is not read.

    .venv312\\Scripts\\python -m src.email_detection.training.benchmark

Every candidate gets the same rows. Each is compared on ranking (PR-AUC, ROC-AUC), on what it catches when at most 1% of
validation legitimate mail is flagged, on F1 and macro-F1 at that line, and on the hard legitimate subsets.
Writes reports/email_pipeline/baseline_results.json. The transformer candidate is in transformer.py.
"""

from __future__ import annotations

import time
from typing import Any

import numpy as np
from scipy import sparse
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC

from src.email_detection.data.build import REPORTS, SEED
from src.email_detection.training.data import MODEL_FEATURES, hard_negative_masks, load
from src.url_detection.data_processing.common import write_json
from src.url_detection.training import metrics

FPR = 0.01


def text_vectorizers() -> tuple[TfidfVectorizer, TfidfVectorizer]:
    words = TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=2, max_df=0.9, max_features=200_000, sublinear_tf=True,
                            token_pattern=r"(?u)\b[a-z][a-z0-9'_-]{1,30}\b", dtype=np.float32)
    chars = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, max_features=300_000, sublinear_tf=True, dtype=np.float32)
    return words, chars


def score_report(scores: np.ndarray, y: np.ndarray, hard: dict[str, np.ndarray], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    line = metrics.threshold_for_fpr(scores, y, FPR)
    at = metrics.at_threshold(scores, y, line)
    benign_f1 = 2 * at["tn"] / max(1, 2 * at["tn"] + at["fn"] + at["fp"])
    out = {**metrics.ranking(scores, y), "at_1pct_fpr": at, "macro_f1_at_line": round((at["f1"] + benign_f1) / 2, 4),
           "hard_negatives_flagged": {name: {"n": int(mask.sum()), "flagged": round(float((scores[mask] >= line).mean()), 4) if mask.any() else None}
                                      for name, mask in hard.items()}}
    return out | (extra or {})


def main() -> None:
    started = time.perf_counter()
    train, valid = load("train"), load("validation")
    hard = hard_negative_masks(valid)
    results: dict[str, Any] = {"train_rows": len(train["y"]), "train_phishing": int(train["y"].sum()), "validation_rows": len(valid["y"]),
                               "validation_phishing": int(valid["y"].sum()), "fpr_line": FPR, "models": {}}
    words, chars = text_vectorizers()
    t = time.perf_counter()
    Xw_tr, Xw_va = words.fit_transform(train["text"]), None
    Xw_va = words.transform(valid["text"])
    Xc_tr, Xc_va = chars.fit_transform(train["text"]), chars.transform(valid["text"])
    X_tr, X_va = sparse.hstack([Xw_tr, Xc_tr]).tocsr(), sparse.hstack([Xw_va, Xc_va]).tocsr()
    vectorise_seconds = round(time.perf_counter() - t, 1)
    scaler = StandardScaler().fit(train["X_eng"])
    E_tr, E_va = scaler.transform(train["X_eng"]), scaler.transform(valid["X_eng"])
    print("vectorised", X_tr.shape, vectorise_seconds, "s", flush=True)

    def run(name: str, fit, score, **extra: Any) -> None:
        t0 = time.perf_counter()
        model = fit()
        fit_seconds = time.perf_counter() - t0
        t1 = time.perf_counter()
        scores = score(model)
        per_message_ms = 1000 * (time.perf_counter() - t1) / len(valid["y"])
        row = score_report(scores, valid["y"], hard, {"fit_seconds": round(fit_seconds, 1), "score_ms_per_message_batch": round(per_message_ms, 3), **extra})
        results["models"][name] = row
        at = row["at_1pct_fpr"]
        print(f"{name:34} PR-AUC {row['pr_auc']:.4f} ROC {row['roc_auc']:.4f} recall@1% {at['recall']:.3f} F1 {at['f1']:.3f} macroF1 {row['macro_f1_at_line']:.3f} "
              f"hard {[v['flagged'] for v in row['hard_negatives_flagged'].values()]} fit {fit_seconds:.1f}s", flush=True)

    for C in (1.0, 4.0, 16.0):
        run(f"A_tfidf_word_char_logreg_C{C:g}", lambda C=C: LogisticRegression(C=C, max_iter=3000, class_weight="balanced", solver="liblinear").fit(X_tr, train["y"]),
            lambda m: m.predict_proba(X_va)[:, 1], C=C)
    for C in (0.1, 0.5):
        run(f"B_tfidf_word_char_linear_svm_C{C:g}", lambda C=C: LinearSVC(C=C, class_weight="balanced", random_state=SEED).fit(X_tr, train["y"]),
            lambda m: m.decision_function(X_va), C=C)
    run("C_word_only_logreg_C4", lambda: LogisticRegression(C=4.0, max_iter=3000, class_weight="balanced", solver="liblinear").fit(Xw_tr, train["y"]),
        lambda m: m.predict_proba(Xw_va)[:, 1])
    run("D_random_forest_engineered", lambda: RandomForestClassifier(n_estimators=500, min_samples_leaf=2, class_weight="balanced_subsample", n_jobs=-1,
                                                                    random_state=SEED).fit(train["X_eng"], train["y"]),
        lambda m: m.predict_proba(valid["X_eng"])[:, 1], features=MODEL_FEATURES)
    run("E_hist_gradient_boosting_engineered", lambda: HistGradientBoostingClassifier(max_iter=400, learning_rate=0.05, class_weight="balanced",
                                                                                    random_state=SEED).fit(train["X_eng"], train["y"]),
        lambda m: m.predict_proba(valid["X_eng"])[:, 1])
    import lightgbm as lgb

    run("F_lightgbm_engineered", lambda: lgb.LGBMClassifier(n_estimators=600, learning_rate=0.03, num_leaves=31, class_weight="balanced", subsample=0.8,
                                                            subsample_freq=1, colsample_bytree=0.8, random_state=SEED, verbose=-1).fit(train["X_eng"], train["y"]),
        lambda m: m.predict_proba(valid["X_eng"])[:, 1])
    H_tr, H_va = sparse.hstack([X_tr, sparse.csr_matrix(E_tr)]).tocsr(), sparse.hstack([X_va, sparse.csr_matrix(E_va)]).tocsr()
    for C in (4.0, 16.0):
        run(f"G_hybrid_tfidf_plus_engineered_logreg_C{C:g}", lambda C=C: LogisticRegression(C=C, max_iter=3000, class_weight="balanced", solver="liblinear").fit(H_tr, train["y"]),
            lambda m: m.predict_proba(H_va)[:, 1], C=C)
    results["vectorise_seconds"] = vectorise_seconds
    results["vocabulary"] = {"word": len(words.vocabulary_), "char": len(chars.vocabulary_)}
    results["seconds"] = round(time.perf_counter() - started)
    write_json(REPORTS / "baseline_results.json", results)


if __name__ == "__main__":
    main()
