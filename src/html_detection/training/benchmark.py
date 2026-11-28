"""Website HTML candidates on train -> validation (new domains and kits from June 2025). The test split is not read.

    .venv312\\Scripts\\python -m src.html_detection.training.benchmark

Candidates: page text TF-IDF (logistic regression, linear SVM), structural features (LightGBM, random forest, gradient
boosting), and a stacked hybrid: LightGBM on the structural features plus the text model's out-of-fold score (folds by
group, so a domain or kit never scores itself). Writes reports/html_pipeline/baseline_results.json.
"""

from __future__ import annotations

import time
from typing import Any

import numpy as np
from scipy import sparse
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
from sklearn.svm import LinearSVC

from src.html_detection.data.build import REPORTS, SEED
from src.html_detection.features import FEATURE_NAMES
from src.html_detection.training.data import hard_masks, load
from src.url_detection.data_processing.common import write_json
from src.url_detection.training import metrics

FPR = 0.01


def text_vectorizers() -> tuple[TfidfVectorizer, TfidfVectorizer]:
    words = TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=3, max_df=0.9, max_features=200_000, sublinear_tf=True,
                            token_pattern=r"(?u)\b[^\W\d_][\w'-]{1,30}\b", dtype=np.float32)
    chars = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=5, max_features=300_000, sublinear_tf=True, dtype=np.float32)
    return words, chars


def markup_vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(analyzer="word", token_pattern=r"\S+", lowercase=False, ngram_range=(1, 1), min_df=5, max_df=0.5,
                           max_features=150_000, sublinear_tf=True, dtype=np.float32)


def lgbm(**overrides: Any):
    import lightgbm as lgb

    params = {"n_estimators": 800, "learning_rate": 0.03, "num_leaves": 63, "min_child_samples": 20, "subsample": 0.8, "subsample_freq": 1,
              "colsample_bytree": 0.8, "reg_lambda": 1.0, "random_state": SEED, "verbose": -1, "n_jobs": 8}
    return lgb.LGBMClassifier(**(params | overrides))


def report(scores: np.ndarray, y: np.ndarray, hard: dict[str, np.ndarray], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    line = metrics.threshold_for_fpr(scores, y, FPR)
    at = metrics.at_threshold(scores, y, line)
    legit_f1 = 2 * at["tn"] / max(1, 2 * at["tn"] + at["fn"] + at["fp"])
    return {**metrics.ranking(scores, y), "at_1pct_fpr": at, "macro_f1_at_line": round((at["f1"] + legit_f1) / 2, 4),
            "hard": {name: {"n": int(mask.sum()), "flagged": round(float((scores[mask] >= line).mean()), 4) if mask.any() else None} for name, mask in hard.items()}} | (extra or {})


def oof_text_scores(X: sparse.csr_matrix, y: np.ndarray, groups: list[str], C: float) -> np.ndarray:
    out = np.zeros(len(y), dtype=np.float32)
    for fit_rows, score_rows in GroupKFold(n_splits=5).split(X, y, groups):
        model = LogisticRegression(C=C, max_iter=2000, class_weight="balanced", solver="liblinear").fit(X[fit_rows], y[fit_rows])
        out[score_rows] = model.predict_proba(X[score_rows])[:, 1]
    return out


def main() -> None:
    started = time.perf_counter()
    train, valid = load("train"), load("validation")
    hard = hard_masks(valid)
    results: dict[str, Any] = {"train_rows": len(train["y"]), "train_phishing": int(train["y"].sum()), "validation_rows": len(valid["y"]),
                               "validation_phishing": int(valid["y"].sum()), "fpr_line": FPR, "models": {}}
    words, chars = text_vectorizers()
    t = time.perf_counter()
    X_tr = sparse.hstack([words.fit_transform(train["text"]), chars.fit_transform(train["text"])]).tocsr()
    X_va = sparse.hstack([words.transform(valid["text"]), chars.transform(valid["text"])]).tocsr()
    print("vectorised", X_tr.shape, f"{time.perf_counter() - t:.0f}s", flush=True)

    def run(name: str, fit, score, **extra: Any) -> np.ndarray:
        t0 = time.perf_counter()
        model = fit()
        fit_s = time.perf_counter() - t0
        t1 = time.perf_counter()
        scores = score(model)
        ms = 1000 * (time.perf_counter() - t1) / len(valid["y"])
        row = report(scores, valid["y"], hard, {"fit_seconds": round(fit_s, 1), "score_ms_per_page_batch": round(ms, 3), **extra})
        results["models"][name] = row
        at = row["at_1pct_fpr"]
        print(f"{name:40} PR-AUC {row['pr_auc']:.4f} ROC {row['roc_auc']:.4f} recall@1% {at['recall']:.3f} F1 {at['f1']:.3f} macroF1 {row['macro_f1_at_line']:.3f} "
              f"hard {[v['flagged'] for v in row['hard'].values()]} fit {fit_s:.0f}s", flush=True)
        return scores

    for C in (2.0, 8.0):
        run(f"A_text_tfidf_logreg_C{C:g}", lambda C=C: LogisticRegression(C=C, max_iter=2000, class_weight="balanced", solver="liblinear").fit(X_tr, train["y"]),
            lambda m: m.predict_proba(X_va)[:, 1], C=C)
    run("B_text_tfidf_linear_svm_C0.5", lambda: LinearSVC(C=0.5, class_weight="balanced", random_state=SEED).fit(X_tr, train["y"]), lambda m: m.decision_function(X_va))
    run("C_lightgbm_structural", lambda: lgbm().fit(train["X_eng"], train["y"]), lambda m: m.predict_proba(valid["X_eng"])[:, 1], features=FEATURE_NAMES)
    run("D_random_forest_structural", lambda: RandomForestClassifier(n_estimators=500, min_samples_leaf=2, class_weight="balanced_subsample", n_jobs=8,
                                                                    random_state=SEED).fit(train["X_eng"], train["y"]),
        lambda m: m.predict_proba(valid["X_eng"])[:, 1])
    run("E_hist_gradient_boosting_structural", lambda: HistGradientBoostingClassifier(max_iter=500, learning_rate=0.05, random_state=SEED).fit(train["X_eng"], train["y"]),
        lambda m: m.predict_proba(valid["X_eng"])[:, 1])
    t = time.perf_counter()
    oof = oof_text_scores(X_tr, train["y"], train["group"], 8.0)
    text_full = LogisticRegression(C=8.0, max_iter=2000, class_weight="balanced", solver="liblinear").fit(X_tr, train["y"])
    text_valid = text_full.predict_proba(X_va)[:, 1]
    print("out-of-fold text scores", f"{time.perf_counter() - t:.0f}s", flush=True)
    H_tr = np.column_stack([train["X_eng"], oof])
    H_va = np.column_stack([valid["X_eng"], text_valid])
    run("F_hybrid_lightgbm_structural_plus_text_score", lambda: lgbm().fit(H_tr, train["y"]), lambda m: m.predict_proba(H_va)[:, 1])
    run("F2_hybrid_lightgbm_shallower", lambda: lgbm(num_leaves=31, n_estimators=600).fit(H_tr, train["y"]), lambda m: m.predict_proba(H_va)[:, 1])
    markup = markup_vectorizer()
    M_tr, M_va = markup.fit_transform(train["markup"]), markup.transform(valid["markup"])
    run("G_markup_tokens_logreg_C4", lambda: LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced", solver="liblinear").fit(M_tr, train["y"]),
        lambda m: m.predict_proba(M_va)[:, 1])
    oof_markup = oof_text_scores(M_tr, train["y"], train["group"], 4.0)
    markup_valid = LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced", solver="liblinear").fit(M_tr, train["y"]).predict_proba(M_va)[:, 1]
    H2_tr = np.column_stack([train["X_eng"], oof, oof_markup])
    H2_va = np.column_stack([valid["X_eng"], text_valid, markup_valid])
    run("H_hybrid_lightgbm_structural_text_markup", lambda: lgbm().fit(H2_tr, train["y"]), lambda m: m.predict_proba(H2_va)[:, 1])
    run("H2_hybrid_lightgbm_structural_text_markup_shallower", lambda: lgbm(num_leaves=31, n_estimators=600).fit(H2_tr, train["y"]), lambda m: m.predict_proba(H2_va)[:, 1])
    results["vocabulary"] = {"word": len(words.vocabulary_), "char": len(chars.vocabulary_), "markup": len(markup.vocabulary_)}
    results["seconds"] = round(time.perf_counter() - started)
    write_json(REPORTS / "baseline_results.json", results)


if __name__ == "__main__":
    main()
