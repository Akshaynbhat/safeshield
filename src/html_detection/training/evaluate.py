"""Final independent evaluation of the website HTML model on the PhreshPhish test files (read once, logged).

    .venv312\\Scripts\\python -m src.html_detection.training.evaluate

Headline figures use test pages whose domain and kit never appeared in train or validation (``seen_group`` False); the
seen subset is reported apart. The saved model is reloaded through the app's own code (src/html_detection/inference.py).
Two single-view candidates (text only, structure only), fitted on train with lines from validation, are scored on the
same rows for comparison: the choice was made on validation before this ran. No page content is written to reports.
"""

from __future__ import annotations

import time
import tracemalloc
from collections import Counter
from typing import Any

import numpy as np
import pyarrow.parquet as pq

from src.html_detection.data.build import PHRESH, REPORTS
from src.html_detection.features import FEATURE_NAMES
from src.html_detection.inference import classifier, default_folder
from src.html_detection.training.data import hard_masks, load
from src.url_detection.data_processing.common import write_json
from src.url_detection.training import metrics
from src.url_detection.training.evaluate import confusion_png


def full_report(p: np.ndarray, y: np.ndarray, line: float) -> dict[str, Any]:
    if not len(y):
        return {"n": 0}
    at = metrics.at_threshold(p, y, line)
    legit_f1 = 2 * at["tn"] / max(1, 2 * at["tn"] + at["fn"] + at["fp"])
    return {"n": len(y), "phishing": int(y.sum()), **metrics.ranking(p, y), "accuracy": round((at["tp"] + at["tn"]) / max(1, len(y)), 4), **at,
            "macro_f1": round((at["f1"] + legit_f1) / 2, 4),
            "per_class": {"phishing": {"precision": at["precision"], "recall": at["recall"], "f1": at["f1"]},
                          "legitimate": {"precision": round(at["tn"] / max(1, at["tn"] + at["fn"]), 4), "recall": round(at["tn"] / max(1, at["tn"] + at["fp"]), 4), "f1": round(legit_f1, 4)}}}


def main() -> None:
    started = time.perf_counter()
    tracemalloc.start()
    model, reason = classifier()
    load_peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    if model is None:
        raise SystemExit(reason)
    valid = load("validation")
    test = load("test", purpose="final independent evaluation")
    extras = {name: load(name) for name in ("ealvaradob_webs", "phish_discovery_phishing", "phishpedia_brand_homepages")}

    def probabilities(data: dict[str, Any]) -> np.ndarray:
        out = []
        for features, text, markup in zip(data["features"], data["text"], data["markup"], strict=True):
            row = list(features) + [model.text_score(text)[0]] + ([model.markup_score(markup)] if model.has_markup else [])
            out.append(model._sigmoid(model.a * model.forest.raw(row) + model.b))
        return np.array(out)

    t = time.perf_counter()
    p = probabilities(test)
    score_ms = 1000 * (time.perf_counter() - t) / len(p)
    y = test["y"]
    high, moderate = model.thresholds["high"], model.thresholds["moderate"]
    unseen = ~np.array(test["seen_group"])
    results: dict[str, Any] = {"model": model.version, "thresholds": model.thresholds, "test_rows": len(y), "unseen_rows": int(unseen.sum())}
    results["unseen"] = {"at_high": full_report(p[unseen], y[unseen], high), "at_moderate": full_report(p[unseen], y[unseen], moderate),
                         "calibration": metrics.calibration(p[unseen], y[unseen])}
    results["seen_group"] = {"at_high": full_report(p[~unseen], y[~unseen], high)}
    results["all_test"] = {"at_high": full_report(p, y, high)}
    u = results["unseen"]["at_high"]
    confusion_png({k: u[k] for k in ("tp", "fp", "fn", "tn")}, REPORTS / "confusion_matrix.png", f"HTML model {model.version}, unseen test pages, High line")

    def share(mask: np.ndarray, scores: np.ndarray, line: float) -> float | None:
        return round(float((scores[mask] >= line).mean()), 4) if mask.any() else None

    months = np.array([(d or "")[:7] for d in test["date"]])
    results["by_month_unseen"] = {m: {"n": int((unseen & (months == m)).sum()), "recall_high": share(unseen & (months == m) & (y == 1), p, high),
                                      "fpr_high": share(unseen & (months == m) & (y == 0), p, high)} for m in sorted(set(months.tolist())) if m}
    langs = np.array([(lang or "none") for lang in test["lang"]])
    results["by_language_unseen"] = {lang: {"n": int((unseen & (langs == lang)).sum()), "recall_high": share(unseen & (langs == lang) & (y == 1), p, high),
                                            "fpr_high": share(unseen & (langs == lang) & (y == 0), p, high)}
                                     for lang, _ in Counter(langs[unseen].tolist()).most_common(8)}
    targets = np.array([(t or "none") for t in test["target"]])
    results["by_target_unseen"] = {tg: {"n": int((unseen & (targets == tg) & (y == 1)).sum()), "recall_high": share(unseen & (targets == tg) & (y == 1), p, high)}
                                   for tg, _ in Counter(targets[unseen & (y == 1)].tolist()).most_common(12)}
    hidden = np.array(test["url_hidden"])
    results["address_known_vs_hidden_unseen"] = {"known": full_report(p[unseen & ~hidden], y[unseen & ~hidden], high),
                                                 "hidden": full_report(p[unseen & hidden], y[unseen & hidden], high)}
    hard = hard_masks(test)
    results["hard_unseen"] = {name: {"n": int((mask & unseen).sum()), "high": share(mask & unseen, p, high), "moderate_or_above": share(mask & unseen, p, moderate)}
                              for name, mask in hard.items()}
    results["extra_sources"] = {}
    for name, data in extras.items():
        q = probabilities(data)
        labels = data["y"]
        row: dict[str, Any] = {"n": len(labels), "phishing": int(labels.sum())}
        if labels.any() and (labels == 0).any():
            row |= full_report(q, labels, high)
        row["flagged_high"] = round(float((q >= high).mean()), 4)
        row["flagged_moderate_or_above"] = round(float((q >= moderate).mean()), 4)
        results["extra_sources"][name] = row
    X = np.array(test["features"], dtype=np.float32)
    col = {n: i for i, n in enumerate(FEATURE_NAMES)}
    fp = unseen & (p >= high) & (y == 0)
    fn = unseen & (p < moderate) & (y == 1)

    def pattern(mask: np.ndarray) -> dict[str, Any]:
        if not mask.any():
            return {"n": 0}
        rows = X[mask]
        return {"n": int(mask.sum()), "share_password_field": round(float((rows[:, col["password_inputs"]] > 0).mean()), 3),
                "share_any_form": round(float((rows[:, col["n_forms"]] > 0).mean()), 3), "share_free_host": round(float((rows[:, col["free_host"]] > 0).mean()), 3),
                "share_address_hidden": round(float(hidden[mask].mean()), 3), "median_text_chars": int(np.expm1(np.median(rows[:, col["log_text_chars"]]))),
                "share_under_200_text_chars": round(float((np.expm1(rows[:, col["log_text_chars"]]) < 200).mean()), 3),
                "languages": dict(Counter(langs[mask].tolist()).most_common(6)), "targets": dict(Counter(targets[mask].tolist()).most_common(8)),
                "top_domains": dict(Counter(np.array(test["domain"])[mask].tolist()).most_common(8))}

    results["errors_unseen"] = {"false_positives_at_high": pattern(fp), "false_negatives_below_moderate": pattern(fn)}

    # Whole app path (static read + features + three models) on raw pages from a train-part file, for speed and memory.
    batch = next(pq.ParquetFile(PHRESH / "train-005.parquet").iter_batches(batch_size=200, columns=["html", "url"]))
    pages = list(zip(batch.column("html").to_pylist(), batch.column("url").to_pylist(), strict=True))
    tracemalloc.start()
    t = time.perf_counter()
    for html, url in pages:
        model.score(html or "", url)
    full_ms = 1000 * (time.perf_counter() - t) / len(pages)
    score_peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    folder = default_folder()
    results["speed"] = {"stored_features_ms_per_page": round(score_ms, 2), "parse_features_score_ms_per_page": round(full_ms, 2),
                        "median_page_chars_timed": int(np.median([len(h or "") for h, _ in pages]))}
    results["memory"] = {"model_npz_bytes": (folder / "model.npz").stat().st_size, "trees_bytes": (folder / "trees.json.gz").stat().st_size,
                         "python_peak_bytes_loading": load_peak, "python_peak_bytes_scoring_200": score_peak}
    results["candidates_on_test_unseen"] = candidates(valid, test, unseen)
    results["seconds"] = round(time.perf_counter() - started)
    write_json(REPORTS / "evaluation_results.json", results)
    print("unseen High:", {k: u[k] for k in ("n", "pr_auc", "roc_auc", "accuracy", "precision", "recall", "f1", "macro_f1", "false_positive_rate")})
    print("unseen Moderate:", {k: results["unseen"]["at_moderate"][k] for k in ("recall", "false_positive_rate")}, "ECE", results["unseen"]["calibration"]["ece"])
    print("seen:", {k: results["seen_group"]["at_high"][k] for k in ("n", "recall", "false_positive_rate", "pr_auc")})
    print("months:", results["by_month_unseen"])
    print("languages:", results["by_language_unseen"])
    print("hard:", results["hard_unseen"])
    print("extras:", {k: {x: v.get(x) for x in ("n", "pr_auc", "recall", "false_positive_rate", "flagged_high")} for k, v in results["extra_sources"].items()})
    print("known/hidden:", {k: {x: v.get(x) for x in ("n", "recall", "false_positive_rate")} for k, v in results["address_known_vs_hidden_unseen"].items()})
    print("errors:", results["errors_unseen"])
    print(results["speed"], results["memory"])
    print("candidates:", {k: {x: v.get(x) for x in ("pr_auc", "recall", "false_positive_rate", "f1")} for k, v in results["candidates_on_test_unseen"].items()})


def candidates(valid: dict[str, Any], test: dict[str, Any], unseen: np.ndarray) -> dict[str, Any]:
    from scipy import sparse
    from sklearn.linear_model import LogisticRegression

    from src.html_detection.training.benchmark import lgbm, text_vectorizers

    train = load("train")
    words, chars = text_vectorizers()
    X = sparse.hstack([words.fit_transform(train["text"]), chars.fit_transform(train["text"])]).tocsr()

    def tf(data: dict[str, Any]):
        return sparse.hstack([words.transform(data["text"]), chars.transform(data["text"])]).tocsr()

    text = LogisticRegression(C=8.0, max_iter=2000, class_weight="balanced", solver="liblinear").fit(X, train["y"])
    booster = lgbm().fit(train["X_eng"], train["y"])
    out = {}
    for name, (v, t) in {"text_tfidf_logreg": (text.predict_proba(tf(valid))[:, 1], text.predict_proba(tf(test))[:, 1]),
                         "lightgbm_structural": (booster.predict_proba(valid["X_eng"])[:, 1], booster.predict_proba(test["X_eng"])[:, 1])}.items():
        line = metrics.threshold_for_fpr(v, valid["y"], 0.01)
        out[name] = full_report(t[unseen], test["y"][unseen], line) | {"line_from_validation_1pct_fpr": round(float(line), 6)}
    return out


if __name__ == "__main__":
    main()
