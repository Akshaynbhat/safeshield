"""Final independent evaluation of the email model on the test split (read once, logged). Nothing is tuned here.

    .venv312\\Scripts\\python -m src.email_detection.training.evaluate

The saved model is reloaded through the app's own code (src/email_detection/inference.py). The runner-up candidates
(fitted on train, lines from validation) are scored on the same test rows for comparison only: the choice was made on
validation before this ran. No message text is written to the reports; error analysis is in counts and features.
"""

from __future__ import annotations

import time
import tracemalloc
from collections import Counter
from typing import Any

import numpy as np

from src.email_detection.data.build import DATA, REPORTS, SEED
from src.email_detection.features import FEATURE_NAMES
from src.email_detection.inference import classifier
from src.email_detection.parsing import iter_mbox, parse_bytes
from src.email_detection.training.data import hard_negative_masks, load
from src.url_detection.data_processing.common import ROOT, write_json
from src.url_detection.training import metrics
from src.url_detection.training.evaluate import confusion_png


def full_report(p: np.ndarray, y: np.ndarray, line: float) -> dict[str, Any]:
    at = metrics.at_threshold(p, y, line)
    legit_f1 = 2 * at["tn"] / max(1, 2 * at["tn"] + at["fn"] + at["fp"])
    accuracy = (at["tp"] + at["tn"]) / max(1, len(y))
    return {**metrics.ranking(p, y), "accuracy": round(accuracy, 4), **at, "macro_f1": round((at["f1"] + legit_f1) / 2, 4),
            "per_class": {"phishing": {"precision": at["precision"], "recall": at["recall"], "f1": at["f1"], "n": int(y.sum())},
                          "legitimate": {"precision": round(at["tn"] / max(1, at["tn"] + at["fn"]), 4), "recall": round(at["tn"] / max(1, at["tn"] + at["fp"]), 4),
                                         "f1": round(legit_f1, 4), "n": int((y == 0).sum())}}}


def main() -> None:
    import argparse
    import os

    parser = argparse.ArgumentParser()
    parser.add_argument("--version", help="evaluate this saved version instead of the default (e.g. the name-free release)")
    parser.add_argument("--tag", default="", help="suffix for the result files, so earlier results are kept")
    parser.add_argument("--no-candidates", action="store_true", help="skip re-fitting the comparison candidates")
    args = parser.parse_args()
    if args.version:
        os.environ["EMAIL_CLASSIFIER_VERSION"] = args.version
    started = time.perf_counter()
    tracemalloc.start()
    model, reason = classifier()
    load_peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    if model is None:
        raise SystemExit(reason)
    valid = load("validation")
    test = load("test", purpose="final independent evaluation")
    spam, cross = load("spam_eval"), load("cross_corpus")

    def probabilities(texts: list[str]) -> np.ndarray:
        return np.array([1.0 / (1.0 + np.exp(-(model.a * model.margin(text)[0] + model.b))) for text in texts])

    t = time.perf_counter()
    p = probabilities(test["text"])
    per_message_ms = 1000 * (time.perf_counter() - t) / len(p)
    y = test["y"]
    high, moderate = model.thresholds["high"], model.thresholds["moderate"]
    overall = {"at_high": full_report(p, y, high), "at_moderate": full_report(p, y, moderate), "calibration": metrics.calibration(p, y)}
    confusion_png({k: overall["at_high"][k] for k in ("tp", "fp", "fn", "tn")}, REPORTS / f"confusion_matrix{args.tag}.png",
                  f"Email model {model.version}, test, High line")
    strict = np.array([not pulled for pulled in test["pulled_forward"]])
    years = np.array([year or 0 for year in test["year"]])
    hard = hard_negative_masks(test)
    p_spam, p_cross = probabilities(spam["text"]), probabilities(cross["text"])
    cross_legit = np.array([label == "legitimate" for label in cross["label"]])

    def share(mask: np.ndarray, scores: np.ndarray, line: float) -> float | None:
        return round(float((scores[mask] >= line).mean()), 4) if mask.any() else None

    results: dict[str, Any] = {
        "model": model.version, "test_rows": len(y), "test_phishing": int(y.sum()), "thresholds": model.thresholds, "overall": overall,
        "phishing_2024_2025_only": full_report(p[strict | (y == 0)], y[strict | (y == 0)], high),
        "phishing_by_year": {int(year): {"n": int(((years == year) & (y == 1)).sum()), "recall_high": share((years == year) & (y == 1), p, high),
                                         "recall_moderate": share((years == year) & (y == 1), p, moderate)} for year in sorted(set(years[y == 1].tolist()))},
        "legitimate_by_source": {source: {"n": int(((np.array(test["source"]) == source) & (y == 0)).sum()),
                                          "high": share((np.array(test["source"]) == source) & (y == 0), p, high),
                                          "moderate_or_above": share((np.array(test["source"]) == source) & (y == 0), p, moderate)}
                                 for source in sorted(set(test["source"])) if source != "nazario"},
        "hard_negatives": {name: {"n": int(mask.sum()), "high": share(mask, p, high), "moderate_or_above": share(mask, p, moderate)} for name, mask in hard.items()},
        "spam_eval": {"n": len(p_spam), "high": share(np.ones(len(p_spam), bool), p_spam, high), "moderate_or_above": share(np.ones(len(p_spam), bool), p_spam, moderate)},
        "lingspam_legitimate": {"n": int(cross_legit.sum()), "high": share(cross_legit, p_cross, high), "moderate_or_above": share(cross_legit, p_cross, moderate)},
        "lingspam_spam": {"n": int((~cross_legit).sum()), "high": share(~cross_legit, p_cross, high)},
    }

    # Error analysis in counts and features only.
    features = np.array(test["features"], dtype=np.float32)
    column = {name: index for index, name in enumerate(FEATURE_NAMES)}
    fp = (p >= high) & (y == 0)
    fn = (p < moderate) & (y == 1)

    def pattern(mask: np.ndarray) -> dict[str, Any]:
        if not mask.any():
            return {"n": 0}
        rows = features[mask]
        return {"n": int(mask.sum()), "by_source": dict(Counter(np.array(test["source"])[mask].tolist())),
                "share_html_body": round(float(rows[:, column["html_body"]].mean()), 3), "share_with_links": round(float((rows[:, column["n_links"]] > 0).mean()), 3),
                "share_with_account_or_urgent_words": round(float(((rows[:, column["credentials"]] > 0) | (rows[:, column["urgency"]] > 0)).mean()), 3),
                "median_body_chars": int(np.expm1(np.median(rows[:, column["log_body_chars"]]))),
                "share_under_200_chars": round(float((np.expm1(rows[:, column["log_body_chars"]]) < 200).mean()), 3),
                "share_display_name_brand_mismatch": round(float(rows[:, column["display_name_brand_mismatch"]].mean()), 3),
                "terms_pushing_towards_phishing": dict(Counter(term for text in np.array(test["text"], dtype=object)[mask][:400] for term in raising(text)).most_common(15))}

    def raising(text: str) -> list[str]:
        _, vector = model.margin(text)
        ranked = sorted(((model.coef[i] * v, model.word_terms[i]) for i, v in vector.items() if i < model.offset and model.coef[i] > 0), reverse=True)
        return [term for _, term in ranked[:3]]

    results["errors"] = {"false_positives_at_high": pattern(fp), "false_negatives_below_moderate": pattern(fn),
                         "false_negative_years": dict(Counter(years[fn].tolist()))}

    # Speed and memory through the whole app path (parse + features + score), on raw messages from the newest Nazario file.
    raws = [raw for _, raw in iter_mbox(DATA / "Nazario" / "phishing-2025")][1:201]
    tracemalloc.start()
    t = time.perf_counter()
    for raw in raws:
        model.score(parse_bytes(raw))
    full_ms = 1000 * (time.perf_counter() - t) / len(raws)
    score_peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    weights = ROOT / "models" / "email_detection" / model.version / "model.npz"
    results["speed"] = {"score_only_ms_per_message": round(per_message_ms, 3), "parse_features_score_ms_per_message": round(full_ms, 3)}
    results["memory"] = {"weights_file_bytes": weights.stat().st_size, "python_peak_bytes_loading": load_peak, "python_peak_bytes_scoring_200": score_peak}

    # Runner-up candidates, fitted on train with lines from validation, on the same test rows (comparison only).
    results["candidates_on_test"] = None if args.no_candidates else candidates(valid, test)
    results["seconds"] = round(time.perf_counter() - started)
    write_json(REPORTS / f"evaluation_results{args.tag}.json", results)
    o = overall["at_high"]
    print(f"test High: recall {o['recall']} precision {o['precision']} FPR {o['false_positive_rate']} F1 {o['f1']} macroF1 {o['macro_f1']} PR-AUC {o['pr_auc']} ROC {o['roc_auc']}")
    print("moderate:", {k: overall['at_moderate'][k] for k in ('recall', 'false_positive_rate')}, "ECE", overall["calibration"]["ece"])
    print({k: results[k] for k in ("phishing_by_year", "legitimate_by_source", "hard_negatives", "spam_eval", "lingspam_legitimate")})
    print(results["errors"])
    print(results["speed"], results["memory"])
    print({name: {k: row.get(k) for k in ("pr_auc", "recall", "false_positive_rate", "f1")} for name, row in (results["candidates_on_test"] or {}).items()})


def candidates(valid: dict[str, Any], test: dict[str, Any]) -> dict[str, Any]:
    import lightgbm as lgb
    from scipy import sparse
    from sklearn.linear_model import LogisticRegression

    from src.email_detection.training.benchmark import text_vectorizers

    train = load("train")
    words, chars = text_vectorizers()
    X = sparse.hstack([words.fit_transform(train["text"]), chars.fit_transform(train["text"])]).tocsr()

    def tf(data):
        return sparse.hstack([words.transform(data["text"]), chars.transform(data["text"])]).tocsr()

    out = {}
    lr = LogisticRegression(C=16.0, max_iter=3000, class_weight="balanced", solver="liblinear").fit(X, train["y"])
    gbm = lgb.LGBMClassifier(n_estimators=600, learning_rate=0.03, num_leaves=31, class_weight="balanced", subsample=0.8, subsample_freq=1,
                             colsample_bytree=0.8, random_state=SEED, verbose=-1).fit(train["X_eng"], train["y"])
    scored = {"tfidf_logreg_C16": (lr.predict_proba(tf(valid))[:, 1], lr.predict_proba(tf(test))[:, 1]),
              "lightgbm_engineered": (gbm.predict_proba(valid["X_eng"])[:, 1], gbm.predict_proba(test["X_eng"])[:, 1])}
    folder = ROOT / "local_data" / "models" / "email_transformer"
    if (folder / "config.json").exists():
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        tokenizer = AutoTokenizer.from_pretrained(folder)
        net = AutoModelForSequenceClassification.from_pretrained(folder).to("cuda" if torch.cuda.is_available() else "cpu").eval()

        def bert(texts: list[str]) -> np.ndarray:
            out_scores = []
            with torch.no_grad():
                for start in range(0, len(texts), 32):
                    inputs = tokenizer(texts[start:start + 32], truncation=True, max_length=256, padding=True, return_tensors="pt").to(net.device)
                    with torch.autocast(device_type="cuda", dtype=torch.float16, enabled=net.device.type == "cuda"):
                        out_scores.append(torch.softmax(net(**inputs).logits.float(), -1)[:, 1].cpu().numpy())
            return np.concatenate(out_scores)

        scored["distilbert_finetuned"] = (bert(valid["text"]), bert(test["text"]))
    for name, (v, t) in scored.items():
        line = metrics.threshold_for_fpr(v, valid["y"], 0.01)
        out[name] = full_report(t, test["y"], line) | {"line_from_validation_1pct_fpr": round(float(line), 6)}
    return out


if __name__ == "__main__":
    main()
