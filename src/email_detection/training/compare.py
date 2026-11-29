"""The saved email model against the continued one, on the same sets. Nothing is tuned here.

    .venv312\\Scripts\\python -m src.email_detection.training.compare --new email-tfidf-svm-private-2026.11.30

Sets, each scored by both models:
  * second batch test split (never used for training or choices), overall and by source;
  * first build test split (read with the stated purpose, logged as before);
  * first build validation (both models' choices used it: not independent, shown for forgetting);
  * SpamAssassin spam and Ling-Spam (first build), CW-L unsorted unwanted mail, and E-PhishLLM's generated mail
    (its test split when the continued model trained on it);
  * legitimate mail that looks like phishing on the surface: account and security notices, receipts and payments,
    deliveries, bank notices, newsletters and marketing, university mail, mail with links.
Each model is read two ways: as deployed (its own calibration and lines), and with the saved model's weights re-lined
on the same validation as the continued model, so a difference can't come from the lines alone. No message text is
written: errors are counted by source, format and feature, and the terms that pushed false alarms up are listed.
"""

from __future__ import annotations

import argparse
import json
import re
import time
from collections import Counter
from typing import Any

import numpy as np
import pyarrow.parquet as pq

from src.email_detection.features import FEATURE_NAMES
from src.email_detection.inference import DEFAULT_VERSION
from src.email_detection.training.continue_train import (
    HIGH_FPR,
    MODELS,
    MODERATE_FPR,
    RECORDS,
    REPORTS,
    Frozen,
)
from src.email_detection.training.data import load as load_first
from src.email_detection.training.evaluate import full_report
from src.url_detection.training import metrics
from src.url_detection.training.evaluate import confusion_png

LOOKS_LIKE_PHISHING = {
    "account_or_security_notice": re.compile(r"password|sign-in|sign in|log in|login|security alert|verification code|two-factor|2fa|new device|verify"),
    "receipt_or_payment": re.compile(r"receipt|payment|invoice|your order|order confirm|refund|subscription|renewal|billing"),
    "delivery": re.compile(r"shipped|shipping|delivery|tracking|package|parcel|courier"),
    "bank_notice": re.compile(r"\bbank\b|statement|account ending|transaction|credit card|debit"),
    "newsletter_or_marketing": re.compile(r"unsubscribe|newsletter|% off|\bsale\b|\bdeal|offer|promo"),
    "university": re.compile(r"universit|semester|campus|student|faculty|course"),
}


class Scored:
    def __init__(self, version: str) -> None:
        folder = MODELS / version
        self.version = version
        self.model = Frozen(folder)
        meta = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
        self.a, self.b = meta["calibration"]["platt"]["a"], meta["calibration"]["platt"]["b"]
        self.high, self.moderate = meta["thresholds"]["high"], meta["thresholds"]["moderate"]
        self.terms = [str(t) for t in self.model.arrays["word_vocab"]]

    def margin(self, texts: list[str]) -> np.ndarray:
        return self.model.matrix(texts) @ self.model.coef + self.model.intercept if texts else np.zeros(0)

    def probability(self, margin: np.ndarray) -> np.ndarray:
        return 1.0 / (1.0 + np.exp(-(self.a * margin + self.b)))


def second_batch(split: str | None, role: str) -> dict[str, Any]:
    rows = [r for r in pq.read_table(RECORDS, columns=["dataset", "mapped_label", "role", "split", "text", "features", "html_body"]).to_pylist()
            if r["role"] == role and (split is None or r["split"] == split)]
    return {"text": [r["text"] for r in rows], "y": np.array([r["mapped_label"] == "phishing" for r in rows], dtype=np.int8),
            "source": [r["dataset"] for r in rows], "features": [r["features"] for r in rows], "html": [bool(r["html_body"]) for r in rows]}


def flagged(p: np.ndarray, high: float, moderate: float) -> dict[str, Any]:
    return {"n": int(p.size), "high": round(float((p >= high).mean()), 4) if p.size else None,
            "moderate_or_above": round(float((p >= moderate).mean()), 4) if p.size else None}


def false_alarm_terms(model: Scored, texts: list[str], top: int = 15) -> list[tuple[str, float]]:
    """Word terms that added most to the margins of these messages, summed: what the model reacted to, without the text."""
    if not texts:
        return []
    contribution = model.model.matrix(texts).multiply(model.model.coef).sum(axis=0).A1[: len(model.terms)]
    order = np.argsort(-contribution)[:top]
    return [(model.terms[i], round(float(contribution[i]), 3)) for i in order if contribution[i] > 0]


def errors(model: Scored, data: dict[str, Any], p: np.ndarray, line: float) -> dict[str, Any]:
    y = data["y"]
    fp, fn = (p >= line) & (y == 0), (p < line) & (y == 1)
    features = np.array(data["features"], dtype=np.float32) if data["features"] else np.zeros((0, len(FEATURE_NAMES)))
    column = {name: index for index, name in enumerate(FEATURE_NAMES)}

    def describe(mask: np.ndarray) -> dict[str, Any]:
        if not mask.any():
            return {"n": 0}
        sub = features[mask]
        return {"n": int(mask.sum()), "by_source": dict(Counter(np.array(data["source"])[mask].tolist())),
                "html_share": round(float(np.array(data["html"])[mask].mean()), 3) if data.get("html") else None,
                "with_links": round(float((sub[:, column["n_links"]] > 0).mean()), 3),
                "with_payment_words": round(float((sub[:, column["payment"]] > 0).mean()), 3),
                "with_account_words": round(float((sub[:, column["credentials"]] > 0).mean()), 3)}

    return {"false_positives": describe(fp), "false_negatives": describe(fn),
            "terms_raising_false_positives": false_alarm_terms(model, [t for t, m in zip(data["text"], fp, strict=True) if m])}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--new", required=True)
    args = parser.parse_args()
    started = time.perf_counter()
    old, new = Scored(DEFAULT_VERSION), Scored(args.new)
    meta_new = json.loads((MODELS / args.new / "metadata.json").read_text(encoding="utf-8"))
    synthetic_trained = meta_new["dataset"]["synthetic_in_training"]
    excluded = set(meta_new["dataset"]["excluded"])

    sets = {
        "second_batch_test": second_batch("test", "train_eligible"),
        "first_build_test": load_first("test", purpose="final independent evaluation"),
        "first_build_validation (used for choices)": load_first("validation"),
    }
    sets["first_build_test"]["source"] = list(sets["first_build_test"]["source"])
    if excluded:
        keep = [s not in excluded for s in sets["second_batch_test"]["source"]]
        sets["second_batch_test"] = {k: ([v for v, k2 in zip(vals, keep, strict=True) if k2] if isinstance(vals, list) else vals[np.array(keep)])
                                     for k, vals in sets["second_batch_test"].items()}
    synthetic = second_batch("test" if synthetic_trained else None, "synthetic")
    sets["e_phishllm_generated" + (" (test split)" if synthetic_trained else " (never trained on)")] = synthetic
    unlabelled = {"spamassassin_spam": load_first("spam_eval")["text"], "lingspam (cross-corpus)": load_first("cross_corpus")["text"],
                  "cw-l_unwanted (spam, scam, phishing unsorted)": second_batch(None, "evaluation_only")["text"]}

    # The saved weights re-lined on the continued model's validation, for a like-for-like reading.
    valid_new = [r for r in pq.read_table(RECORDS, columns=["mapped_label", "role", "split", "text", "dataset"]).to_pylist()
                 if r["role"] == "train_eligible" and r["split"] == "validation" and r["dataset"] not in excluded]
    first_valid = sets["first_build_validation (used for choices)"]
    v_text = [r["text"] for r in valid_new] + list(first_valid["text"])
    v_y = np.concatenate([np.array([r["mapped_label"] == "phishing" for r in valid_new], dtype=np.int8), first_valid["y"]])
    p_old_valid = old.probability(old.margin(v_text))
    relined = {"high": metrics.threshold_for_fpr(p_old_valid, v_y, HIGH_FPR), "moderate": metrics.threshold_for_fpr(p_old_valid, v_y, MODERATE_FPR)}

    results: dict[str, Any] = {"old": old.version, "new": new.version, "lines": {"old_as_deployed": {"high": old.high, "moderate": old.moderate},
                               "old_relined_on_new_validation": relined, "new": {"high": new.high, "moderate": new.moderate}}, "labelled": {}, "unlabelled": {}}
    for name, data in sets.items():
        y = np.asarray(data["y"])
        p_old, p_new = old.probability(old.margin(list(data["text"]))), new.probability(new.margin(list(data["text"])))
        entry = {"n": int(y.size), "phishing": int(y.sum()),
                 "old_as_deployed": {"high": full_report(p_old, y, old.high), "moderate": full_report(p_old, y, old.moderate)},
                 "old_relined": {"high": full_report(p_old, y, relined["high"]), "moderate": full_report(p_old, y, relined["moderate"])},
                 "new": {"high": full_report(p_new, y, new.high), "moderate": full_report(p_new, y, new.moderate)}}
        if len(set(data["source"])) > 1:
            entry["by_source"] = {"old_as_deployed": metrics.by_group(p_old, y, list(data["source"]), old.high, minimum=20),
                                  "new": metrics.by_group(p_new, y, list(data["source"]), new.high, minimum=20)}
        legit = y == 0
        text = list(data["text"])
        entry["looks_like_phishing_legitimate"] = {
            kind: {"old_as_deployed": flagged(p_old[mask], old.high, old.moderate), "new": flagged(p_new[mask], new.high, new.moderate)}
            for kind, pattern in LOOKS_LIKE_PHISHING.items()
            if (mask := legit & np.array([bool(pattern.search(t)) for t in text], dtype=bool)).any()}
        if "html" not in data:
            data["html"] = [bool(f[FEATURE_NAMES.index("html_body")]) for f in data["features"]] if data.get("features") is not None else []
        entry["errors"] = {"old_as_deployed": errors(old, data, p_old, old.high), "new": errors(new, data, p_new, new.high)}
        results["labelled"][name] = entry
        if name == "second_batch_test":
            for key, file, version in (("old_as_deployed", "confusion_old.png", old.version), ("new", "confusion_new.png", new.version)):
                counts = {k: entry[key]["high"][k] for k in ("tp", "fp", "fn", "tn")}
                confusion_png(counts, REPORTS / file, f"{version} on the second batch test (High)")
        print(name, {k: (entry[k]["high"]["recall"], entry[k]["high"]["false_positive_rate"], entry[k]["high"]["pr_auc"])
                     for k in ("old_as_deployed", "old_relined", "new")}, flush=True)
    for name, texts in unlabelled.items():
        results["unlabelled"][name] = {"old_as_deployed": flagged(old.probability(old.margin(list(texts))), old.high, old.moderate),
                                       "new": flagged(new.probability(new.margin(list(texts))), new.high, new.moderate)}
        print(name, results["unlabelled"][name], flush=True)
    results["seconds"] = round(time.perf_counter() - started)
    (REPORTS / "comparison.json").write_text(json.dumps(results, indent=1, ensure_ascii=False, default=str), encoding="utf-8")


if __name__ == "__main__":
    main()
