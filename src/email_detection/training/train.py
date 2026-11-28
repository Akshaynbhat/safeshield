"""Train the chosen email model, calibrate it and set its lines, on train and validation only.

    .venv312\\Scripts\\python -m src.email_detection.training.train

Chosen in baseline_results.json: word 1-2-gram + character 3-5-gram TF-IDF with a linear SVM (C 0.5, balanced classes).
- fitted on train;
- Platt scaling fitted on one half of validation (by group), checked on the other half;
- High line: at most 1% of validation legitimate mail reaches it; Moderate: at most 3%;
- spam and the Ling-Spam cross-corpus set are scored for the report (never used for a choice).
Saves models/email_detection/<version>/{model.npz, metadata.json} (refuses to overwrite) and training_metrics.json.
"""

from __future__ import annotations

import hashlib
import json
import platform
import time
from datetime import UTC, datetime
from typing import Any

import numpy as np
from scipy import sparse
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC

from src.email_detection.data.build import OUT, REPORTS, SEED
from src.email_detection.training.benchmark import text_vectorizers
from src.email_detection.training.data import MODEL_FEATURES, hard_negative_masks, load
from src.url_detection.data_processing.common import ROOT, sha256, write_json
from src.url_detection.training import metrics

VERSION = "email-tfidf-svm-2026.11.29"
# The releasable version: the same recipe with people's names kept out of the vocabulary (training/privacy.py).
PRIVATE_VERSION = "email-tfidf-svm-private-2026.11.29"
MODELS = ROOT / "models" / "email_detection"
C = 0.5
HIGH_FPR, MODERATE_FPR = 0.01, 0.03


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--private", action="store_true", help="drop people's names from the vocabulary (run training.privacy first)")
    args = parser.parse_args()
    version = PRIVATE_VERSION if args.private else VERSION
    started = time.perf_counter()
    folder = MODELS / version
    if (folder / "model.npz").exists():
        raise SystemExit(f"{folder} already has a model; a new version needs a new name.")
    train, valid = load("train"), load("validation")
    words, chars = text_vectorizers()
    t = time.perf_counter()
    X = sparse.hstack([words.fit_transform(train["text"]), chars.fit_transform(train["text"])]).tocsr()
    privacy = None
    if args.private:
        from sklearn.feature_extraction.text import TfidfVectorizer

        from src.email_detection.text_vectors import WORD_PATTERN
        from src.email_detection.training.privacy import (
            NAMES_FILE,
            filter_vocabularies,
            load_names,
        )

        if not NAMES_FILE.exists():
            raise SystemExit("Run `python -m src.email_detection.training.privacy` first.")
        kept_words, kept_chars, privacy = filter_vocabularies(sorted(words.vocabulary_, key=words.vocabulary_.get),
                                                               sorted(chars.vocabulary_, key=chars.vocabulary_.get), train["text"], *load_names())
        # Same settings, fixed to the filtered vocabulary; IDF is fitted on train again.
        words = TfidfVectorizer(analyzer="word", ngram_range=(1, 2), vocabulary=kept_words, sublinear_tf=True,
                                token_pattern=WORD_PATTERN.pattern, dtype=np.float32)
        chars = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), vocabulary=kept_chars, sublinear_tf=True, dtype=np.float32)
        X = sparse.hstack([words.fit_transform(train["text"]), chars.fit_transform(train["text"])]).tocsr()
        print("privacy filter:", privacy, flush=True)
    vectorise = time.perf_counter() - t
    t = time.perf_counter()
    svm = LinearSVC(C=C, class_weight="balanced", random_state=SEED).fit(X, train["y"])
    fit = time.perf_counter() - t

    def margins(data: dict[str, Any]) -> np.ndarray:
        return svm.decision_function(sparse.hstack([words.transform(data["text"]), chars.transform(data["text"])]).tocsr())

    m_valid = margins(valid)
    # Calibration halves split by group, so one campaign or thread can't sit on both sides.
    half = np.array([int(hashlib.blake2b(f"{SEED}:{g}".encode(), digest_size=4).hexdigest(), 16) % 2 for g in valid["group"]], dtype=bool)
    platt = LogisticRegression(C=1e6, max_iter=1000).fit(m_valid[half].reshape(-1, 1), valid["y"][half])
    a, b = float(platt.coef_[0][0]), float(platt.intercept_[0])

    def probability(margin: np.ndarray) -> np.ndarray:
        return 1.0 / (1.0 + np.exp(-(a * margin + b)))

    p_valid = probability(m_valid)
    raw_sigmoid = 1.0 / (1.0 + np.exp(-m_valid))
    calibration = {"method": "Platt scaling on the SVM margin, fitted on one half of validation (split by group)", "a": a, "b": b,
                   "held_out_half_before": metrics.calibration(raw_sigmoid[~half], valid["y"][~half]),
                   "held_out_half_after": metrics.calibration(p_valid[~half], valid["y"][~half]),
                   "note": "Calibrated where about 21% of validation mail is phishing. Not the chance that a message in a real inbox is phishing."}
    high = metrics.threshold_for_fpr(p_valid, valid["y"], HIGH_FPR)
    moderate = metrics.threshold_for_fpr(p_valid, valid["y"], MODERATE_FPR)
    hard = hard_negative_masks(valid)
    spam, cross = load("spam_eval"), load("cross_corpus")
    p_spam, p_cross = probability(margins(spam)), probability(margins(cross))
    cross_legit = np.array([label == "legitimate" for label in cross["label"]])
    validation = {
        "overall": metrics.summary(p_valid, valid["y"], high), "at_moderate": metrics.at_threshold(p_valid, valid["y"], moderate),
        "hard_negatives": {name: {"n": int(mask.sum()), "high": round(float((p_valid[mask] >= high).mean()), 4) if mask.any() else None,
                                  "moderate_or_above": round(float((p_valid[mask] >= moderate).mean()), 4) if mask.any() else None} for name, mask in hard.items()},
        "by_source": metrics.by_group(p_valid, valid["y"], valid["source"], high, minimum=1),
        "spam_eval": {"n": len(p_spam), "high": round(float((p_spam >= high).mean()), 4), "moderate_or_above": round(float((p_spam >= moderate).mean()), 4)},
        "lingspam_legitimate": {"n": int(cross_legit.sum()), "high": round(float((p_cross[cross_legit] >= high).mean()), 4),
                                "moderate_or_above": round(float((p_cross[cross_legit] >= moderate).mean()), 4)},
        "lingspam_spam": {"n": int((~cross_legit).sum()), "high": round(float((p_cross[~cross_legit] >= high).mean()), 4)},
    }
    folder.mkdir(parents=True, exist_ok=True)
    word_vocab = sorted(words.vocabulary_, key=words.vocabulary_.get)
    char_vocab = sorted(chars.vocabulary_, key=chars.vocabulary_.get)
    np.savez_compressed(folder / "model.npz", word_vocab=np.array(word_vocab), char_vocab=np.array(char_vocab),
                        word_idf=words.idf_.astype(np.float32), char_idf=chars.idf_.astype(np.float32),
                        coef=svm.coef_[0].astype(np.float32), intercept=np.array([svm.intercept_[0]], dtype=np.float32))
    import sklearn

    manifest = json.loads((OUT / "split_manifest.json").read_text(encoding="utf-8"))
    metadata = {
        "version": version, "created_at": datetime.now(UTC).isoformat(timespec="seconds"), "status": "candidate",
        "privacy": None if privacy is None else {**privacy, "rule": "word entries containing a person's name token, and character n-grams found only "
                                                 "inside name tokens, are dropped (src/email_detection/training/privacy.py). The name list isn't shipped."},
        "model": "word 1-2-gram + character 3-5-gram TF-IDF, linear SVM (C 0.5, balanced classes), Platt-calibrated",
        "input": "src.email_detection.features.model_text: subject, sender name and body, addresses, links, numbers and corpus fingerprints masked",
        "vectorizers": {"word": {"ngram_range": [1, 2], "min_df": 2, "max_df": 0.9, "max_features": 200_000, "token_pattern": r"(?u)\b[a-z][a-z0-9'_-]{1,30}\b",
                                 "size": len(word_vocab)},
                        "char_wb": {"ngram_range": [3, 5], "min_df": 3, "max_features": 300_000, "size": len(char_vocab)},
                        "sublinear_tf": True, "norm": "l2 per vectorizer", "runtime": "src/email_detection/text_vectors.py"},
        "calibration": {"platt": {"a": a, "b": b}},
        "thresholds": {"high": round(float(high), 6), "moderate": round(float(moderate), 6), "chosen_on": "validation",
                       "rule": f"high: at most {HIGH_FPR:.0%} of validation legitimate mail reaches it; moderate: at most {MODERATE_FPR:.0%}"},
        "engineered_features_shown_as_evidence": MODEL_FEATURES,
        "dataset": {"split_manifest": manifest, "train_rows": len(train["y"]), "train_phishing": int(train["y"].sum()),
                    "validation_rows": len(valid["y"]), "label_policy": "reports/email_pipeline/label_taxonomy.md"},
        "environment": {"python": platform.python_version(), "numpy": np.__version__, "scikit-learn": sklearn.__version__, "machine": platform.platform()},
        "training_seconds": {"vectorising": round(vectorise, 1), "fitting": round(fit, 1)},
    }
    metadata["weights_sha256"] = sha256(folder / "model.npz")
    (folder / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    write_json(REPORTS / ("training_metrics_private.json" if args.private else "training_metrics.json"), {"version": version, "calibration": calibration, "thresholds": metadata["thresholds"],
                                                   "validation": validation, "seconds": round(time.perf_counter() - started)})
    o = validation["overall"]["at_threshold"]
    print(f"saved {folder}  High {high:.4f} Moderate {moderate:.4f}  validation recall {o['recall']} FPR {o['false_positive_rate']} PR-AUC {validation['overall']['pr_auc']}")
    print("ECE before/after", calibration["held_out_half_before"]["ece"], calibration["held_out_half_after"]["ece"])
    print({k: validation[k] for k in ("hard_negatives", "spam_eval", "lingspam_legitimate", "lingspam_spam")})


if __name__ == "__main__":
    main()
