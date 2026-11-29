"""Continue training the deployed email model on the second batch's new, unique mail only.

    .venv312\\Scripts\\python -m src.email_detection.training.continue_train [--allow-synthetic] [--exclude phishing_pot]

The deployed model (src/email_detection/inference.py DEFAULT_VERSION) is a linear SVM on TF-IDF word and character
n-grams. It is continued, not refitted:
  * the vocabulary and IDF are kept exactly, so the app reads text the same way and the names filter still holds;
  * the weights start from the saved ones and are trained further with the same loss (squared hinge, balanced classes)
    by mini-batch gradient descent on the new train split only. The first build's mail is never fed back in;
  * a pull towards the saved weights, (anchor / 2) * ||w - w_saved||^2, limits forgetting.
Words the saved vocabulary doesn't hold can't be learned; that is the cost of continuing rather than refitting.

Choices are made on validation only: the second batch's validation split and the first build's validation split (to see
forgetting). The anchor and learning rate are picked by recall at 1% validation false positives, without letting the
first build's validation recall fall more than 2 points. Platt calibration and the High and Moderate lines are then
refitted on the two validation splits together, by the first model's rules. No test split is read here.
Saves models/email_detection/<version>/ (refuses to overwrite) and reports/email_pipeline_v2/training_metrics.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import pyarrow.parquet as pq
from scipy import sparse
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from src.email_detection.inference import DEFAULT_VERSION, EmailClassifier
from src.email_detection.text_vectors import WORD_PATTERN
from src.email_detection.training.data import load as load_first
from src.url_detection.data_processing.common import ROOT, sha256, write_json
from src.url_detection.training import metrics

MODELS = ROOT / "models" / "email_detection"
RECORDS = ROOT / "data" / "processed" / "email_new" / "records.parquet"
REPORTS = ROOT / "reports" / "email_pipeline_v2"
VERSION = "email-tfidf-svm-private-2026.11.30"
SEED = 20261130
HIGH_FPR, MODERATE_FPR = 0.01, 0.03
GRID = [{"anchor": anchor, "lr": lr} for anchor in (1e-2, 1e-3, 1e-4) for lr in (0.05, 0.2)]
EPOCHS, BATCH = 8, 256
MAX_FIRST_RECALL_DROP = 0.02


class Frozen:
    """The saved model's vectorizers and weights, as scikit-learn objects for batch work. Parity with the app is checked."""

    def __init__(self, folder: Path) -> None:
        with np.load(folder / "model.npz", allow_pickle=False) as data:
            self.arrays = {key: data[key] for key in data.files}
        self.words = TfidfVectorizer(analyzer="word", ngram_range=(1, 2), vocabulary=[str(t) for t in self.arrays["word_vocab"]], sublinear_tf=True,
                                     token_pattern=WORD_PATTERN.pattern, dtype=np.float32).fit(["x"])  # pyright: ignore[reportArgumentType]
        self.chars = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), vocabulary=[str(t) for t in self.arrays["char_vocab"]], sublinear_tf=True,
                                     dtype=np.float32).fit(["x"])  # pyright: ignore[reportArgumentType]
        self.words.idf_ = self.arrays["word_idf"].astype(np.float64)
        self.chars.idf_ = self.arrays["char_idf"].astype(np.float64)
        self.coef = self.arrays["coef"].astype(np.float64)
        self.intercept = float(self.arrays["intercept"][0])

    def matrix(self, texts: list[str]) -> Any:
        return sparse.hstack([self.words.transform(texts), self.chars.transform(texts)]).tocsr()


def new_split(split: str, roles: set[str], exclude: set[str]) -> dict[str, Any]:
    table = pq.read_table(RECORDS, columns=["id", "dataset", "mapped_label", "role", "split", "group", "text", "features", "sub_source"])
    rows = [row for row in table.to_pylist() if row["split"] == split and row["role"] in roles and row["dataset"] not in exclude and row["mapped_label"] in ("phishing", "legitimate")]
    return {"text": [r["text"] for r in rows], "y": np.array([r["mapped_label"] == "phishing" for r in rows], dtype=np.int8),
            "group": [r["group"] for r in rows], "source": [r["dataset"] for r in rows], "features": [r["features"] for r in rows],
            "sub_source": [r["sub_source"] for r in rows], "id": [r["id"] for r in rows]}


def continue_fit(X: sparse.csr_matrix, y: np.ndarray, w0: np.ndarray, b0: float, *, anchor: float, lr: float, epochs: int, seed: int,
                 on_epoch) -> list[dict[str, Any]]:
    """Mini-batch gradient descent on balanced squared hinge plus the pull towards the saved weights. Returns one row per epoch."""
    signs = np.where(y == 1, 1.0, -1.0)
    weights = np.where(y == 1, len(y) / (2 * max(1, y.sum())), len(y) / (2 * max(1, len(y) - y.sum())))
    w, b = w0.copy(), b0
    order = np.random.default_rng(seed)
    history = []
    for epoch in range(1, epochs + 1):
        step = lr / np.sqrt(epoch)
        permutation = order.permutation(len(y))
        for start in range(0, len(y), BATCH):
            batch = permutation[start:start + BATCH]
            Xb, sb, cb = X[batch], signs[batch], weights[batch]
            margin = sb * (Xb @ w + b)
            slack = np.maximum(0.0, 1.0 - margin)
            g = -2.0 * slack * sb * cb / len(batch)
            w -= step * (Xb.T @ g + anchor * (w - w0))
            b -= step * float(g.sum())
        history.append({"epoch": epoch, "w": w.copy(), "b": b, **on_epoch(w, b)})
    return history


def recall_at(scores: np.ndarray, y: np.ndarray, fpr: float) -> float:
    line = metrics.threshold_for_fpr(scores, y, fpr)
    return float(((scores >= line) & (y == 1)).sum() / max(1, (y == 1).sum()))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--allow-synthetic", action="store_true", help="also train on E-PhishLLM's LLM-written mail")
    parser.add_argument("--exclude", nargs="*", default=[], help="datasets to leave out, e.g. phishing_pot for its non-commercial licence")
    parser.add_argument("--version", default=VERSION)
    args = parser.parse_args()
    started = time.perf_counter()
    folder = MODELS / args.version
    if (folder / "model.npz").exists():
        raise SystemExit(f"{folder} already has a model; a new version needs a new name.")
    base_folder = MODELS / DEFAULT_VERSION
    base = Frozen(base_folder)
    base_metadata = json.loads((base_folder / "metadata.json").read_text(encoding="utf-8"))
    roles = {"train_eligible"} | ({"synthetic"} if args.allow_synthetic else set())
    exclude = set(args.exclude)
    train, valid_new = new_split("train", roles, exclude), new_split("validation", {"train_eligible"}, exclude)
    valid_first = load_first("validation")
    print(f"train {len(train['y'])} ({int(train['y'].sum())} phishing); validation new {len(valid_new['y'])}, first build {len(valid_first['y'])}", flush=True)

    # Parity: the batch vectors and saved weights give the app's own margins.
    app = EmailClassifier(base_folder)
    sample = train["text"][:200]
    gap = float(np.max(np.abs(base.matrix(sample) @ base.coef + base.intercept - np.array([app.margin(text)[0] for text in sample]))))
    if gap > 1e-3:
        raise SystemExit(f"Batch vectors don't reproduce the app's margins (largest gap {gap:.2e}); nothing was trained.")
    t = time.perf_counter()
    X = base.matrix(train["text"])
    Xv_new, Xv_first = base.matrix(valid_new["text"]), base.matrix(valid_first["text"])
    vectorise = time.perf_counter() - t
    yv = np.concatenate([valid_new["y"], valid_first["y"]])

    def on_epoch(w: np.ndarray, b: float) -> dict[str, Any]:
        m_new, m_first = Xv_new @ w + b, Xv_first @ w + b
        both = np.concatenate([m_new, m_first])
        return {"recall_1pct_both": recall_at(both, yv, HIGH_FPR), "recall_1pct_new": recall_at(m_new, valid_new["y"], HIGH_FPR),
                "recall_1pct_first": recall_at(m_first, valid_first["y"], HIGH_FPR), "pr_auc_both": metrics.ranking(both, yv)["pr_auc"]}

    start = on_epoch(base.coef, base.intercept)
    print("saved model on validation:", start, flush=True)
    table, best = [], None
    t = time.perf_counter()
    for setting in GRID:
        for row in continue_fit(X, train["y"], base.coef, base.intercept, epochs=EPOCHS, seed=SEED, on_epoch=on_epoch, **setting):
            row = {**setting, **row}
            allowed = row["recall_1pct_first"] >= start["recall_1pct_first"] - MAX_FIRST_RECALL_DROP
            table.append({k: v for k, v in row.items() if k not in ("w", "b")} | {"allowed": allowed})
            print({k: (round(v, 4) if isinstance(v, float) else v) for k, v in table[-1].items()}, flush=True)
            if allowed and (best is None or (row["recall_1pct_both"], row["pr_auc_both"]) > (best["recall_1pct_both"], best["pr_auc_both"])):
                best = row
    fit = time.perf_counter() - t
    if best is None or (best["recall_1pct_both"], best["pr_auc_both"]) <= (start["recall_1pct_both"], start["pr_auc_both"]):
        write_json(REPORTS / "training_metrics.json", {"result": "no setting beat the saved model on validation; nothing saved",
                                                       "saved_model_on_validation": start, "grid": table})
        raise SystemExit("No setting beat the saved model on validation. Nothing was saved.")
    w, b = best["w"], best["b"]

    # Calibration on one half of both validation splits (by group), lines on all of validation, as for the first model.
    margins = np.concatenate([Xv_new @ w + b, Xv_first @ w + b])
    groups = valid_new["group"] + list(valid_first["group"])
    half = np.array([int(hashlib.blake2b(f"{SEED}:{g}".encode(), digest_size=4).hexdigest(), 16) % 2 for g in groups], dtype=bool)
    platt = LogisticRegression(C=1e6, max_iter=1000).fit(margins[half].reshape(-1, 1), yv[half])
    a, c = float(platt.coef_[0][0]), float(platt.intercept_[0])
    probability = 1.0 / (1.0 + np.exp(-(a * margins + c)))
    high, moderate = metrics.threshold_for_fpr(probability, yv, HIGH_FPR), metrics.threshold_for_fpr(probability, yv, MODERATE_FPR)

    folder.mkdir(parents=True, exist_ok=True)
    arrays = {**base.arrays, "coef": w.astype(np.float32), "intercept": np.array([b], dtype=np.float32)}
    np.savez_compressed(folder / "model.npz", **arrays)
    keep = {key: base_metadata[key] for key in ("privacy", "model", "input", "vectorizers", "engineered_features_shown_as_evidence") if key in base_metadata}
    by_source = {name: int(sum(1 for s in train["source"] if s == name)) for name in sorted(set(train["source"]))}
    metadata = {
        "version": args.version, "created_at": datetime.now(UTC).isoformat(timespec="seconds"), "status": "candidate", **keep,
        "continued_from": {"version": DEFAULT_VERSION, "weights_sha256": base_metadata["weights_sha256"],
                           "method": "same vocabulary and IDF; weights trained further by mini-batch gradient descent on balanced squared hinge, "
                                     "with (anchor/2)*||w - w_saved||^2; new mail only"},
        "training": {"anchor": best["anchor"], "learning_rate": best["lr"], "learning_rate_schedule": "lr / sqrt(epoch)", "epoch": best["epoch"],
                     "epochs_tried": EPOCHS, "batch": BATCH, "seed": SEED, "grid": GRID, "chosen_by": "recall at 1% false positives on both validation "
                     f"splits, first-build validation recall within {MAX_FIRST_RECALL_DROP:.0%} of the saved model's"},
        "calibration": {"platt": {"a": a, "b": c}, "fitted_on": "one half of both validation splits, split by group"},
        "thresholds": {"high": round(float(high), 6), "moderate": round(float(moderate), 6), "chosen_on": "validation (second batch and first build)",
                       "rule": f"high: at most {HIGH_FPR:.0%} of validation legitimate mail reaches it; moderate: at most {MODERATE_FPR:.0%}"},
        "dataset": {"records": "data/processed/email_new/records.parquet", "train_rows": len(train["y"]), "train_phishing": int(train["y"].sum()),
                    "train_by_source": by_source, "synthetic_in_training": args.allow_synthetic, "excluded": sorted(exclude),
                    "validation_rows": {"second_batch": len(valid_new["y"]), "first_build": len(valid_first["y"])},
                    "report": "reports/email_pipeline_v2/build_results.json"},
        "environment": {"python": platform.python_version(), "numpy": np.__version__, "machine": platform.platform()},
        "training_seconds": {"vectorising": round(vectorise, 1), "grid": round(fit, 1)},
    }
    metadata["weights_sha256"] = sha256(folder / "model.npz")
    (folder / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    chosen = {k: v for k, v in best.items() if k not in ("w", "b")}
    write_json(REPORTS / "training_metrics.json", {"version": args.version, "parity_gap": gap, "saved_model_on_validation": start, "chosen": chosen,
                                                   "grid": table, "thresholds": metadata["thresholds"], "calibration": metadata["calibration"],
                                                   "seconds": round(time.perf_counter() - started)})
    print(f"saved {folder}: {chosen}  High {high:.4f} Moderate {moderate:.4f}")


if __name__ == "__main__":
    main()
