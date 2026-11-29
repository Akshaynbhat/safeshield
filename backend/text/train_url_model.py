"""Train the full-URL model on real links.

    python -m backend.text.collect_url_data        (once, downloads)
    python -m backend.text.train_url_model

The model, its features and its file format are unchanged since the first version. What changed is the data.
The earlier training set held almost no genuine login pages, and matched pairs with made-up paths were used to
make up for it. Measured on real links that model found 9% of PhishTank's 2026 phishing at a line that flags 1%
of genuine login pages (see results/url_real_eval.json), because most real phishing is a bare domain or has
paths that weren't in the templates. Real genuine login pages are now in the training data themselves.

Three shortcuts are guarded against:
  * feeds write "site.in" and crawls write "site.in/", so a closing slash is dropped before features are made
  * a crawl rarely holds a site's front page, while feeds often list a bare domain, so the front page of every
    genuine site is added
  * inside each kind of path (front page, login or payment words, other), and inside .in and the rest, both
    labels carry the same total weight, so neither "login" nor ".in" nor a bare domain is evidence by itself

Splits, by registered domain (hosting suffixes counted as public):
  buckets 0-3, 5, 6 train; 4 validation (regularisation, calibration, lines); 7-9 locked, read only by
  evaluation/run_url_real_eval.py. OpenPhish is never trained on. Shared platforms and short links are left out
  (see collect_url_data.py).
"""

from __future__ import annotations

import argparse
import json
import math
import random
import re
import time
from collections import Counter
from datetime import UTC, datetime

import numpy as np

from backend.text.collect_url_data import MANIFEST, TABLE
from backend.text.evaluation.run_scam_model_eval import _apply_platt, ece, fit_platt
from backend.text.host_kind import ORDINARY, POPULAR, USER_CONTENT, VETTED
from backend.text.url_model import (
    MODEL_PATH,
    POPULAR_RESULTS_PATH,
    RESULTS_PATH,
    SIZE,
    features,
    reset,
)

SEED = 7
TRAIN_BUCKETS, VALIDATION_BUCKETS = (0, 1, 2, 3, 5, 6), (4,)
PER_DOMAIN = 5
SOURCE_CAP = 30_000
ALPHAS = (1e-7, 3e-7, 1e-6)
EPOCHS = 8
# A line is chosen so that no kind of genuine path is flagged more often than this on validation.
HIGH_FPR, MODERATE_FPR, POPULAR_FPR = 0.01, 0.03, 0.005
LINES = tuple(round(0.05 + 0.005 * step, 3) for step in range(190))
ACTION = re.compile(
    r"log-?in|sign-?in|logon|log_in|sign_in|banking|payment|paybill|pay-bill|/pay\b|checkout|account|verif|kyc|customer-?portal|register"
    r"|password|otp|/auth|secure|update|wallet|support|billing",
    re.IGNORECASE,
)
PATHS = ("root", "action", "other")


def path_type(url: str) -> str:
    rest = url.split("://", 1)[-1].partition("/")[2].strip("/")
    return "root" if not rest else "action" if ACTION.search(rest) else "other"


class Links:
    """Columns of one split, with the genuine front pages added."""

    def __init__(self, rows: dict, buckets: tuple[int, ...], kinds: tuple[str, ...], per_domain: int = PER_DOMAIN):
        order = [i for i in range(len(rows["url"])) if rows["bucket"][i] in buckets and rows["kind"][i] in kinds and rows["source"][i] != "openphish"]
        random.Random(SEED).shuffle(order)
        count: Counter = Counter()
        self.items: list[tuple[str, int, str, str, str]] = []
        fronts: set[str] = set()
        for i in order:
            label, host, kind = rows["label"][i], rows["host"][i], rows["kind"][i]
            count[rows["domain"][i], label] += 1
            if count[rows["domain"][i], label] > per_domain:
                continue
            self.items.append((rows["url"][i], label, rows["source"][i], host, kind))
            if label == 0 and host not in fronts and kind != USER_CONTENT:
                fronts.add(host)
                self.items.append((f"https://{host}/", 0, f"{rows['source'][i]}_front", host, kind))
        self.urls = [item[0] for item in self.items]
        self.label = np.array([item[1] for item in self.items])
        self.source = np.array([item[2] for item in self.items])
        self.indian = np.array([item[3].endswith(".in") for item in self.items])
        self.kind = np.array([item[4] for item in self.items])
        self.path = np.array([path_type(url) for url in self.urls])

    def weights(self) -> np.ndarray:
        weight = np.ones(len(self.label))
        for (source, label), size in Counter(zip(self.source, self.label, strict=True)).items():
            weight[(self.source == source) & (self.label == label)] = min(1.0, SOURCE_CAP / size)
        for path in PATHS:
            for indian in (True, False):
                cell = (self.path == path) & (self.indian == indian)
                half = weight[cell].sum() / 2
                for label in (0, 1):
                    pick = cell & (self.label == label)
                    if pick.any():
                        weight[pick] *= half / weight[pick].sum()
        return weight / weight.mean()


def _matrix(urls: list[str]):
    from scipy.sparse import csr_matrix  # pyright: ignore[reportMissingImports]

    indptr, indices, values = [0], [], []
    for url in urls:
        items = features(url)
        indices.extend(items)
        values.extend([1.0 / math.sqrt(max(1, len(items)))] * len(items))
        indptr.append(len(indices))
    matrix = csr_matrix((np.array(values, dtype=np.float32), np.array(indices, dtype=np.int32), np.array(indptr)), shape=(len(urls), SIZE))
    matrix.sum_duplicates()
    return matrix


def genuine_slices(links: Links, pick: np.ndarray) -> dict[str, np.ndarray]:
    genuine = pick & (links.label == 0)
    out = {path: genuine & (links.path == path) for path in PATHS}
    out[".in"] = genuine & links.indian
    out[".in action"] = genuine & links.indian & (links.path == "action")
    # PhreshPhish lists benign pages without their query, so a query could pass for a sign of phishing.
    out["with a query"] = genuine & np.array(["?" in url for url in links.urls])
    return {name: mask for name, mask in out.items() if mask.sum() >= 100}


def lowest_line(p: np.ndarray, slices: dict[str, np.ndarray], target: float, floor: float) -> float:
    return next((line for line in LINES if line >= floor and all((p[mask] >= line).mean() <= target for mask in slices.values())), LINES[-1])


def balanced(links: Links, pick: np.ndarray) -> np.ndarray:
    """Equal numbers of both labels for each kind of path, for calibration."""
    rng = np.random.default_rng(SEED)
    chosen = []
    for path in PATHS:
        sides = [np.flatnonzero(pick & (links.label == label) & (links.path == path)) for label in (0, 1)]
        size = min(len(side) for side in sides)
        chosen += [rng.choice(side, size, replace=False) for side in sides]
    return np.concatenate(chosen)


def shares(p: np.ndarray, masks: dict[str, np.ndarray], line: float) -> dict[str, float]:
    return {name: round(float((p[mask] >= line).mean()), 4) for name, mask in masks.items() if mask.any()}


def found_slices(links: Links, pick: np.ndarray) -> dict[str, np.ndarray]:
    bad = pick & (links.label == 1)
    out = {path: bad & (links.path == path) for path in PATHS}
    out[".in"] = bad & links.indian
    for source in ("phishtank", "phresh_train", "phresh_test", "pdb"):
        out[source] = bad & (links.source == source)
    return out


def main() -> None:
    import pyarrow.parquet as pq  # pyright: ignore[reportMissingImports]  # requirements-eval.txt
    from sklearn.linear_model import SGDClassifier  # pyright: ignore[reportMissingImports]  # requirements-eval.txt
    from sklearn.metrics import average_precision_score, roc_auc_score  # pyright: ignore[reportMissingImports]  # requirements-eval.txt

    parser = argparse.ArgumentParser()
    parser.add_argument("--search", action="store_true", help="print the candidates and stop before saving")
    args = parser.parse_args()
    started = time.perf_counter()
    rows = pq.read_table(TABLE).to_pydict()
    train = Links(rows, TRAIN_BUCKETS, (ORDINARY, POPULAR, VETTED))
    validation = Links(rows, VALIDATION_BUCKETS, (ORDINARY, POPULAR, VETTED))
    platform = Links(rows, VALIDATION_BUCKETS + TRAIN_BUCKETS, (USER_CONTENT,))
    print({"train": len(train.urls), "validation": len(validation.urls)}, flush=True)
    x_train, x_validation = _matrix(train.urls), _matrix(validation.urls)
    weight = train.weights()
    ordinary = validation.kind == ORDINARY
    slices = genuine_slices(validation, ordinary)
    found = found_slices(validation, ordinary)
    tried, best = [], None
    for alpha in ALPHAS:
        # tol=None runs every epoch, as documented. The stubs say float only.
        model = SGDClassifier(loss="log_loss", alpha=alpha, max_iter=EPOCHS, tol=None, random_state=SEED, average=True)  # pyright: ignore[reportArgumentType]
        model.fit(x_train, train.label, sample_weight=weight)
        p = model.predict_proba(x_validation)[:, 1]
        line = max(np.quantile(p[mask], 1 - HIGH_FPR) for mask in slices.values())
        recall = float(np.mean([(p[found[path]] > line).mean() for path in PATHS]))
        entry = {"alpha": alpha, "mean_recall_over_path_types": round(recall, 4), "recall": {name: round(float((p[mask] > line).mean()), 4) for name, mask in found.items() if mask.any()}}
        tried.append(entry)
        print(entry, round(time.perf_counter() - started), "s", flush=True)
        if best is None or recall > best[0]:
            best = (recall, alpha, model)
    if args.search or best is None:
        return
    _, alpha, model = best
    coef, intercept = model.coef_, model.intercept_
    assert coef is not None and intercept is not None, "a fitted model has weights"
    np.savez_compressed(MODEL_PATH, weights=coef[0].astype(np.float16), bias=np.array([intercept[0]], dtype=np.float32))
    reset()
    from backend.text.url_model import raw_score

    raw = np.array([raw_score(url) or 0.0 for url in validation.urls])
    pick = balanced(validation, ordinary)
    a, b = fit_platt(raw[pick].tolist(), validation.label[pick].tolist())
    p = np.array(_apply_platt(raw.tolist(), a, b))
    count_line = lowest_line(p, slices, HIGH_FPR, 0.5)
    moderate_line = min(lowest_line(p, slices, MODERATE_FPR, 0.3), count_line)

    known = (validation.kind == POPULAR) | (validation.kind == VETTED)
    known_slices = genuine_slices(validation, known)
    # Fitted on the mix as it is, about 3% phishing: the same address means less on a domain many people use.
    known_a, known_b = fit_platt(raw[known].tolist(), validation.label[known].tolist())
    known_p = np.array(_apply_platt(raw.tolist(), known_a, known_b))
    known_line = lowest_line(known_p, known_slices, POPULAR_FPR, 0.05)
    known_found = found_slices(validation, known)

    platform_p = np.array(_apply_platt([raw_score(url) or 0.0 for url in platform.urls], a, b))
    platform_genuine = (platform.label == 0) & ~np.array([item[3].endswith("service.gov.uk") for item in platform.items])
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8")) if MANIFEST.exists() else {}
    report = {
        "trained_on": datetime.now(UTC).date().isoformat(),
        "training_minutes": round((time.perf_counter() - started) / 60, 1),
        "data": {
            "phreshphish": "phreshphish/phreshphish, CC BY 4.0, address columns only",
            "common_crawl": "CC-MAIN-2026-47 index, random blocks",
            "feeds": "Phishing.Database (MIT), PhishTank verified and OpenPhish, all saved 2026-11-25",
            "manifest": manifest,
        },
        "sizes_used": {"train": len(train.urls), "train_phishing": int(train.label.sum()), "validation": len(validation.urls)},
        "model": f"SGD logistic regression, {SIZE} hashed features (float16), alpha {alpha}, {EPOCHS} epochs, averaged",
        "candidates": tried,
        "calibration": {
            "method": "Platt",
            "fitted_on": "Validation domains on ordinary hosts, equal numbers of both labels for each kind of path.",
            "platt": {"a": round(a, 6), "b": round(b, 6)},
            "phishing_share": 0.5,
            "validation_ece": round(ece(p[pick].tolist(), validation.label[pick].tolist()), 4),
            "validation_roc_auc": round(float(roc_auc_score(validation.label[ordinary], p[ordinary])), 4),
            "validation_pr_auc_balanced": round(float(average_precision_score(validation.label[pick], p[pick])), 4),
        },
        "count_line": {"value": count_line, "rule": f"Lowest line from 0.50 that flags at most {HIGH_FPR:.0%} of every kind of genuine link on validation.", "genuine_flagged": shares(p, slices, count_line), "phishing_found": shares(p, found, count_line)},
        "moderate_line": {"value": moderate_line, "rule": f"Lowest line from 0.30 that flags at most {MODERATE_FPR:.0%} of every kind of genuine link on validation. Counts as Moderate at most.", "genuine_flagged": shares(p, slices, moderate_line), "phishing_found": shares(p, found, moderate_line)},
        "platforms": {
            "note": "Shared platforms take no part in training. All buckets but the locked ones.",
            "genuine": int(platform_genuine.sum()),
            "at_count_line": {"genuine_flagged": round(float((platform_p[platform_genuine] >= count_line).mean()), 4), "phishing_found": round(float((platform_p[platform.label == 1] >= count_line).mean()), 4)},
            "at_moderate_line": {"genuine_flagged": round(float((platform_p[platform_genuine] >= moderate_line).mean()), 4), "phishing_found": round(float((platform_p[platform.label == 1] >= moderate_line).mean()), 4)},
        },
        "caveats": [
            "The address only. Threat lists, redirects, page content and domain age are separate checks.",
            "Phishing feeds list what people report. Phishing that nobody reported isn't represented.",
            "Common Crawl favours sites that other sites link to, so genuine sites nobody links to are under-represented.",
            "The score is calibrated where half the links are phishing and half of each kind of path. It isn't the chance that a link you receive is phishing.",
        ],
    }
    RESULTS_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    POPULAR_RESULTS_PATH.write_text(
        json.dumps(
            {
                "fitted_on": datetime.now(UTC).date().isoformat(),
                "data": "Validation domains on popular and vetted hosts, in the mix they come in.",
                "platt": {"a": round(known_a, 6), "b": round(known_b, 6)},
                "count_line": {"value": known_line, "rule": f"Lowest line that flags at most {POPULAR_FPR:.1%} of every kind of genuine link on validation.", "genuine_flagged": shares(known_p, known_slices, known_line), "phishing_found": shares(known_p, known_found, known_line)},
                "validation": {"genuine": int((known & (validation.label == 0)).sum()), "phishing": int((known & (validation.label == 1)).sum())},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(json.dumps({key: report[key] for key in ("calibration", "count_line", "moderate_line", "platforms")}, indent=1))
    print(POPULAR_RESULTS_PATH.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
