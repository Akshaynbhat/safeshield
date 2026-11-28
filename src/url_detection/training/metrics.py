"""Metrics used for every model and split, so comparisons are like for like."""

from __future__ import annotations

import itertools
from collections import defaultdict
from typing import Any

import numpy as np


def threshold_for_fpr(scores: np.ndarray, labels: np.ndarray, fpr: float) -> float:
    """The lowest score threshold at which at most ``fpr`` of benign rows are flagged."""
    benign = np.sort(scores[labels == 0])
    if benign.size == 0:
        return 0.5
    index = int(np.ceil((1 - fpr) * benign.size)) - 1
    return float(np.nextafter(benign[min(max(index, 0), benign.size - 1)], np.inf))


def at_threshold(scores: np.ndarray, labels: np.ndarray, threshold: float) -> dict[str, Any]:
    flagged = scores >= threshold
    tp = int(np.sum(flagged & (labels == 1)))
    fp = int(np.sum(flagged & (labels == 0)))
    fn = int(np.sum(~flagged & (labels == 1)))
    tn = int(np.sum(~flagged & (labels == 0)))
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    return {
        "threshold": round(float(threshold), 6), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(2 * precision * recall / max(1e-12, precision + recall), 4),
        "false_positive_rate": round(fp / max(1, fp + tn), 5), "false_negative_rate": round(fn / max(1, fn + tp), 4),
    }


def ranking(scores: np.ndarray, labels: np.ndarray) -> dict[str, Any]:
    from sklearn.metrics import average_precision_score, roc_auc_score

    if len(set(labels.tolist())) < 2:
        return {"pr_auc": None, "roc_auc": None}
    return {"pr_auc": round(float(average_precision_score(labels, scores)), 5), "roc_auc": round(float(roc_auc_score(labels, scores)), 5)}


def calibration(probabilities: np.ndarray, labels: np.ndarray, bins: int = 15) -> dict[str, Any]:
    edges = np.linspace(0, 1, bins + 1)
    ece = 0.0
    table = []
    for low, high in itertools.pairwise(edges):
        mask = (probabilities >= low) & (probabilities < high if high < 1 else probabilities <= high)
        if mask.any():
            gap = abs(float(probabilities[mask].mean()) - float(labels[mask].mean()))
            ece += mask.mean() * gap
            table.append({"bin": f"{low:.2f}-{high:.2f}", "n": int(mask.sum()), "mean_score": round(float(probabilities[mask].mean()), 4),
                          "malicious_share": round(float(labels[mask].mean()), 4)})
    return {"ece": round(float(ece), 5), "brier": round(float(np.mean((probabilities - labels) ** 2)), 5), "bins": table}


def by_group(scores: np.ndarray, labels: np.ndarray, groups: list[str], threshold: float, minimum: int = 30) -> dict[str, Any]:
    index: dict[str, list[int]] = defaultdict(list)
    for position, group in enumerate(groups):
        index[group].append(position)
    out = {}
    for group, rows in sorted(index.items(), key=lambda item: -len(item[1])):
        if len(rows) < minimum:
            continue
        subset_scores, subset_labels = scores[rows], labels[rows]
        flagged = subset_scores >= threshold
        malicious, benign = subset_labels == 1, subset_labels == 0
        out[group] = {
            "n": len(rows), "malicious": int(malicious.sum()), "benign": int(benign.sum()),
            "recall": round(float(flagged[malicious].mean()), 4) if malicious.any() else None,
            "false_positive_rate": round(float(flagged[benign].mean()), 5) if benign.any() else None,
        }
    return out


def summary(scores: np.ndarray, labels: np.ndarray, threshold: float) -> dict[str, Any]:
    return {"n": int(labels.size), "malicious": int(labels.sum()), **ranking(scores, labels), "at_threshold": at_threshold(scores, labels, threshold)}
