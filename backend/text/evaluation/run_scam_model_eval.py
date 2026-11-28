"""Compare scam detectors on the same held-out messages, and fit the scam model's calibration.

    python -m backend.text.evaluation.run_scam_model_eval [--device cuda] [--write]

Detectors compared:
  * rules      - backend/text/scams.py (flag = warning signs found)
  * phishing   - cybersectony phishing-email DistilBERT, the model this repo shipped first
  * scamshield - rasheq/scam-shield-distilbert v1.1.0, raw and calibrated

Evaluation sets (downloaded at pinned revisions into local_data/datasets, never committed):
  * scamshield_test  - rasheq/scam-shield-sms test split: 1,510 REAL messages (IMC 2025 smishing
    reports + Mishra & Soni). Never used for training or calibration. Safe messages are personal
    chats only, so false-alarm figures here are optimistic for bank and service messages.
  * indian_synthetic - Ridham115/indian-scam-sms-synthetic-audited: 1,580 LLM-written Indian scam
    messages and genuine look-alikes (bank, courier, OTP), incl. Hindi and code-mixed text.
    Synthetic: used to stress-test false alarms on hard negatives, not to estimate real accuracy.
  * handwritten      - backend/text/evaluation/scam_examples.jsonl (120, both splits), written by
    the same author as the rules, so the rules are favoured on it.

Calibration: Platt scaling of the scam model's logit, fitted on the scam-shield VALIDATION split
only, then judged on the test split by Brier score and expected calibration error (ECE).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import itertools
import json
import math
import time
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

from backend.text.paths import DATA_ROOT
from backend.text.scam_score import rule_points
from backend.text.scams import WARNING_SIGNS, find_signs

HERE = Path(__file__).parent
RESULTS = HERE / "results" / "scam_model_eval.json"
CACHE = DATA_ROOT / "datasets"
SCAMSHIELD = ("rasheq/scam-shield-sms", "08549fd9ca78fc14bd0f85fb07e7a7c8d7aca64e")
INDIAN = ("Ridham115/indian-scam-sms-synthetic-audited", "45e92c38ba20e973ef3ff5d1893a0a710f622018")
THRESHOLD = 0.5
ECE_BINS = 10


def fused_scam_score(assessment: str, model_probability: float | None) -> float:
    """The first fusion, kept so that the recorded figures can be reproduced. No longer deployed: see scam_score.py."""
    points = rule_points(assessment)
    return points if model_probability is None else max(points, model_probability)


def _fetch(repo: str, revision: str, path: str) -> tuple[bytes, str]:
    """Download one dataset file at a pinned revision, once. Returns its bytes and SHA-256."""
    from backend.text.safe_http import safe_request

    target = CACHE / repo.replace("/", "__") / revision / path
    if not target.exists():
        url = f"https://huggingface.co/datasets/{repo}/resolve/{revision}/{path}"
        body = safe_request(url, timeout_s=60.0, max_bytes=50 * 1024 * 1024, max_redirects=5).body
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(body)
    data = target.read_bytes()
    return data, hashlib.sha256(data).hexdigest()


def _csv(data: bytes) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))


def load_sets() -> tuple[dict[str, list[tuple[str, int]]], dict[str, str]]:
    hashes: dict[str, str] = {}
    sets: dict[str, list[tuple[str, int]]] = {}
    for split, name in (("val.csv", "scamshield_validation"), ("test.csv", "scamshield_test")):
        data, digest = _fetch(*SCAMSHIELD, split)
        hashes[f"{SCAMSHIELD[0]}/{split}"] = digest
        sets[name] = [(row["text"], int(row["label"].strip() == "scam")) for row in _csv(data)]
    data, digest = _fetch(*INDIAN, "data/synthetic_audited.csv")
    hashes[f"{INDIAN[0]}/data/synthetic_audited.csv"] = digest
    rows = _csv(data)
    label_key = next(key for key in ("label", "final_label", "audited_label") if key in rows[0])
    sets["indian_synthetic"] = [
        (row["text"], int(str(row[label_key]).strip().casefold() in {"scam", "1", "fraud", "phishing"})) for row in rows
    ]
    # The model reads English only, so the English rows are reported on their own too.
    sets["indian_synthetic_en"] = [
        (row["text"], int(str(row[label_key]).strip().casefold() == "scam")) for row in rows if row.get("language") == "en"
    ]
    handwritten = [json.loads(line) for line in (HERE / "scam_examples.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    sets["handwritten"] = [(row["text"], int(row["label"] == "scam")) for row in handwritten]
    return sets, hashes


def pr_auc(scores: list[float], labels: list[int]) -> float | None:
    """Average precision, the usual estimate of the area under the precision-recall curve."""
    positives = sum(labels)
    if not positives or positives == len(labels):
        return None
    order = sorted(range(len(scores)), key=lambda i: -scores[i])
    hits, total = 0, 0.0
    for rank, index in enumerate(order, start=1):
        if labels[index]:
            hits += 1
            total += hits / rank
    return round(total / positives, 4)


def ece(probabilities: list[float], labels: list[int], bins: int = ECE_BINS) -> float:
    edges = np.linspace(0, 1, bins + 1)
    p, y = np.array(probabilities), np.array(labels)
    error = 0.0
    for low, high in itertools.pairwise(edges):
        inside = (p >= low) & ((p < high) if high < 1 else (p <= high))
        if inside.any():
            error += inside.mean() * abs(p[inside].mean() - y[inside].mean())
    return round(float(error), 4)


def metrics(flags: list[bool], labels: list[int], scores: list[float] | None = None, probabilities: bool = False) -> dict:
    tp = sum(f and y for f, y in zip(flags, labels, strict=True))
    fp = sum(f and not y for f, y in zip(flags, labels, strict=True))
    fn = sum(not f and y for f, y in zip(flags, labels, strict=True))
    tn = sum(not f and not y for f, y in zip(flags, labels, strict=True))
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = 2 * precision * recall / (precision + recall) if precision and recall else None
    out = {
        "n": len(labels), "scams": sum(labels), "true_positive": tp, "false_positive": fp, "false_negative": fn, "true_negative": tn,
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "f1": round(f1, 4) if f1 is not None else None,
        "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else None,
    }
    if scores is not None:
        out["pr_auc"] = pr_auc(scores, labels)
        if probabilities:
            out["brier"] = round(float(np.mean((np.array(scores) - np.array(labels)) ** 2)), 4)
            out["ece"] = ece(scores, labels)
    return out


def fit_platt(raw: list[float], labels: list[int]) -> tuple[float, float]:
    """Fit p = sigmoid(a * logit(raw) + b) on log loss, as Platt (1999) describes.

    Platt's smoothed targets, (N+ + 1) / (N+ + 2) and 1 / (N- + 2), keep the fit finite when the
    validation scores separate the classes, and each Newton step is halved until the loss falls.
    """
    x = np.log(np.clip(raw, 1e-6, 1 - 1e-6) / (1 - np.clip(raw, 1e-6, 1 - 1e-6)))
    labels_array = np.array(labels, dtype=float)
    positives, negatives = labels_array.sum(), len(labels_array) - labels_array.sum()
    y = np.where(labels_array == 1, (positives + 1) / (positives + 2), 1 / (negatives + 2))

    def loss(a: float, b: float) -> float:
        z = a * x + b
        return float(np.sum(np.logaddexp(0, z) - y * z))

    a, b = 1.0, 0.0
    current = loss(a, b)
    for _ in range(200):
        p = 1 / (1 + np.exp(-np.clip(a * x + b, -30, 30)))
        w = p * (1 - p) + 1e-12
        gradient = np.array([np.sum((p - y) * x), np.sum(p - y)])
        hessian = np.array([[np.sum(w * x * x), np.sum(w * x)], [np.sum(w * x), np.sum(w)]]) + 1e-9 * np.eye(2)
        step = np.linalg.solve(hessian, gradient)
        scale = 1.0
        while scale > 1e-6 and loss(a - scale * step[0], b - scale * step[1]) > current:
            scale /= 2
        a, b = a - scale * step[0], b - scale * step[1]
        previous, current = current, loss(a, b)
        if abs(previous - current) < 1e-10:
            break
    return float(a), float(b)


def _apply_platt(raw: list[float], a: float, b: float) -> list[float]:
    out = []
    for value in raw:
        clipped = min(max(value, 1e-6), 1 - 1e-6)
        margin = a * math.log(clipped / (1 - clipped)) + b
        out.append(1 / (1 + math.exp(-max(-30.0, min(30.0, margin)))))
    return out


def _timed(function, texts: list[str]) -> tuple[list[float], float]:
    started = time.perf_counter()
    scores = function(texts)
    return scores, round(1000 * (time.perf_counter() - started) / max(1, len(texts)), 2)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()

    from backend.text.scam_classifier import (
        MODEL_ID,
        MODEL_REVISION,
        HuggingFaceScamClassifier,
    )
    from backend.text.scam_model import MODEL_ID as PHISHING_ID
    from backend.text.scam_model import HuggingFacePhishing

    sets, hashes = load_sets()
    scamshield = HuggingFaceScamClassifier(device=args.device)
    phishing = HuggingFacePhishing()

    val_texts, val_labels = zip(*sets["scamshield_validation"], strict=True)
    val_raw = scamshield.raw_scores(list(val_texts))
    a, b = fit_platt(val_raw, list(val_labels))

    # Single-message CPU latency, the way the API calls it.
    single = HuggingFaceScamClassifier(device="cpu")
    single.raw_scores(["warm up"])
    sample = [text for text, _ in sets["scamshield_test"][:50]]
    started = time.perf_counter()
    for text in sample:
        single.raw_scores([text])
    single_ms = round(1000 * (time.perf_counter() - started) / len(sample), 2)

    report: dict = {
        "evaluated_on": datetime.now(UTC).date().isoformat(),
        "threshold": THRESHOLD,
        "models": {
            "scamshield": {"id": MODEL_ID, "revision": MODEL_REVISION, "license": "apache-2.0"},
            "phishing": {"id": PHISHING_ID, "note": "phishing-email model, the earlier comparator"},
        },
        "datasets": {"scamshield": {"id": SCAMSHIELD[0], "revision": SCAMSHIELD[1]}, "indian": {"id": INDIAN[0], "revision": INDIAN[1]}, "sha256": hashes},
        "calibration": {
            "method": "Platt scaling of the scam model's logit",
            "fitted_on": "scamshield_validation",
            "n": len(val_labels),
            "platt": {"a": round(a, 6), "b": round(b, 6)},
        },
        "latency_ms_per_message": {"scamshield_cpu_single": single_ms},
        "sets": {},
    }
    for name in ("scamshield_test", "indian_synthetic", "indian_synthetic_en", "handwritten", "scamshield_validation"):
        texts, labels = (list(column) for column in zip(*sets[name], strict=True))
        assessments = [find_signs(text).assessment for text in texts]
        rules = [item == WARNING_SIGNS for item in assessments]
        raw, batch_ms = _timed(scamshield.raw_scores, texts)
        calibrated = _apply_platt(raw, a, b)
        points = [rule_points(item) for item in assessments]
        # Candidate fusions of the rules and the model. The deployed one is fused_scam_score.
        fused_max = [max(p, r) for p, r in zip(calibrated, points, strict=True)]
        fused_or = [1 - (1 - p) * (1 - r) for p, r in zip(calibrated, points, strict=True)]
        deployed = [fused_scam_score(item, p) for item, p in zip(assessments, calibrated, strict=True)]
        entry = {
            "rules": metrics(rules, labels, points),
            "scamshield_raw": metrics([s >= THRESHOLD for s in raw], labels, raw, probabilities=True),
            "scamshield_calibrated": metrics([s >= THRESHOLD for s in calibrated], labels, calibrated, probabilities=True),
            "scamshield_or_rules": metrics([s >= THRESHOLD or r for s, r in zip(calibrated, rules, strict=True)], labels),
            "fused_max": metrics([s >= THRESHOLD for s in fused_max], labels, fused_max, probabilities=True),
            "fused_noisy_or": metrics([s >= THRESHOLD for s in fused_or], labels, fused_or, probabilities=True),
            "deployed_scam_score": metrics([s >= THRESHOLD for s in deployed], labels, deployed, probabilities=True),
        }
        if name != "scamshield_validation":
            phish, phish_ms = _timed(phishing.predict, texts)
            entry["phishing_email_model"] = metrics([s >= THRESHOLD for s in phish], labels, phish)
            report["latency_ms_per_message"][f"phishing_batch_cpu_{name}"] = phish_ms
        report["latency_ms_per_message"][f"scamshield_batch_{args.device}_{name}"] = batch_ms
        report["sets"][name] = entry
    report["caveats"] = [
        "scamshield_test is real messages, but its safe messages are personal chats only, so its false-alarm rate is optimistic for bank, OTP and delivery messages.",
        "The scam model was trained on the scam-shield train split, so scamshield_test is in-distribution for it but unseen.",
        "indian_synthetic is LLM-written. Use it to compare false alarms on hard negatives, not as a real-world accuracy figure.",
        "handwritten was written by the author of the rules, so it favours the rules.",
        "Calibration was fitted on scamshield_validation only. Calibration may not transfer to other message mixes or scam prevalences.",
    ]
    text = json.dumps(report, indent=2)
    print(text)
    if args.write:
        RESULTS.write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
