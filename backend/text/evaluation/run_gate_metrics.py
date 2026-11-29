"""Measure a message model for the registry gate (model_registry.py), on messages no model here trains on.

    python -m backend.text.evaluation.run_gate_metrics --model live
    python -m backend.text.evaluation.run_gate_metrics --model candidate:NAME [--extra-eval export/evaluation_isolated.jsonl]

Writes local_data/gate/<model>-<date>.json in the shape the gate reads, and never overwrites one. Run it for the live
model and for a candidate with the same options, then pass both files to ``model_registry evaluate``.

The rows (the "held-out" set):
  * abroad: real messages of the scam-shield validation split that aren't Indian (822 scams, 463 chats). Never trained on.
  * unseen_generator: 700 Indian messages written by an LLM other than the one in training. Never trained on. Synthetic.
  * extra (optional): the isolated evaluation rows of a feedback export. Never trainable by construction.
Not the development split (both models train on it) and never the final split.

How a level is reached: each model's own scores go through the app itself (run_app_eval.app_levels), with that model's
own score fit, so "High" means what the app would show. Links in these messages are read too, but no feed or live check runs.

Hard negatives here are genuine messages that use words scams use or that the rules flag; hard positives are scams with no
strong rule sign (prepare_datasets.py uses the same definitions).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from backend.text.paths import DATA_ROOT

OUT = DATA_ROOT / "gate"
HIGH = ("high", "critical")


def held_out(extra: Path | None) -> list[dict[str, Any]]:
    from backend.text.train_scam_classifier import abroad_messages, indian_written

    rows = [{"text": text, "label": label, "source": "abroad", "synthetic": False} for text, label in abroad_messages()]
    rows += [{"text": text, "label": label, "source": "unseen_generator", "synthetic": True} for text, label in indian_written()[1]]
    if extra:
        if extra.name == "training.jsonl":
            raise SystemExit("That is training data. Measure on evaluation_isolated.jsonl.")
        for line in extra.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                rows.append({"text": row["text"], "label": int(row["label"]), "source": "reviewed_feedback", "synthetic": False})
    return rows


def eval_set_name(rows: list[dict[str, Any]]) -> str:
    """Both models must be measured on exactly these rows; the gate compares this name."""
    digest = hashlib.sha256()
    for row in rows:
        digest.update(f"{row['label']}\t{row['text']}\n".encode())
    sources = ",".join(f"{name}:{sum(row['source'] == name for row in rows)}" for name in dict.fromkeys(row["source"] for row in rows))
    return f"held-out v1 [{sources}] sha256:{digest.hexdigest()[:16]}"


def hardness(rows: list[dict[str, Any]]) -> None:
    from backend.text.prepare_datasets import ALARMING
    from backend.text.scams import NONE_FOUND, STRONG, find_signs

    for row in rows:
        report = find_signs(row["text"])
        if row["label"] == 0:
            row["hard"] = bool(ALARMING.search(row["text"])) or report.assessment != NONE_FOUND
        else:
            row["hard"] = not any(sign.strength == STRONG for sign in report.signs)


def wilson(hits: int, size: int) -> list[float] | None:
    if not size:
        return None
    z, share = 1.96, hits / size
    middle = (share + z * z / (2 * size)) / (1 + z * z / size)
    half = z * (share * (1 - share) / size + z * z / (4 * size * size)) ** 0.5 / (1 + z * z / size)
    return [round(max(0.0, middle - half), 4), round(min(1.0, middle + half), 4)]


def _share(rows: list[dict[str, Any]], levels: list[str], pick) -> tuple[float | None, int, list[float] | None]:
    chosen = [level for row, level in zip(rows, levels, strict=True) if pick(row)]
    hits = sum(level in HIGH for level in chosen)
    return (round(hits / len(chosen), 4) if chosen else None), len(chosen), wilson(hits, len(chosen))


def metrics(rows: list[dict[str, Any]], levels: list[str], scores: list[float]) -> dict[str, Any]:
    """The gate's numbers from levels the app gave. Rows need ``label``, ``source`` and ``hard``."""
    out: dict[str, Any] = {"n": len(rows), "scams": sum(row["label"] for row in rows)}
    spec = {
        "recall_at_high": lambda row: row["label"] == 1,
        "hard_positive_recall": lambda row: row["label"] == 1 and row["hard"],
        "genuine_at_high": lambda row: row["label"] == 0,
        "hard_negative_at_high": lambda row: row["label"] == 0 and row["hard"],
    }
    for name, pick in spec.items():
        value, size, interval = _share(rows, levels, pick)
        out[name] = value
        out[f"{name}_n"] = size
        out[f"{name}_95"] = interval
    flagged = [level in HIGH for level in levels]
    caught = sum(flag and row["label"] == 1 for flag, row in zip(flagged, rows, strict=True))
    out["precision_at_high"] = round(caught / max(1, sum(flagged)), 4)
    clip = 1e-4
    out["log_loss"] = round(
        -statistics.fmean(
            math.log(min(max(score, clip), 1 - clip)) if row["label"] else math.log(1 - min(max(score, clip), 1 - clip))
            for row, score in zip(rows, scores, strict=True)
        ),
        4,
    ) if rows else None
    if rows and 0 < out["scams"] < len(rows):
        from backend.text.evaluation.run_scam_crossval import summary

        part = summary(scores, [row["label"] for row in rows])
        out |= {"pr_auc": part["pr_auc"], "brier": part["brier"], "ece": part.get("ece")}
    recall = out["recall_at_high"]
    out["false_negative_rate"] = round(1 - recall, 4) if recall is not None else None
    precision = out["precision_at_high"]
    out["f1_at_high"] = round(2 * precision * recall / (precision + recall), 4) if recall and precision else None
    out["by_source"] = {}
    for source in dict.fromkeys(row["source"] for row in rows):
        part = [(row, level) for row, level in zip(rows, levels, strict=True) if row["source"] == source]
        sub_rows, sub_levels = [row for row, _ in part], [level for _, level in part]
        out["by_source"][source] = {name: _share(sub_rows, sub_levels, pick)[0] for name, pick in spec.items()} | {"n": len(part)}
    return out


def _load(model: str):
    """(tokenizer, model, folder, its score fit or None for the live one)."""
    from transformers import AutoModelForSequenceClassification, AutoTokenizer  # pyright: ignore[reportMissingImports]

    from backend.text import scam_classifier

    if model == "live":
        kind, folder = scam_classifier.active_model()
        if kind != "finetuned" or folder is None:
            raise SystemExit(f"The live fine-tuned model isn't usable here: {scam_classifier.fallback_reason()}")
        fits = None
    else:
        name = model.split(":", 1)[1]
        folder = DATA_ROOT / "models" / "candidates" / name
        fusion = folder / "scam_fusion.json"
        if not fusion.exists():
            raise SystemExit(f"{fusion} is missing. Fit the candidate's score first (fit_scam_fusion.py).")
        fits = json.loads(fusion.read_text(encoding="utf-8"))["fits"]
    tokenizer = AutoTokenizer.from_pretrained(str(folder))
    network = AutoModelForSequenceClassification.from_pretrained(str(folder), use_safetensors=True)
    return tokenizer, network, folder, fits


def raw_scores(tokenizer, network, texts: list[str], device: str) -> tuple[list[float], float, float | None]:
    """As the app scores: masked, long messages by their highest window. Returns scores, median ms and peak MB."""
    import torch  # pyright: ignore[reportMissingImports]

    from backend.text.scam_classifier import MAX_TOKENS, combined, mask, windows

    network = network.to(device).eval()
    if device == "cuda":
        torch.cuda.reset_peak_memory_stats()

    def run(parts: list[str]) -> list[float]:
        batch = tokenizer([mask(part) for part in parts], padding=True, truncation=True, max_length=MAX_TOKENS, return_tensors="pt")
        with torch.inference_mode():
            logits = network(**{key: batch[key].to(device) for key in ("input_ids", "attention_mask")}).logits.float()
        return torch.softmax(logits, dim=-1)[:, 1].tolist()

    count = lambda part: len(tokenizer(mask(part), add_special_tokens=False)["input_ids"])
    pieces = [windows(text, count) for text in texts]
    flat = [part for group in pieces for part in group]
    out: list[float] = []
    for start in range(0, len(flat), 64):
        out += run(flat[start : start + 64])
    scores = iter(out)
    result = [combined([next(scores) for _ in group]) for group in pieces]
    # One message at a time, as a request arrives, on the first 200.
    timings = []
    for text in texts[:200]:
        started = time.perf_counter()
        run(windows(text, count))
        timings.append((time.perf_counter() - started) * 1000)
    peak = round(torch.cuda.max_memory_allocated() / 2**20, 1) if device == "cuda" else None
    return result, round(statistics.median(timings), 2), peak


def measure(model: str, extra: Path | None, device: str) -> dict[str, Any]:
    from backend.text import scam_score
    from backend.text.evaluation.run_app_eval import app_levels

    rows = held_out(extra)
    hardness(rows)
    tokenizer, network, folder, fits = _load(model)
    texts = [row["text"] for row in rows]
    started = time.perf_counter()
    scores, latency, peak = raw_scores(tokenizer, network, texts, device)
    scoring_minutes = round((time.perf_counter() - started) / 60, 2)
    del network
    if fits is not None:
        # The candidate's own fit, read the way the app reads one (scam_score.fits).
        scam_score.fits = lambda: fits
    found = app_levels(texts, dict(zip(texts, scores, strict=True)))
    result = metrics(rows, [level for level, _ in found], [score for _, score in found])
    return {
        "model": model,
        "folder": str(folder),
        "weights_sha256": _sha(Path(folder) / "model.safetensors"),
        "measured_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "eval_set": eval_set_name(rows),
        "split": "held_out",
        "device": device,
        "latency_ms_p50": latency,
        "peak_vram_mb": peak,
        "scoring_minutes": scoring_minutes,
        **result,
        "notes": [
            "unseen_generator rows are LLM-written: a check of wording, not of real messages.",
            "Rates come with 95% Wilson intervals; compare candidates on intervals, not on the third decimal.",
        ],
    }


def _sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", required=True, help="live, or candidate:NAME")
    parser.add_argument("--extra-eval", type=Path, help="evaluation_isolated.jsonl from a feedback export")
    parser.add_argument("--device", default="cuda")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.model != "live" and not args.model.startswith("candidate:"):
        parser.error("--model is live or candidate:NAME")
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out = args.out or OUT / f"{args.model.replace(':', '-')}-{stamp}.json"
    if out.exists():
        raise SystemExit(f"{out} exists; measurements are never overwritten.")
    result = measure(args.model, args.extra_eval, args.device)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    keys = ("eval_set", "recall_at_high", "hard_positive_recall", "genuine_at_high", "hard_negative_at_high", "precision_at_high",
            "log_loss", "latency_ms_p50", "peak_vram_mb")
    print(json.dumps({key: result[key] for key in keys}, indent=2))
    print(f"Written to {out}")


if __name__ == "__main__":
    main()
