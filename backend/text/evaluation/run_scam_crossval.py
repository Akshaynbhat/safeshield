"""Choose the fine-tuning recipe by leave-one-generator-out cross-validation.

    python -m backend.text.evaluation.run_scam_crossval [--recipes base,old,...] [--write]

Why this exists: the first fine-tune was trained on Gemini-written Indian messages. It then made
almost no mistakes on Gemini-written ones and flagged about a quarter of the genuine messages from
another generator, so it had largely learned one generator's style. Here each recipe is trained on one generator's
messages and scored on the other's, both ways, so every Indian message gets a prediction from a
model that never saw its generator.

The scores are used to choose a recipe and to fit the calibration. They are development figures,
not test figures. The locked test is Test B (see run_scam_locked_test.py), which is never used here.
"""

from __future__ import annotations

import argparse
import gc
import json
import random
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

from backend.text.evaluation.run_scam_model_eval import (
    INDIAN,
    SCAMSHIELD,
    _csv,
    _fetch,
    ece,
    pr_auc,
)
from backend.text.paths import DATA_ROOT
from backend.text.scam_classifier import MAX_TOKENS, MODEL_ID, MODEL_REVISION, mask

RESULTS = Path(__file__).parent / "results" / "scam_crossval.json"
OOF = DATA_ROOT / "scam_crossval"
SEED = 13


@dataclass(frozen=True)
class Recipe:
    epochs: int
    lr: float
    indian_repeat: int
    shield_rows: int
    smoothing: float = 0.0
    dropout: float = 0.1


RECIPES: dict[str, Recipe | None] = {
    "base": None,
    # What was shipped first.
    "old": Recipe(2, 2e-5, 4, 21054),
    "light": Recipe(1, 2e-5, 1, 6000),
    "smooth": Recipe(2, 2e-5, 1, 6000, smoothing=0.1),
    "smooth_drop": Recipe(2, 2e-5, 1, 6000, smoothing=0.1, dropout=0.3),
    "slow": Recipe(2, 1e-5, 1, 6000, smoothing=0.1),
}


def indian_rows() -> list[dict[str, str]]:
    return _csv(_fetch(*INDIAN, "data/synthetic_audited.csv")[0])


def generator_group(row: dict[str, str]) -> str:
    return "gemini" if row["generator"].startswith("gemini") else "gpt-oss"


def shield(split: str) -> list[tuple[str, int]]:
    return [(row["text"], int(row["label"].strip() == "scam")) for row in _csv(_fetch(*SCAMSHIELD, f"{split}.csv")[0])]


def balanced_sample(rows: list[tuple[str, int]], n: int, seed: int = SEED) -> list[tuple[str, int]]:
    if n >= len(rows):
        return list(rows)
    rng = random.Random(seed)
    out = []
    for label in (0, 1):
        group = [row for row in rows if row[1] == label]
        out += rng.sample(group, min(n // 2, len(group)))
    return out


def load_model(recipe: Recipe | None, device: str):
    import torch  # pyright: ignore[reportMissingImports]
    from transformers import AutoModelForSequenceClassification, AutoTokenizer  # pyright: ignore[reportMissingImports]

    torch.manual_seed(SEED)
    options = {"revision": MODEL_REVISION, "local_files_only": True}
    tokenizer = AutoTokenizer.from_pretrained(MODEL_ID, **options)
    extra = {"dropout": recipe.dropout, "seq_classif_dropout": max(0.2, recipe.dropout)} if recipe else {}
    model = AutoModelForSequenceClassification.from_pretrained(MODEL_ID, use_safetensors=True, **options, **extra).to(device)
    return tokenizer, model


def train(recipe: Recipe, indian: list[tuple[str, int]], device: str = "cuda"):
    """Fine-tune the base model on Indian rows plus a sample of scam-shield training rows."""
    import torch  # pyright: ignore[reportMissingImports]
    from transformers import get_linear_schedule_with_warmup  # pyright: ignore[reportMissingImports]

    tokenizer, model = load_model(recipe, device)
    data = balanced_sample(shield("train"), recipe.shield_rows) + indian * recipe.indian_repeat
    batch_size = 32
    steps = recipe.epochs * ((len(data) + batch_size - 1) // batch_size)
    optimizer = torch.optim.AdamW(model.parameters(), lr=recipe.lr, weight_decay=0.01)
    schedule = get_linear_schedule_with_warmup(optimizer, int(0.1 * steps), steps)
    from torch.amp.grad_scaler import GradScaler  # pyright: ignore[reportMissingImports]

    scaler = GradScaler(enabled=device == "cuda")
    loss_function = torch.nn.CrossEntropyLoss(label_smoothing=recipe.smoothing)
    model.train()
    for epoch in range(recipe.epochs):
        random.Random(SEED + epoch).shuffle(data)
        for start in range(0, len(data), batch_size):
            texts, labels = zip(*data[start : start + batch_size], strict=True)
            batch = tokenizer([mask(text) for text in texts], padding=True, truncation=True, max_length=MAX_TOKENS, return_tensors="pt")
            inputs = {key: batch[key].to(device) for key in ("input_ids", "attention_mask")}
            with torch.autocast(device_type="cuda", dtype=torch.float16, enabled=device == "cuda"):
                loss = loss_function(model(**inputs).logits, torch.tensor(labels, device=device))
            optimizer.zero_grad()
            scaler.scale(loss).backward()
            scaler.unscale_(optimizer)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(optimizer)
            scaler.update()
            schedule.step()
    return tokenizer, model.eval()


def predict(tokenizer, model, texts: list[str], device: str = "cuda") -> list[float]:
    import torch  # pyright: ignore[reportMissingImports]

    out: list[float] = []
    with torch.inference_mode():
        for start in range(0, len(texts), 64):
            batch = tokenizer([mask(text) for text in texts[start : start + 64]], padding=True, truncation=True, max_length=MAX_TOKENS, return_tensors="pt")
            inputs = {key: batch[key].to(device) for key in ("input_ids", "attention_mask")}
            out += [float(row[1]) for row in torch.softmax(model(**inputs).logits.double(), dim=-1)]
    return out


def release(*items) -> None:
    import torch  # pyright: ignore[reportMissingImports]

    del items
    gc.collect()
    torch.cuda.empty_cache()


def summary(p: list[float], y: list[int], line: float = 0.5) -> dict:
    scores, labels = np.array(p), np.array(y)
    safe, scam = scores[labels == 0], scores[labels == 1]
    clipped = np.clip(scores, 1e-6, 1 - 1e-6)
    return {
        "n": len(y),
        "recall": round(float((scam >= line).mean()), 4),
        "fpr": round(float((safe >= line).mean()), 4),
        "fpr_at_0.8": round(float((safe >= 0.8).mean()), 4),
        "recall_at_fpr_5pct": round(float((scam > np.quantile(safe, 0.95)).mean()), 4),
        "pr_auc": pr_auc(p, y),
        "log_loss": round(float(-np.mean(labels * np.log(clipped) + (1 - labels) * np.log(1 - clipped))), 4),
        "brier": round(float(np.mean((scores - labels) ** 2)), 4),
        "ece": ece(p, y),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--recipes", default=",".join(RECIPES))
    parser.add_argument("--device", default="cuda")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    rows = indian_rows()
    val = shield("val")
    OOF.mkdir(parents=True, exist_ok=True)
    report: dict = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else {"recipes": {}}
    for name in args.recipes.split(","):
        recipe = RECIPES[name]
        oof: dict[str, float] = {}
        per_fold, shield_scores = {}, []
        for held_out in ("gpt-oss", "gemini"):
            test = [row for row in rows if generator_group(row) == held_out]
            fit = [(row["text"], int(row["label"] == "scam")) for row in rows if generator_group(row) != held_out]
            tokenizer, model = train(recipe, fit, args.device) if recipe else load_model(None, args.device)
            model.eval()
            scores = predict(tokenizer, model, [row["text"] for row in test], args.device)
            oof.update({row["row_id"]: score for row, score in zip(test, scores, strict=True)})
            per_fold[f"tested_on_{held_out}"] = summary(scores, [int(row["label"] == "scam") for row in test])
            shield_scores.append(predict(tokenizer, model, [text for text, _ in val], args.device))
            release(tokenizer, model)
        mean_shield = [float(np.mean(pair)) for pair in zip(*shield_scores, strict=True)]
        entry = {
            "recipe": asdict(recipe) if recipe else None,
            "indian_out_of_fold": summary([oof[row["row_id"]] for row in rows], [int(row["label"] == "scam") for row in rows]),
            **per_fold,
            "scamshield_validation": summary(mean_shield, [label for _, label in val]),
        }
        report["recipes"][name] = entry
        (OOF / f"{name}.json").write_text(json.dumps({"oof": oof, "shield_val": mean_shield}), encoding="utf-8")
        print(name, json.dumps(entry["indian_out_of_fold"]), "shield", entry["scamshield_validation"]["fpr"], entry["scamshield_validation"]["recall"], flush=True)
    report["evaluated_on"] = datetime.now(UTC).date().isoformat()
    report["note"] = "Development figures from leave-one-generator-out training, uncalibrated. Used to choose a recipe, so not test figures."
    if args.write:
        RESULTS.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
