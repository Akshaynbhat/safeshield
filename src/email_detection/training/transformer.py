"""Compact transformer candidate for email: fine-tune distilbert-base-uncased (66M parameters, 268 MB, from Hugging Face) on
train, score validation. The test split is not read. (The cached multilingual-e5-small was an incomplete download, and the
cached phishing-tuned DistilBERT was trained by others on data that likely overlaps these corpora, so neither is a start.)

    .venv312\\Scripts\\python -m src.email_detection.training.transformer [--epochs 3] [--max-length 256]

Sized for a 6 GB RTX 4050: mixed precision, batch 16, sequence 256. Writes reports/email_pipeline/transformer_results.json;
the weights are kept only under local_data/ (never committed) and only if asked with --save.
"""

from __future__ import annotations

import argparse
import time
from pathlib import Path

import numpy as np
import torch
from torch.utils.data import DataLoader

from src.email_detection.data.build import REPORTS, SEED
from src.email_detection.training.benchmark import score_report
from src.email_detection.training.data import hard_negative_masks, load
from src.url_detection.data_processing.common import ROOT, write_json

MODEL = "distilbert-base-uncased"


def main() -> None:
    from transformers import (
        AutoModelForSequenceClassification,
        AutoTokenizer,
        get_linear_schedule_with_warmup,
    )

    parser = argparse.ArgumentParser()
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--max-length", type=int, default=256)
    parser.add_argument("--batch", type=int, default=16)
    parser.add_argument("--lr", type=float, default=3e-5)
    parser.add_argument("--save", action="store_true")
    parser.add_argument("--model", default=MODEL)
    args = parser.parse_args()
    torch.manual_seed(SEED)
    np.random.seed(SEED)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    train, valid = load("train"), load("validation")
    tokenizer = AutoTokenizer.from_pretrained(args.model)
    model = AutoModelForSequenceClassification.from_pretrained(args.model, num_labels=2).to(device)

    def batches(texts, labels, shuffle):
        order = np.random.permutation(len(texts)) if shuffle else np.arange(len(texts))
        rows = [(texts[i], int(labels[i])) for i in order]
        return DataLoader(rows, batch_size=args.batch, shuffle=False,
                          collate_fn=lambda chunk: (tokenizer([t for t, _ in chunk], truncation=True, max_length=args.max_length, padding=True, return_tensors="pt"),
                                                    torch.tensor([label for _, label in chunk])))

    weights = torch.tensor([1.0, (train["y"] == 0).sum() / max(1, train["y"].sum())], dtype=torch.float32, device=device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    steps = args.epochs * ((len(train["y"]) + args.batch - 1) // args.batch)
    schedule = get_linear_schedule_with_warmup(optimizer, int(0.06 * steps), steps)
    scaler = torch.amp.GradScaler(enabled=device == "cuda")
    started = time.perf_counter()
    torch.cuda.reset_peak_memory_stats() if device == "cuda" else None
    history = []

    def score(data) -> np.ndarray:
        model.eval()
        out = []
        with torch.no_grad():
            for inputs, _ in batches(data["text"], data["y"], False):
                with torch.autocast(device_type="cuda", dtype=torch.float16, enabled=device == "cuda"):
                    logits = model(**{k: v.to(device) for k, v in inputs.items()}).logits
                out.append(torch.softmax(logits.float(), -1)[:, 1].cpu().numpy())
        return np.concatenate(out)

    hard = hard_negative_masks(valid)
    for epoch in range(args.epochs):
        model.train()
        total = 0.0
        for inputs, labels in batches(train["text"], train["y"], True):
            optimizer.zero_grad(set_to_none=True)
            with torch.autocast(device_type="cuda", dtype=torch.float16, enabled=device == "cuda"):
                logits = model(**{k: v.to(device) for k, v in inputs.items()}).logits
                loss = torch.nn.functional.cross_entropy(logits.float(), labels.to(device), weight=weights)
            scaler.scale(loss).backward()
            scaler.unscale_(optimizer)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(optimizer)
            scaler.update()
            schedule.step()
            total += float(loss)
        t = time.perf_counter()
        scores = score(valid)
        ms = 1000 * (time.perf_counter() - t) / len(valid["y"])
        row = score_report(scores, valid["y"], hard, {"epoch": epoch + 1, "train_loss": round(total, 2), "score_ms_per_message_batch": round(ms, 2)})
        history.append(row)
        print(f"epoch {epoch + 1}: PR-AUC {row['pr_auc']:.4f} ROC {row['roc_auc']:.4f} recall@1% {row['at_1pct_fpr']['recall']:.3f} "
              f"hard {[v['flagged'] for v in row['hard_negatives_flagged'].values()]} ({ms:.2f} ms/message)", flush=True)
    best = max(history, key=lambda row: row["pr_auc"])
    spam, cross = load("spam_eval"), load("cross_corpus")
    line_scores = score(valid)
    from src.url_detection.training import metrics

    line = metrics.threshold_for_fpr(line_scores, valid["y"], 0.01)
    cross_scores = score(cross)
    legit = np.array([label == "legitimate" for label in cross["label"]])
    results = {"model": args.model, "device": device, "gpu": torch.cuda.get_device_name(0) if device == "cuda" else None, "args": vars(args),
               "epochs": history, "best_epoch": best["epoch"], "last": history[-1],
               "spam_eval_flagged": round(float((score(spam) >= line).mean()), 4),
               "lingspam_legitimate_flagged": round(float((cross_scores[legit] >= line).mean()), 4),
               "lingspam_spam_flagged": round(float((cross_scores[~legit] >= line).mean()), 4),
               "peak_gpu_memory_mb": round(torch.cuda.max_memory_allocated() / 1e6) if device == "cuda" else None,
               "parameters": sum(p.numel() for p in model.parameters()), "seconds": round(time.perf_counter() - started)}
    if args.save:
        folder = ROOT / "local_data" / "models" / "email_transformer"
        folder.mkdir(parents=True, exist_ok=True)
        model.save_pretrained(folder)
        tokenizer.save_pretrained(folder)
        results["saved_to"] = str(Path("local_data/models/email_transformer"))
    write_json(REPORTS / "transformer_results.json", results)
    print({k: results[k] for k in ("spam_eval_flagged", "lingspam_legitimate_flagged", "lingspam_spam_flagged", "peak_gpu_memory_mb", "seconds")})


if __name__ == "__main__":
    main()
