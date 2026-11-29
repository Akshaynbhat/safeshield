"""Train the scam-message model on corrected labels and real Indian messages.

    python -m backend.text.collect_indian_messages                         (once, downloads)
    python -m backend.text.train_scam_classifier --folds 3                 (development figures)
    python -m backend.text.train_scam_classifier --full                    (the weights the app uses)
    python -m backend.text.fit_scam_fusion                                 (the score; run after --full)

Why it was rebuilt on 25 November 2026. On real Indian messages the earlier model scored 90% of genuine service
messages and 71% of genuine bank alerts at 0.5 or above. The cause was in the base model's training data: it took
every public report of a suspicious message as a scam, and people also post their bank's and their shop's real
messages. Of 835 ambiguous Indian rows read one by one, 547 weren't scams (see collect_indian_messages.py).

Data:
  * scam-shield train split (CC BY 4.0, pinned), with those rows relabelled or, when unclear, left out
  * LLM-written Indian messages by Gemini models (CC BY 4.0, pinned). The other generator's are a test
  * real Indian messages, dev half only

``--model`` picks the starting weights. The choice between the English model the project had and MuRIL, which reads
17 Indian languages and their Romanised forms, is in results/scam_model_choice.json.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import time
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

from backend.text.collect_indian_messages import INDIAN as INDIAN_WORDS
from backend.text.collect_indian_messages import LABELS, OUT, text_hash
from backend.text.evaluation.run_scam_model_eval import (
    INDIAN,
    SCAMSHIELD,
    _csv,
    _fetch,
    pr_auc,
)
from backend.text.paths import DATA_ROOT
from backend.text.scam_classifier import (
    FINETUNE_RESULTS,
    FINETUNED_DIR,
    MAX_TOKENS,
    MODEL_ID,
    MODEL_REVISION,
    combined,
    file_sha256,
    mask,
    windows,
)

SEED = 13
MURIL = ("google/muril-base-cased", "afd9f36c7923d54e97903922ff1b260d091d202f")
# "live" continues from the weights in use (since 28 November 2026), at a lower rate, for candidates trained on feedback.
STARTS = {"english": (MODEL_ID, MODEL_REVISION, 2e-5, 32), "muril": (*MURIL, 3e-5, 24), "live": (str(FINETUNED_DIR), None, 1e-5, 24)}
CANDIDATES = DATA_ROOT / "models" / "candidates"
OOF = DATA_ROOT / "scam_folds"
CHOICE = Path(__file__).parent / "evaluation" / "results" / "scam_model_choice.json"
REAL_REPEAT = 4
# Scams, service messages and bank alerts are few next to advertising and chat.
RARE_REPEAT = 3
RARE = ("scam", "service", "bank_alert")
Row = tuple[str, int]


def real_messages(split: str) -> list[dict]:
    # Messages can hold line separators that splitlines would break on.
    rows = [json.loads(line) for line in OUT.read_text(encoding="utf-8").split("\n") if line]
    return [row for row in rows if row["split"] == split]


def shield_train() -> list[Row]:
    fixed = json.loads(LABELS.read_text(encoding="utf-8"))["base_training_rows"]
    out: list[Row] = []
    for row in _csv(_fetch(*SCAMSHIELD, "train.csv")[0]):
        label, repeat = int(row["label"].strip() == "scam"), 1
        read = fixed.get(text_hash(row["text"])) if row["source"] == "imc2025" else None
        if read == "x":
            continue
        if read:
            label, repeat = int(read == "s"), 2
        out += [(row["text"], label)] * repeat
    return out


def indian_written() -> tuple[list[Row], list[Row]]:
    """(by Gemini models, by the other generator). The second is never trained on."""
    rows = _csv(_fetch(*INDIAN, "data/synthetic_audited.csv")[0])
    seen = [(row["text"], int(row["label"] == "scam")) for row in rows if row["generator"].startswith("gemini")]
    unseen = [(row["text"], int(row["label"] == "scam")) for row in rows if not row["generator"].startswith("gemini")]
    return seen, unseen


def abroad_messages() -> list[Row]:
    """Real messages of the scam-shield validation split that aren't Indian. Never trained on."""
    rows = [(row["text"], int(row["label"].strip() == "scam")) for row in _csv(_fetch(*SCAMSHIELD, "val.csv")[0])]
    return [(text, label) for text, label in rows if not INDIAN_WORDS.search(text)]


def repeated(rows: list[dict]) -> list[Row]:
    return [(row["text"], row["label"]) for row in rows for _ in range(REAL_REPEAT * (RARE_REPEAT if row["category"] in RARE else 1))]


# For a GPU of about 4 GB. The word-embedding table (151M of MuRIL's 237M parameters) is frozen, the network recomputes its
# activations instead of keeping them, and each batch is run in parts with the gradients added up, so the update is the
# same batch of 24. Freezing the table is a change of recipe: compare models trained the same way.
MICRO_BATCH = 8


class Trainer:
    def __init__(self, start: str, device: str, epochs: int, low_memory: bool = False):
        from transformers import AutoTokenizer  # pyright: ignore[reportMissingImports]

        self.name, self.revision, self.rate, self.batch = STARTS[start]
        self.device, self.epochs, self.low_memory = device, epochs, low_memory
        self.tokenizer = AutoTokenizer.from_pretrained(self.name, revision=self.revision)

    def _inputs(self, texts: list[str]) -> dict:
        batch = self.tokenizer([mask(text) for text in texts], padding=True, truncation=True, max_length=MAX_TOKENS, return_tensors="pt")
        return {key: batch[key].to(self.device) for key in ("input_ids", "attention_mask")}

    def fit(self, rows: list[Row]):
        import torch  # pyright: ignore[reportMissingImports]
        from transformers import (  # pyright: ignore[reportMissingImports]
            AutoModelForSequenceClassification,
            get_linear_schedule_with_warmup,
        )

        torch.manual_seed(SEED)
        rng = random.Random(SEED)
        # MuRIL is published as a pickle only, so it is loaded with weights_only, which runs no code.
        model = AutoModelForSequenceClassification.from_pretrained(self.name, revision=self.revision, num_labels=2, weights_only=True).to(self.device)
        if self.low_memory:
            model.get_input_embeddings().weight.requires_grad_(False)
            model.gradient_checkpointing_enable()
        trained = [parameter for parameter in model.parameters() if parameter.requires_grad]
        steps = math.ceil(len(rows) / self.batch) * self.epochs
        optimizer = torch.optim.AdamW(trained, lr=self.rate, weight_decay=0.01)
        schedule = get_linear_schedule_with_warmup(optimizer, int(0.1 * steps), steps)
        from torch.amp.grad_scaler import GradScaler  # pyright: ignore[reportMissingImports]

        scaler = GradScaler(enabled=self.device == "cuda")
        model.train()
        part = MICRO_BATCH if self.low_memory else self.batch
        started, rows = time.perf_counter(), list(rows)
        for epoch in range(self.epochs):
            rng.shuffle(rows)
            total = 0.0
            for start in range(0, len(rows), self.batch):
                batch = rows[start : start + self.batch]
                optimizer.zero_grad()
                for first in range(0, len(batch), part):
                    texts, labels = zip(*batch[first : first + part], strict=True)
                    with torch.autocast(device_type="cuda", dtype=torch.float16, enabled=self.device == "cuda"):
                        logits = model(**self._inputs(list(texts))).logits
                        loss = torch.nn.functional.cross_entropy(logits, torch.tensor(labels, device=self.device), label_smoothing=0.03)
                    # Weighted by its share of the batch, so the parts add up to the batch's mean loss.
                    share = len(texts) / len(batch)
                    scaler.scale(loss * share).backward()
                    total += float(loss) * share
                scaler.unscale_(optimizer)
                torch.nn.utils.clip_grad_norm_(trained, 1.0)
                scaler.step(optimizer)
                scaler.update()
                schedule.step()
            print(f"epoch {epoch + 1}: loss {total / math.ceil(len(rows) / self.batch):.4f}, {time.perf_counter() - started:.0f} s", flush=True)
        return model.eval()

    def score(self, model, texts: list[str]) -> list[float]:
        """As the app scores: a long message by its highest window."""
        import torch  # pyright: ignore[reportMissingImports]

        count = lambda part: len(self.tokenizer(mask(part), add_special_tokens=False)["input_ids"])
        pieces = [windows(text, count) for text in texts]
        flat = [part for group in pieces for part in group]
        out: list[float] = []
        with torch.inference_mode(), torch.autocast(device_type="cuda", dtype=torch.float16, enabled=self.device == "cuda"):
            for start in range(0, len(flat), 64):
                out += torch.softmax(model(**self._inputs(flat[start : start + 64])).logits.float(), dim=-1)[:, 1].tolist()
        scores = iter(out)
        return [combined([next(scores) for _ in group]) for group in pieces]


def described(folder: Path) -> dict[str, dict]:
    """Every file the model needs, so that moving it can be checked (model_bundle.py)."""
    return {path.name: {"bytes": path.stat().st_size, "sha256": file_sha256(path)} for path in sorted(folder.iterdir()) if path.is_file()}


def category_rates(rows: list[dict], scores: np.ndarray, line: float = 0.5) -> dict:
    category = np.array([row["category"] for row in rows])
    out: dict[str, float | None] = {name: round(float((scores[category == name] >= line).mean()), 4) for name in ("scam", "service", "bank_alert", "promo", "chat")}
    labels = [row["label"] for row in rows]
    # pr_auc rounds to 4 places, and is None when only one class is present.
    out["pr_auc"] = pr_auc(scores.tolist(), labels)
    service = np.isin(category, ("scam", "service", "bank_alert"))
    out["pr_auc_scam_against_service_and_alerts"] = pr_auc(scores[service].tolist(), [labels[i] for i in np.flatnonzero(service)])
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", choices=sorted(STARTS), default="muril")
    parser.add_argument("--device", default="cuda")
    parser.add_argument("--epochs", type=int, default=2)
    parser.add_argument("--folds", type=int, default=0)
    parser.add_argument("--tag", default="", help="added to the name of the folds file, so that an experiment doesn't replace the scores in use")
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--candidate", default="", help="train full weights into local_data/models/candidates/NAME; the live model is untouched")
    parser.add_argument("--extra", type=Path, help="extra rows to train on, such as training.jsonl from a feedback export")
    parser.add_argument(
        "--extra-repeat", type=int, default=REAL_REPEAT,
        help=f"times each --extra row is repeated (default {REAL_REPEAT}, as for reviewed feedback). Use 1 for a large synthetic set, "
        "such as prepare_scamshield_hf.py's, which would otherwise swamp the base data",
    )
    parser.add_argument("--low-memory", action="store_true", help="for a GPU of about 4 GB: frozen word embeddings, recomputed activations, batches in parts")
    parser.add_argument("--replace-live", action="store_true", help="with --full and no --candidate: overwrite the live weights (back them up first)")
    args = parser.parse_args()
    if args.extra_repeat < 1:
        parser.error("--extra-repeat is 1 or more.")
    if args.full and not args.candidate and not args.replace_live:
        parser.error("--full overwrites the live model. Use --candidate NAME instead, or add --replace-live after backing up local_data/models.")
    shield, (written, unseen) = shield_train(), indian_written()
    dev = real_messages("dev")
    common = shield + written * 2
    extra = extra_rows(args.extra) if args.extra else []
    common += [row for row in extra for _ in range(args.extra_repeat)]
    trainer = Trainer(args.model, args.device, args.epochs, args.low_memory)
    print({"shield": len(shield), "shield_scams": sum(label for _, label in shield), "written": len(written), "real_dev": len(dev),
           "extra": len(extra), "extra_repeat": args.extra_repeat}, flush=True)
    if args.folds:
        import torch  # pyright: ignore[reportMissingImports]

        scores, other, far = {}, [], []
        abroad = [text for text, _ in abroad_messages()]
        for fold in range(args.folds):
            model = trainer.fit(common + repeated([row for row in dev if int(row["cid"], 16) % args.folds != fold]))
            held = [row for row in dev if int(row["cid"], 16) % args.folds == fold]
            scores.update(zip((row["cid"] for row in held), trainer.score(model, [row["text"] for row in held]), strict=True))
            other.append(trainer.score(model, [text for text, _ in unseen]))
            far.append(trainer.score(model, abroad))
            del model
            torch.cuda.empty_cache()
        OOF.mkdir(parents=True, exist_ok=True)
        saved = {"dev": scores, "unseen_generator": np.mean(other, axis=0).tolist(), "abroad": np.mean(far, axis=0).tolist()}
        (OOF / f"{args.model}{args.tag}.json").write_text(json.dumps(saved), encoding="utf-8")
        print(json.dumps(category_rates(dev, np.array([scores[row["cid"]] for row in dev]))))
    if args.candidate:
        train_candidate(args, trainer, common + repeated(dev), {"scam_shield_after_relabelling": len(shield), "gemini_written": len(written), "real_dev": len(dev), "extra": len(extra), "extra_repeat": args.extra_repeat})
    elif args.full:
        started = time.perf_counter()
        model = trainer.fit(common + repeated(dev))
        FINETUNED_DIR.mkdir(parents=True, exist_ok=True)
        # An earlier model's tokenizer files would be mixed into this one's.
        for name in ("added_tokens.json", "special_tokens_map.json", "tokenizer.json", "tokenizer_config.json", "vocab.txt"):
            (FINETUNED_DIR / name).unlink(missing_ok=True)
        # Half precision halves the file. The app loads it in full precision on the CPU.
        model.half().to("cpu").save_pretrained(FINETUNED_DIR, safe_serialization=True)
        trainer.tokenizer.save_pretrained(FINETUNED_DIR)
        report = {
            "trained_on": datetime.now(UTC).date().isoformat(),
            "start": {"id": trainer.name, "revision": trainer.revision},
            "method": f"{args.epochs} epochs, lr {trainer.rate}, batch {trainer.batch}, max {MAX_TOKENS} tokens, label smoothing 0.03, seed {SEED}."
        + (f" Low memory: word embeddings frozen, gradient checkpointing, parts of {MICRO_BATCH}." if args.low_memory else ""),
            "training_minutes": round((time.perf_counter() - started) / 60, 1),
            "device": args.device,
            "sizes": {"scam_shield_after_relabelling": len(shield), "gemini_written": len(written), "real_dev": len(dev)},
            "datasets": {"scamshield": {"id": SCAMSHIELD[0], "revision": SCAMSHIELD[1]}, "indian_written": {"id": INDIAN[0], "revision": INDIAN[1]}, "real": "collect_indian_messages.py"},
            "retained": True,
            "why_retained": "See scam_model_choice.json and scam_real_eval.json.",
            # The app only uses weights with this hash. After retraining, refit the score: fit_scam_fusion.py.
            "weights_sha256": file_sha256(FINETUNED_DIR / "model.safetensors"),
            "files": described(FINETUNED_DIR),
            "caveats": [
                "Real Indian scams are few: 54 in training and 56 in the final test, one per template.",
                "One annotator, an AI assistant, labelled the reports from their text alone.",
                "Reports date from 2017 to 2023 and chats from 2011 to 2024. Newer scams aren't represented.",
                "Weights are not committed. Without them the base model is used, which flags most genuine service messages.",
            ],
        }
        FINETUNE_RESULTS.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({key: report[key] for key in ("weights_sha256", "training_minutes")}))


def extra_rows(path: Path) -> list[Row]:
    """Rows from a feedback export. Rows from the isolated evaluation file are refused, so it can't leak into training."""
    if path.name == "evaluation_isolated.jsonl":
        raise SystemExit("That is the isolated evaluation file. It is never trained on.")
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    # Feedback samples are masked, so the final messages are compared masked too. Only their texts are read, to leave
    # them out: nothing is measured on them here.
    clean = lambda text: " ".join(mask(text).casefold().split())
    final = {clean(row["text"]) for row in real_messages("final")}
    out = [(row["text"], int(row["label"])) for row in rows if row.get("text") and clean(row["text"]) not in final]
    if len(out) < len(rows):
        print(f"{len(rows) - len(out)} extra rows left out: empty, or the same as a final-test message.", flush=True)
    return out


def train_candidate(args, trainer: Trainer, rows: list[Row], sizes: dict) -> None:
    """Full weights into a new folder, with their own results file. Nothing in use is changed (model_registry.py)."""
    import re as _re

    if not _re.fullmatch(r"[a-z0-9][a-z0-9-]{1,40}", args.candidate):
        raise SystemExit("A candidate name is 2 to 41 lowercase letters, digits or dashes.")
    folder = CANDIDATES / args.candidate
    if folder.exists():
        raise SystemExit(f"{folder} exists. Choose another name: a candidate is never overwritten.")
    started = time.perf_counter()
    model = trainer.fit(rows)
    folder.mkdir(parents=True)
    model.half().to("cpu").save_pretrained(folder, safe_serialization=True)
    trainer.tokenizer.save_pretrained(folder)
    report = {
        "trained_on": datetime.now(UTC).date().isoformat(),
        "start": {"id": trainer.name if args.model != "live" else "live model", "revision": trainer.revision},
        "method": f"{args.epochs} epochs, lr {trainer.rate}, batch {trainer.batch}, max {MAX_TOKENS} tokens, label smoothing 0.03, seed {SEED}."
        + (f" Low memory: word embeddings frozen, gradient checkpointing, parts of {MICRO_BATCH}." if args.low_memory else ""),
        "training_minutes": round((time.perf_counter() - started) / 60, 1),
        "device": args.device,
        "sizes": sizes,
        "extra": str(args.extra) if args.extra else None,
        # Not retained until the registry has evaluated, approved and deployed it.
        "retained": False,
        "weights_sha256": file_sha256(folder / "model.safetensors"),
        "files": described(folder),
    }
    (folder / "candidate_results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"candidate": str(folder), "weights_sha256": report["weights_sha256"], "training_minutes": report["training_minutes"]}))
    print(f"Next: python -m backend.text.model_registry register {args.candidate}")


if __name__ == "__main__":
    main()
