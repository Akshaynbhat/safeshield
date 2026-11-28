"""The scam-message model: reads one SMS or chat message as scam or safe.

The model the app uses is made by ``train_scam_classifier.py`` and isn't committed. When its weights are missing, the
public model it replaced is used: ``rasheq/scam-shield-distilbert`` v1.1.0 (Apache-2.0). That one reads English only,
and its training data took every public report of a suspicious message as a scam, including people's real bank and
shop messages, so it flags most genuine Indian service messages (``evaluation/results/scam_real_eval.json``).

Links are masked before either model reads a message, so the link checks stay a separate signal. The raw score is
turned into the risk score by ``scam_score.py``. Weights are fetched only by
``python -m backend.text download-scam-classifier``, never while analysing a case.
"""

from __future__ import annotations

import hashlib
import html
import json
import logging
import math
import os
import re
import threading
from collections.abc import Callable, Sequence
from functools import lru_cache
from pathlib import Path
from typing import cast

from backend.text.ner import _hub_cache
from backend.text.normalise import for_reading
from backend.text.paths import DATA_ROOT
from backend.text.scam_model import PhishingOutcome, PhishingRunner, PhishingUnavailable

# Never log the text or its score: they come from what a user submitted.
logger = logging.getLogger(__name__)

MODEL_ID = "rasheq/scam-shield-distilbert"
# v1.1.0, pinned so that a change upstream cannot silently change results.
MODEL_REVISION = "1bd2e0b9bf60e6aa6dc1163b403919d0c08637e8"
# safetensors only, and the model's own Python helper is never downloaded or run: the masking
# below re-implements it.
MODEL_FILES = ["config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json"]
DOWNLOAD_HINT = "Run: python -m backend.text download-scam-classifier"
SCAM_LABEL = 1
MAX_TOKENS = 128
DEFAULT_TIMEOUT_SECONDS = 20.0
CALIBRATION_FILE = Path(__file__).parent / "evaluation" / "results" / "scam_model_eval.json"
def _deployed() -> dict | None:
    """A candidate deployed through model_registry.py (since 28 November 2026), or None for the model from before it."""
    if os.getenv("TEXT_SCAM_CLASSIFIER_DIR"):
        return None
    try:
        from backend.text.model_registry import active_entry

        return active_entry()
    except Exception:  # noqa: BLE001 - An unreadable registry keeps the model in use before it.
        logger.warning("The model registry couldn't be read, so the baseline model is used.")
        return None


DEPLOYED = _deployed()
# Made by train_scam_classifier.py, and used only when its results file says it was retained.
FINETUNED_DIR = Path(
    os.getenv("TEXT_SCAM_CLASSIFIER_DIR", "")
    or (DEPLOYED["folder"] if DEPLOYED else DATA_ROOT / "models" / "scam-classifier-in")
)
FINETUNE_RESULTS = (
    Path(DEPLOYED["folder"]) / "candidate_results.json"
    if DEPLOYED
    else Path(__file__).parent / "evaluation" / "results" / "scam_model_finetune.json"
)

# The same masking the model was trained with (from the model's text_utils.py, Apache-2.0).
# Lengths are bounded, as "a.a.a..." for 20,000 characters took 25 seconds to search without. No real address is longer.
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}\.[\w.]{1,100}\b")
_URL = re.compile(
    r"(https?://\S+|www\.\S+|(?<![\w.-])[\w-]{1,63}(\.[\w-]{1,63}){0,8}\.(com|net|org|co|uk|info|xyz|top|ly|do|me|io|"
    r"biz|us|ca|au|shop|online|site|live|app|link|club|vip|cc|tk|ml|ga|gl|gd|ws|example|in)\b(/\S*)?)",
    re.IGNORECASE,
)
_PHONE = re.compile(r"(?<![\w<])\+?\d[\d\s().-]{6,}\d(?![\w>])")
_LONG_NUMBER = re.compile(r"(?<![\w<])\d{4,}(?![\w>])")


def mask(text: str) -> str:
    """Undo disguises, fix HTML entities and spacing, then replace links, phones, emails and long numbers with tags."""
    # Since 26 November 2026 (normalise.py). The model was trained without this step, on text that rarely needs it.
    # Measured on development data: no change at 0.5 on undisguised text (evaluation/results/normalisation_effect.json).
    text = for_reading(html.unescape(text)).replace("�", " ")
    text = _EMAIL.sub("<EMAIL_ADDRESS>", text)
    text = _URL.sub("<URL>", text)
    text = _PHONE.sub("<PHONE_NUMBER>", text)
    text = _LONG_NUMBER.sub("<NUMBER>", text)
    return re.sub(r"\s+", " ", text).strip()


# The model reads 128 tokens, so a longer message was cut, and ordinary text put before or after a scam hid it: a scam
# scoring 0.97 alone scored 0.02. Messages over LONG tokens are also read in windows, and the highest score counts. On
# 150 LLM-written scams padded with 4 to 8 genuine chats, 38% were caught before and 76% after (75% of them alone), and
# 150 joined genuine chats went from 1% to 5% at 0.5. Windows of 40 and 60 tokens flagged more genuine long messages, and
# 96 caught fewer padded scams. A part read out of its place also looks worse than it is: in cross-validation genuine service
# messages at 0.5 rose from 22% to 30%. So a window can say Moderate and no more: its score counts as WINDOW_CAP at most.
LONG, WINDOW, WINDOW_CAP = 96, 64, 0.8
_SENTENCE_END = re.compile(r"(?<=[.!?।])\s+|\n+")


def sentences(text: str) -> list[str]:
    return [part.strip() for part in _SENTENCE_END.split(text) if part.strip()]


def windows(text: str, count: Callable[[str], int]) -> list[str]:
    """The text itself, and for a long one its sentences packed into overlapping windows. ``count`` gives tokens."""
    if count(text) <= LONG:
        return [text]
    parts: list[tuple[str, int]] = []
    for sentence in sentences(text):
        size = count(sentence)
        if size <= WINDOW:
            parts.append((sentence, size))
            continue
        words = sentence.split()
        step = max(1, len(words) * WINDOW // (size + WINDOW))
        for start in range(0, len(words), step):
            piece = " ".join(words[start : start + step])
            parts.append((piece, count(piece)))
    out, held, total = [text], [], 0
    for part, size in parts:
        if held and total + size > WINDOW:
            out.append(" ".join(item for item, _ in held))
            # The last sentence starts the next window, unless it fills it.
            held = held[-1:] if held[-1][1] + size <= WINDOW else []
            total = sum(number for _, number in held)
        held.append((part, size))
        total += size
    return [*out, " ".join(item for item, _ in held)]


def combined(scores: list[float]) -> float:
    """One score from the whole text's, first, and its windows'."""
    return max([scores[0], *(min(WINDOW_CAP, value) for value in scores[1:])])


def weights_path() -> Path:
    name = f"models--{MODEL_ID.replace('/', '--')}"
    return _hub_cache() / name / "snapshots" / MODEL_REVISION / "model.safetensors"


def _read_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


@lru_cache(maxsize=1)
def active_model() -> tuple[str, Path | None]:
    """("finetuned", its folder) when the measured fine-tune is on this machine, else ("base", None).

    The weights must be the ones the results file describes, as the scam score was fitted on their scores.
    """
    reason = fallback_reason()
    if reason is None:
        return "finetuned", FINETUNED_DIR
    if FINETUNED_DIR.exists():
        logger.warning("The public scam model is used. %s", reason)
    return "base", None


@lru_cache(maxsize=1)
def fallback_reason() -> str | None:
    """Why the measured model can't be used, in words for a person, or None when it can.

    Every file counts, as a changed tokenizer changes the scores as much as changed weights do.
    """
    from backend.text.model_bundle import BundleError, problems

    results = _read_json(FINETUNE_RESULTS) or {}
    # A deployed candidate was approved through the registry instead of being marked retained.
    if not results.get("retained") and DEPLOYED is None:
        return "No trained model is recorded as retained."
    if not (FINETUNED_DIR / "model.safetensors").exists():
        return "This project's trained model isn't on this machine."
    try:
        found = problems(FINETUNED_DIR)
    except BundleError as exc:
        return str(exc)
    return f"The trained model on this machine isn't the measured one: {' '.join(found)}" if found else None


def active_model_label() -> str:
    kind, _ = active_model()
    if kind != "finetuned":
        return MODEL_ID
    results = _read_json(FINETUNE_RESULTS) or {}
    start = results.get("start", {}).get("id", MODEL_ID)
    return f"{start} (trained here on corrected labels and real Indian messages, {results.get('trained_on')}, {results.get('weights_sha256', '')[:8]})"


@lru_cache(maxsize=1)
def calibration() -> tuple[float, float] | None:
    """Platt parameters (a, b) for the active model, or None when none have been fitted."""
    kind, _ = active_model()
    data = _read_json(FINETUNE_RESULTS if kind == "finetuned" else CALIBRATION_FILE) or {}
    try:
        platt = data["calibration"]["platt"]
        return float(platt["a"]), float(platt["b"])
    except (KeyError, TypeError, ValueError):
        return None


def calibrate(raw: float) -> float:
    """Map the model's raw score to a probability fitted on held-out validation messages."""
    params = calibration()
    if params is None:
        return raw
    a, b = params
    clipped = min(max(raw, 1e-6), 1 - 1e-6)
    margin = a * math.log(clipped / (1 - clipped)) + b
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, margin))))


def _device() -> str:
    """CPU by default: one short message takes milliseconds, and it leaves the GPU to the media models."""
    return os.getenv("TEXT_MODEL_DEVICE", "cpu").strip() or "cpu"


_ACTIVE = object()


class HuggingFaceScamClassifier:
    """``path`` None loads the pinned base model; a folder loads a fine-tune; the default follows active_model()."""

    def __init__(self, device: str | None = None, path: Path | None | object = _ACTIVE) -> None:
        self._lock = threading.Lock()
        self._loaded: tuple[object, object] | None = None
        self._device = device or _device()
        # _ACTIVE is the only value that isn't a path or None.
        self._path = active_model()[1] if path is _ACTIVE else cast("Path | None", path)

    def is_ready(self) -> str | None:
        if self._loaded is not None:
            return None
        if self._path is not None:
            return None if (Path(self._path) / "model.safetensors").exists() else f"The fine-tuned model is missing from {self._path}."
        if not weights_path().exists():
            return f"The {MODEL_ID} model has not been downloaded. {DOWNLOAD_HINT}"
        return None

    def _load(self) -> tuple[object, object]:
        with self._lock:
            if self._loaded is not None:
                return self._loaded
            try:
                from transformers import (  # pyright: ignore[reportMissingImports]
                    AutoModelForSequenceClassification,
                    AutoTokenizer,
                )
            except Exception as exc:
                raise PhishingUnavailable("Model packages are not installed (see backend/text/requirements-model.txt).") from exc
            try:
                if self._path is not None:
                    source, options = str(self._path), {"local_files_only": True}
                else:
                    source, options = MODEL_ID, {"revision": MODEL_REVISION, "local_files_only": True}
                tokenizer = AutoTokenizer.from_pretrained(source, **options)
                model = AutoModelForSequenceClassification.from_pretrained(source, use_safetensors=True, **options)
                model = model.to(self._device).eval()
            except Exception as exc:
                raise PhishingUnavailable(f"The {MODEL_ID} model could not be loaded. {DOWNLOAD_HINT}") from exc
            self._loaded = (tokenizer, model)
            return self._loaded

    def raw_scores(self, texts: Sequence[str], batch_size: int = 32) -> list[float]:
        """The model's own scam probability for each text, after masking. Uncalibrated. A long text is also read in windows."""
        tokenizer, _ = self._load()
        pieces = [windows(text, lambda part: len(tokenizer(mask(part), add_special_tokens=False)["input_ids"])) for text in texts]  # type: ignore[operator]
        flat = iter(self._read([part for group in pieces for part in group], batch_size))
        return [combined([next(flat) for _ in group]) for group in pieces]

    def _read(self, texts: Sequence[str], batch_size: int = 32) -> list[float]:
        tokenizer, model = self._load()
        import torch  # pyright: ignore[reportMissingImports]

        scores: list[float] = []
        with torch.inference_mode():
            for start in range(0, len(texts), batch_size):
                batch = tokenizer(  # type: ignore[operator]
                    [mask(text) for text in texts[start : start + batch_size]],
                    padding=True, truncation=True, max_length=MAX_TOKENS, return_tensors="pt",
                )
                # DistilBERT takes no token type ids, which this tokenizer's config still produces.
                inputs = {key: batch[key].to(self._device) for key in ("input_ids", "attention_mask")}
                output = torch.softmax(model(**inputs).logits.float(), dim=-1)  # type: ignore[operator]
                scores.extend(round(float(row[SCAM_LABEL]), 6) for row in output)
        return scores

    def predict(self, texts: Sequence[str]) -> list[float]:
        """The model's own scores. scam_score.py turns them into the calibrated risk score."""
        return self.raw_scores(texts)


def _timeout_from_env() -> float:
    try:
        value = float(os.getenv("TEXT_SCAM_CLASSIFIER_TIMEOUT_SECONDS", ""))
    except ValueError:
        return DEFAULT_TIMEOUT_SECONDS
    return value if value > 0 else DEFAULT_TIMEOUT_SECONDS


_default_runner: PhishingRunner | None = None


def default_runner() -> PhishingRunner:
    global _default_runner
    if _default_runner is None:
        _default_runner = PhishingRunner(HuggingFaceScamClassifier(), _timeout_from_env())
    return _default_runner


def enabled() -> bool:
    """On unless whoever runs the server turns it off. A missing download reports itself as unavailable."""
    return os.getenv("TEXT_SCAM_CLASSIFIER", "on").casefold() not in {"0", "off", "false", "no"}


def classify(text: str) -> PhishingOutcome:
    if not enabled():
        return PhishingOutcome("unavailable", "The scam-message model is turned off on this server (TEXT_SCAM_CLASSIFIER=off).")
    return default_runner().run(text)


MAX_EXPLAINED = 24


def influences(text: str) -> list[tuple[str, float]]:
    """Each sentence with the score the model gives it alone.

    Not a reason in the everyday sense. It shows which words the score comes from, so a person can judge whether that is
    sound. Leaving a sentence out was tried first and misled: several sentences of a scam each score high, so no single
    one changed the total. Empty for one sentence, or when the model is busy.
    """
    parts = [part for part in sentences(text) if len(part.split()) >= 3][:MAX_EXPLAINED]
    runner = default_runner()
    if len(parts) < 2 or not hasattr(runner, "run_many"):
        return []
    alone = runner.run_many(parts)
    return [] if alone is None else list(zip(parts, alone, strict=True))


def download_model() -> str:
    """Fetch only the pinned safetensors weights, config and tokenizer. Run by hand, never by the API."""
    from huggingface_hub import snapshot_download  # pyright: ignore[reportMissingImports]

    # One worker: huggingface_hub's symlink check races across threads on Windows.
    return snapshot_download(MODEL_ID, revision=MODEL_REVISION, allow_patterns=MODEL_FILES, max_workers=1)
