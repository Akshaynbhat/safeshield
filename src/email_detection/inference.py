"""Score an email with the saved email model. NumPy and the standard library only; weights checked by SHA-256 at load.

``classify(raw)`` never raises: a missing model, an unreadable message or an empty one comes back with a status and a
reason. The score is a calibrated signal from the message text, never proof, and it can't see whether links are live.
"""

from __future__ import annotations

import json
import os
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from src.email_detection.features import engineered, indicators, model_text
from src.email_detection.parsing import ParsedEmail, parse_bytes
from src.email_detection.text_vectors import char_wb_ngrams, tfidf, word_ngrams

ROOT = Path(__file__).resolve().parents[2]
# The name-free model continued on recent real phishing (Phishing Pot, CC BY-NC 4.0) and CEAS 2008 mail, 30 Nov 2026:
# reports/email_pipeline_v2/EMAIL_CONTINUED_TRAINING_REPORT.md. EMAIL_CLASSIFIER_VERSION=email-tfidf-svm-private-2026.11.29
# goes back to the version before it.
DEFAULT_VERSION = "email-tfidf-svm-private-2026.11.30"
MIN_WORDS = 5


@dataclass
class EmailVerdict:
    status: str  # complete, unavailable, not_enough_text
    prediction: str | None = None  # phishing, suspicious, not_phishing
    risk_score: float | None = None
    level: str | None = None  # high, moderate, none
    evidence: list[str] = field(default_factory=list)  # words that raised the score
    indicators: list[str] = field(default_factory=list)  # security facts from headers and links, not scored
    features: dict[str, float] = field(default_factory=dict)
    subject: str = ""
    sender: str = ""
    links: list[str] = field(default_factory=list)
    model_version: str | None = None
    uncertainty: list[str] = field(default_factory=list)
    reason: str | None = None


UNCERTAINTY = [
    "The score reads the message text only. It can't see whether links are live, what the pages ask for, or who really sent it.",
    ("Trained on public corpora: phishing from 2004-2025, legitimate mail mostly from 1999-2003 offices and mailing lists. "
     "Modern newsletters and non-English mail are under-represented, so they may score higher than they should."),
    "Calibrated where about a fifth of messages are phishing, not on a real inbox.",
]


class EmailClassifier:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.metadata = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
        weights = folder / "model.npz"
        import hashlib

        digest = hashlib.sha256(weights.read_bytes()).hexdigest()
        if digest != self.metadata.get("weights_sha256"):
            raise ValueError("The email model's weights don't match their recorded checksum.")
        with np.load(weights, allow_pickle=False) as data:
            self.word_vocab = {str(term): index for index, term in enumerate(data["word_vocab"])}
            self.char_vocab = {str(term): index for index, term in enumerate(data["char_vocab"])}
            self.word_idf, self.char_idf = data["word_idf"], data["char_idf"]
            self.coef, self.intercept = data["coef"], float(data["intercept"][0])
        self.word_terms = {index: term for term, index in self.word_vocab.items()}
        self.offset = len(self.word_vocab)
        platt = self.metadata["calibration"]["platt"]
        self.a, self.b = float(platt["a"]), float(platt["b"])
        self.thresholds = self.metadata["thresholds"]
        self.version = self.metadata["version"]

    def margin(self, text: str) -> tuple[float, dict[int, float]]:
        vector = tfidf(word_ngrams(text), self.word_vocab, self.word_idf)
        vector |= tfidf(char_wb_ngrams(text), self.char_vocab, self.char_idf, offset=self.offset)
        return self.intercept + sum(self.coef[index] * value for index, value in vector.items()), vector

    def score(self, parsed: ParsedEmail) -> EmailVerdict:
        text = model_text(parsed)
        facts = engineered(parsed)
        common = {"indicators": indicators(parsed), "features": facts, "subject": parsed.subject[:200], "sender": parsed.from_address[:200],
                  "links": [link.url[:300] for link in parsed.links[:10]], "model_version": self.version, "uncertainty": list(UNCERTAINTY)}
        if len(text.split()) < MIN_WORDS:
            return EmailVerdict("not_enough_text", reason=f"Fewer than {MIN_WORDS} words to read, so the email model wasn't used.", **common)
        margin, vector = self.margin(text)
        probability = float(1.0 / (1.0 + np.exp(-(self.a * margin + self.b))))
        level = "high" if probability >= self.thresholds["high"] else "moderate" if probability >= self.thresholds["moderate"] else "none"
        prediction = {"high": "phishing", "moderate": "suspicious", "none": "not_phishing"}[level]
        raised = sorted(((self.coef[index] * value, self.word_terms[index]) for index, value in vector.items() if index < self.offset and self.coef[index] > 0),
                        reverse=True)[:5]
        evidence = [f"The model weighs '{term}' as typical of phishing." for _, term in raised if term not in ("emailtoken", "urltoken")]
        return EmailVerdict("complete", prediction, round(probability, 4), level, evidence, **common)


_LOCK = threading.Lock()
_CACHE: dict[str, tuple[EmailClassifier | None, str | None]] = {}


def default_folder() -> Path:
    return Path(os.getenv("EMAIL_CLASSIFIER_DIR", "") or ROOT / "models" / "email_detection" / os.getenv("EMAIL_CLASSIFIER_VERSION", DEFAULT_VERSION))


def classifier() -> tuple[EmailClassifier | None, str | None]:
    folder = default_folder()
    key = str(folder)
    with _LOCK:
        if key not in _CACHE:
            try:
                _CACHE[key] = (EmailClassifier(folder), None)
            except FileNotFoundError:
                _CACHE[key] = (None, "The email model isn't on this server (models/email_detection is not in the repository).")
            except Exception as error:  # noqa: BLE001 - a broken model is reported, never raised
                _CACHE[key] = (None, f"The email model couldn't be loaded: {error}")
        return _CACHE[key]


def classify(raw: bytes | str | None) -> EmailVerdict:
    if os.getenv("EMAIL_CLASSIFIER", "on").casefold() == "off":
        return EmailVerdict("unavailable", reason="The email model is turned off on this server (EMAIL_CLASSIFIER=off).")
    if not raw or not raw.strip():
        return EmailVerdict("not_enough_text", reason="The email was empty.")
    model, reason = classifier()
    if model is None:
        return EmailVerdict("unavailable", reason=reason)
    try:
        return model.score(parse_bytes(raw))
    except Exception as error:  # noqa: BLE001
        return EmailVerdict("unavailable", reason=f"The email couldn't be scored: {type(error).__name__}.")


def to_dict(verdict: EmailVerdict) -> dict[str, Any]:
    return asdict(verdict)
