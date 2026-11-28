"""Score a web page's HTML with the saved website HTML model. NumPy and the standard library only; files checked by SHA-256.

``classify(html, url)`` never raises. The page is read statically (src/html_detection/dom.py): nothing is fetched, rendered
or run. The score is a calibrated signal from the page's structure and text, never proof.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from src.email_detection.text_vectors import char_wb_ngrams, tfidf, word_ngrams
from src.html_detection.dom import read_html
from src.html_detection.features import (
    FEATURE_NAMES,
    engineered,
    indicators,
    markup_text,
    model_text,
)
from src.html_detection.trees import Forest

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_VERSION = "html-hybrid-2026.11.29"
TEXT_PATTERN = re.compile(r"(?u)\b[^\W\d_][\w'-]{1,30}\b")
MARKUP_PATTERN = re.compile(r"\S+")


@dataclass
class PageVerdict:
    status: str  # complete, unavailable, not_enough_text
    prediction: str | None = None
    risk_score: float | None = None
    level: str | None = None
    evidence: list[str] = field(default_factory=list)
    indicators: list[str] = field(default_factory=list)
    features: dict[str, float] = field(default_factory=dict)
    url: str | None = None
    title: str = ""
    model_version: str | None = None
    uncertainty: list[str] = field(default_factory=list)
    reason: str | None = None


UNCERTAINTY = [
    "Read from the page's HTML only: its images, its rendered look and anything loaded by scripts aren't seen.",
    "Trained on PhreshPhish pages collected July 2024 - September 2025. New phishing kits and unusual genuine sites can be misread.",
    "Calibrated on validation pages where about 28% are phishing, not on the pages a person usually visits.",
]


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class HtmlClassifier:
    def __init__(self, folder: Path) -> None:
        self.metadata = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
        if _sha(folder / "model.npz") != self.metadata.get("weights_sha256") or _sha(folder / "trees.json.gz") != self.metadata.get("trees_sha256"):
            raise ValueError("The website HTML model's files don't match their recorded checksums.")
        with np.load(folder / "model.npz", allow_pickle=False) as data:
            self.word_vocab = {str(t): i for i, t in enumerate(data["word_vocab"])}
            self.char_vocab = {str(t): i for i, t in enumerate(data["char_vocab"])}
            self.word_idf, self.char_idf = data["word_idf"], data["char_idf"]
            self.text_coef, self.text_intercept = data["text_coef"], float(data["text_intercept"][0])
            self.has_markup = "markup_vocab" in data.files
            if self.has_markup:
                self.markup_vocab = {str(t): i for i, t in enumerate(data["markup_vocab"])}
                self.markup_idf, self.markup_coef = data["markup_idf"], data["markup_coef"]
                self.markup_intercept = float(data["markup_intercept"][0])
        with gzip.open(folder / "trees.json.gz", "rt", encoding="utf-8") as handle:
            self.forest = Forest(json.load(handle))
        self.offset = len(self.word_vocab)
        self.words = {i: t for t, i in self.word_vocab.items()}
        platt = self.metadata["calibration"]["platt"]
        self.a, self.b = float(platt["a"]), float(platt["b"])
        self.thresholds = self.metadata["thresholds"]
        self.version = self.metadata["version"]
        self.names = self.metadata["stack_features"]

    @staticmethod
    def _sigmoid(value: float) -> float:
        return 1.0 / (1.0 + float(np.exp(-value)))

    def text_score(self, text: str) -> tuple[float, dict[int, float]]:
        vector = tfidf(word_ngrams(text, TEXT_PATTERN), self.word_vocab, self.word_idf)
        vector |= tfidf(char_wb_ngrams(text), self.char_vocab, self.char_idf, offset=self.offset)
        return self._sigmoid(self.text_intercept + sum(self.text_coef[i] * v for i, v in vector.items())), vector

    def markup_score(self, markup: str) -> float:
        vector = tfidf(word_ngrams(markup, MARKUP_PATTERN, lowercase=False, bigrams=False), self.markup_vocab, self.markup_idf)
        return self._sigmoid(self.markup_intercept + sum(self.markup_coef[i] * v for i, v in vector.items()))

    def row(self, html: str, url: str | None) -> tuple[list[float], dict[str, float], Any, dict[int, float]]:
        dom = read_html(html[:1_000_000])
        facts = engineered(dom, url, min(len(html), 1_000_000))
        text = model_text(dom)
        text_p, vector = self.text_score(text)
        values = [facts[n] for n in FEATURE_NAMES] + [text_p]
        if self.has_markup:
            values.append(self.markup_score(markup_text(dom)))
        return values, facts, dom, vector

    def score(self, html: str, url: str | None = None) -> PageVerdict:
        values, facts, dom, vector = self.row(html, url)
        common = {"indicators": indicators(dom, url), "features": facts, "url": url, "title": dom.title[:200], "model_version": self.version,
                  "uncertainty": list(UNCERTAINTY)}
        if not dom.text.strip() and not facts["n_inputs"] and not facts["n_links_log"]:
            return PageVerdict("not_enough_text", reason="The page has no text, links or fields to read.", **common)
        probability = self._sigmoid(self.a * self.forest.raw(values) + self.b)
        level = "high" if probability >= self.thresholds["high"] else "moderate" if probability >= self.thresholds["moderate"] else "none"
        prediction = {"high": "phishing", "moderate": "suspicious", "none": "not_phishing"}[level]
        evidence = []
        if level != "none":
            terms = sorted(((self.text_coef[i] * v, self.words[i]) for i, v in vector.items() if i < self.offset and self.text_coef[i] > 0), reverse=True)[:4]
            evidence = [f"The model weighs the words '{term}' as typical of phishing pages." for _, term in terms if term not in ("urltoken", "emailtoken")]
            if not facts["privacy_or_terms_links"] and facts["n_links_log"] > 0:
                evidence.append("It has no privacy or terms links.")
        return PageVerdict("complete", prediction, round(probability, 4), level, evidence, **common)


_LOCK = threading.Lock()
_CACHE: dict[str, tuple[HtmlClassifier | None, str | None]] = {}


def default_folder() -> Path:
    return Path(os.getenv("HTML_CLASSIFIER_DIR", "") or ROOT / "models" / "html_detection" / os.getenv("HTML_CLASSIFIER_VERSION", DEFAULT_VERSION))


def classifier() -> tuple[HtmlClassifier | None, str | None]:
    key = str(default_folder())
    with _LOCK:
        if key not in _CACHE:
            try:
                _CACHE[key] = (HtmlClassifier(Path(key)), None)
            except FileNotFoundError:
                _CACHE[key] = (None, "The website HTML model isn't on this server (models/html_detection is not in the repository).")
            except Exception as error:  # noqa: BLE001 - a broken model is reported, never raised
                _CACHE[key] = (None, f"The website HTML model couldn't be loaded: {error}")
        return _CACHE[key]


def classify(html: str | bytes | None, url: str | None = None) -> PageVerdict:
    if os.getenv("HTML_CLASSIFIER", "on").casefold() == "off":
        return PageVerdict("unavailable", reason="The website HTML model is turned off on this server (HTML_CLASSIFIER=off).", url=url)
    if isinstance(html, bytes):
        html = html.decode("utf-8", "replace")
    if not html or not html.strip():
        return PageVerdict("not_enough_text", reason="The page's HTML was empty.", url=url)
    model, reason = classifier()
    if model is None:
        return PageVerdict("unavailable", reason=reason, url=url)
    try:
        return model.score(html, url)
    except Exception as error:  # noqa: BLE001
        return PageVerdict("unavailable", reason=f"The page couldn't be scored: {type(error).__name__}.", url=url)


def to_dict(verdict: PageVerdict) -> dict[str, Any]:
    return asdict(verdict)
