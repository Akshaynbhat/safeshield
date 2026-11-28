"""The dedicated URL classifier at run time: load a trained version, score one address, explain the score.

Needs NumPy only (already an app dependency). The weights are checked against the SHA-256 in their metadata before use;
a missing or altered file means "unavailable", never a low score. Nothing here opens the link.
"""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.url_detection.data_processing.common import MODELS, sha256
from src.url_detection.features import char_hashing as ch

DEFAULT_VERSION = "url-charlr-2026.11.28"


@dataclass
class UrlVerdict:
    status: str  # complete, unavailable, not_applicable
    prediction: str = "unknown"  # malicious, suspicious, benign, unknown
    risk_score: float | None = None  # calibrated, 0 to 1; a ranking, not the chance a URL a person meets is malicious
    raw_margin: float | None = None
    confidence: str | None = None  # high, medium, low
    level: str = "none"  # high, moderate, none: what the score reached, before the app's host-type rules
    evidence: list[str] = field(default_factory=list)
    features: dict[str, float] = field(default_factory=dict)
    model_version: str | None = None
    uncertainty: list[str] = field(default_factory=list)
    reason: str | None = None
    # The lines this score was read against (popular-domain lines for popular hosts), so the app can place it in its band.
    high_line: float | None = None
    moderate_line: float | None = None


class UrlClassifier:
    def __init__(self, folder: Path) -> None:
        import numpy as np

        self.folder = folder
        self.metadata = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
        weights = folder / "model.npz"
        if sha256(weights) != self.metadata["weights_sha256"]:
            raise ValueError("The URL model's weights don't match their recorded SHA-256.")
        with np.load(weights, allow_pickle=False) as data:
            self.idf = data["idf"]
            self.coef = data["coef"]
            self.intercept = float(data["intercept"][0])
            self.a, self.b = (float(value) for value in data["platt"])
        self.version = self.metadata["version"]
        self.thresholds = self.metadata["thresholds"]

    def score(self, url: str | None, *, popular: bool = False) -> UrlVerdict:
        from backend.text.url_model import normalize
        from src.url_detection.features.url_features import extract

        host, rest = normalize(str(url or ""))
        if not host:
            return UrlVerdict("not_applicable", reason="No address could be read from this input.", model_version=self.version)
        key = f"{host}{rest}"
        vector = ch.tfidf(key, self.idf)
        margin = self.intercept + sum(float(self.coef[index]) * value for index, value in vector.items())
        probability = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, self.a * margin + self.b))))
        high = self.thresholds["popular_high"] if popular else self.thresholds["high"]
        moderate = self.thresholds["popular_moderate"] if popular else self.thresholds["moderate"]
        level = "high" if probability >= high else "moderate" if probability >= moderate else "none"
        prediction = "malicious" if level == "high" else "suspicious" if level == "moderate" else "benign"
        confidence = "high" if probability >= 0.9 or probability <= 0.1 else "medium" if probability >= 0.75 or probability <= 0.25 else "low"
        features = extract(url)
        return UrlVerdict(
            "complete", prediction, round(probability, 4), round(margin, 4), confidence, level,
            self._evidence(key, vector, features), {name: features[name] for name in _SHOWN}, self.version, _uncertainty(features, len(vector), popular),
            high_line=high, moderate_line=moderate,
        )

    def _evidence(self, key: str, vector: dict[int, float], features: dict[str, float]) -> list[str]:
        """The parts of the address that raised the score most, then structural facts a person can check."""
        by_gram: dict[str, float] = {}
        for gram in set(ch.ngrams(key)):
            index = ch.index_of(gram)
            by_gram[gram] = float(self.coef[index]) * vector.get(index, 0.0)
        top = [(gram, value) for gram, value in sorted(by_gram.items(), key=lambda item: -item[1]) if value > 0][:12]
        # Merge overlapping n-grams into the stretches of the address they come from.
        spans: list[tuple[int, int, float]] = []
        for gram, value in top:
            start = key.find(gram)
            if start >= 0:
                spans.append((start, start + len(gram), value))
        spans.sort()
        merged: list[list[float]] = []
        for start, end, value in spans:
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
                merged[-1][2] += value
            else:
                merged.append([start, end, value])
        out = [f"The model weighs {key[int(s):int(e)]!r} as typical of malicious addresses." for s, e, _v in sorted(merged, key=lambda item: -item[2])[:3]]
        facts = {
            "host_is_ip": "The host is a raw IP address.", "host_is_numeric_form": "The host is a disguised number.",
            "punycode": "The host uses punycode, which can imitate other letters.", "non_ascii_host": "The host has non-Latin characters.",
            "has_at_sign": "An @ sign hides the real host after it.", "redirect_parameter": "A parameter points to another address.",
            "embedded_url": "Another address is written inside this one.", "risky_extension": "It points to a program or script file.",
            "has_port": "It uses an unusual port.",
        }
        out += [text for name, text in facts.items() if features.get(name)]
        if features.get("subdomain_count", 0) >= 3:
            out.append(f"It has {int(features['subdomain_count'])} subdomain levels.")
        return out


_SHOWN = ("url_length", "host_length", "subdomain_count", "path_depth", "query_param_count", "host_is_ip", "punycode", "non_ascii_host",
          "has_at_sign", "redirect_parameter", "embedded_url", "risky_extension", "keyword_count", "is_shortener", "is_shared_platform",
          "percent_encoded_count", "url_entropy")


def _uncertainty(features: dict[str, float], grams: int, popular: bool) -> list[str]:
    out = ["The score reads the address only: it can't see the page, who sent the link, or whether it is still live."]
    if features.get("is_shortener"):
        out.append("A short link hides where it leads, so its address says little.")
    if features.get("is_shared_platform"):
        out.append("Anyone can publish on this platform, so the domain says nothing about this page.")
    if popular:
        out.append("A popular domain: stricter lines apply, as genuine login and payment pages live there.")
    if features.get("truncated"):
        out.append("The address is unusually long and only its first 4,096 characters were read.")
    if grams < 20:
        out.append("The address is very short, which gives the model little to go on.")
    return out


_cached: tuple[str, UrlClassifier | None, str | None] | None = None


def default_folder() -> Path:
    return Path(os.getenv("URL_CLASSIFIER_DIR", "") or MODELS / os.getenv("URL_CLASSIFIER_VERSION", DEFAULT_VERSION))


def classifier() -> tuple[UrlClassifier | None, str | None]:
    """The configured classifier, loaded once, and why it isn't available when it isn't."""
    global _cached
    folder = str(default_folder())
    if _cached is None or _cached[0] != folder:
        try:
            _cached = (folder, UrlClassifier(Path(folder)), None)
        except FileNotFoundError:
            _cached = (folder, None, "The dedicated URL model isn't on this machine.")
        except (ValueError, KeyError, OSError) as exc:
            _cached = (folder, None, f"The dedicated URL model couldn't be loaded: {exc}")
    return _cached[1], _cached[2]


def classify(url: str | None, *, popular: bool = False) -> UrlVerdict:
    model, reason = classifier()
    if model is None:
        return UrlVerdict("unavailable", reason=reason)
    try:
        return model.score(url, popular=popular)
    except Exception as exc:  # noqa: BLE001 - A failed score is reported, never raised into the request.
        return UrlVerdict("unavailable", reason=f"The URL model failed on this address ({type(exc).__name__}).", model_version=model.version)


def to_dict(verdict: UrlVerdict) -> dict[str, Any]:
    from dataclasses import asdict

    return asdict(verdict)
