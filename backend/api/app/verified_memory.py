"""What administrators have verified, read back for every new check (29 November 2026).

When an administrator approves feedback, a verified sample is stored (feedback.py, the ``feedback`` table). This module
finds samples like a new message, so verification takes effect at once instead of waiting for the next model:

  * exact: the same message (spacing and capitals ignored, review.input_hash), or
  * near: the same wording once links, phones and numbers are masked (character 4-gram overlap >= NEAR),
    so the same scam with another phone number or link counts too.
    The decision engine applies an exact or near match's verified level (decision.apply_verified).
  * similar: the closest verified samples by character n-grams, at any similarity. They are given to the language
    model as worked examples (contextual.py), never applied by themselves.

Only administrator-verified samples count: reviewed, training_approved or evaluation_isolated. Rejected and withdrawn ones
never do, and what a user says on their own changes nothing. When verified samples that match disagree, none is applied.
The table is read again whenever it changes, so a new approval counts from the next check.
"""

from __future__ import annotations

import math
import sqlite3
import threading
import unicodedata
from collections import Counter
from dataclasses import dataclass, field

from backend.api.app.models import RiskLevel

NEAR = 0.9
VERIFIED_STATES = ("reviewed", "training_approved", "evaluation_isolated")
MAX_SAMPLES = 5000


@dataclass(frozen=True)
class Sample:
    id: str
    input_hash: str
    text: str
    risk: RiskLevel
    label: str
    verified_at: str


@dataclass(frozen=True)
class Match:
    kind: str  # exact or near
    sample: Sample
    similarity: float


@dataclass
class Lookup:
    match: Match | None = None
    # Matching samples that disagree, so none was applied.
    conflict: list[Sample] = field(default_factory=list)


def normalise(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def shingles(text: str, size: int = 4) -> frozenset[str]:
    clean = normalise(text)
    return frozenset(clean[index : index + size] for index in range(max(1, len(clean) - size + 1)))


def jaccard(left: frozenset[str], right: frozenset[str]) -> float:
    return len(left & right) / len(left | right) if left and right else 0.0


def _grams(text: str) -> Counter[str]:
    clean = f" {normalise(text)} "
    return Counter(clean[index : index + size] for size in (3, 4, 5) for index in range(max(0, len(clean) - size + 1)))


class Memory:
    """Verified samples from one database, reloaded when the table changes."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._signature: tuple | None = None
        self._samples: list[Sample] = []
        self._sets: list[frozenset[str]] = []
        self._vectors: list[dict[str, float]] = []
        self._idf: dict[str, float] = {}

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def _refresh(self) -> None:
        marks = ",".join("?" * len(VERIFIED_STATES))
        try:
            with self._connect() as connection:
                signature = tuple(connection.execute(
                    f"SELECT COUNT(*), MAX(created_at), MAX(state_changed_at) FROM feedback WHERE data_state IN ({marks})", VERIFIED_STATES
                ).fetchone())
                if signature == self._signature:
                    return
                rows = connection.execute(
                    f"SELECT id, input_hash, sample_text, final_risk, final_label, COALESCE(state_changed_at, created_at) AS verified_at "
                    f"FROM feedback WHERE data_state IN ({marks}) AND sample_text IS NOT NULL ORDER BY created_at DESC LIMIT ?",
                    (*VERIFIED_STATES, MAX_SAMPLES),
                ).fetchall()
        except sqlite3.Error:
            # No feedback table yet (a new database), or it is busy: nothing verified is known.
            self._samples, self._sets, self._vectors, self._signature = [], [], [], None
            return
        samples = [Sample(row["id"], row["input_hash"], row["sample_text"], RiskLevel(row["final_risk"]), row["final_label"], row["verified_at"]) for row in rows]
        counts = [_grams(sample.text) for sample in samples]
        documents = Counter(gram for count in counts for gram in count)
        total = len(counts)
        self._idf = {gram: math.log((1 + total) / (1 + seen)) + 1 for gram, seen in documents.items()}
        self._vectors = [self._vector(count) for count in counts]
        self._sets = [shingles(sample.text) for sample in samples]
        self._samples = samples
        self._signature = signature

    def _vector(self, count: Counter[str]) -> dict[str, float]:
        weights = {gram: value * self._idf.get(gram, 1.0) for gram, value in count.items()}
        norm = math.sqrt(sum(value * value for value in weights.values())) or 1.0
        return {gram: value / norm for gram, value in weights.items()}

    def lookup(self, digest: str, masked: str | None) -> Lookup:
        """An exact or near match to apply, or the conflict that stopped one."""
        with self._lock:
            self._refresh()
            exact = [sample for sample in self._samples if sample.input_hash == digest]
            if exact:
                return _agreed("exact", [(sample, 1.0) for sample in exact])
            if not masked:
                return Lookup()
            mine = shingles(masked)
            near = [(sample, score) for sample, theirs in zip(self._samples, self._sets, strict=True) if (score := jaccard(mine, theirs)) >= NEAR]
            return _agreed("near", near) if near else Lookup()

    def similar(self, masked: str, k: int = 6, floor: float = 0.15) -> list[tuple[Sample, float]]:
        """The k verified samples most like the message, by cosine of character n-grams, most similar first."""
        with self._lock:
            self._refresh()
            if not self._samples or not masked:
                return []
            query = self._vector(_grams(masked))
            scored = [(sample, sum(weight * vector.get(gram, 0.0) for gram, weight in query.items())) for sample, vector in zip(self._samples, self._vectors, strict=True)]
        scored = [(sample, round(score, 3)) for sample, score in scored if score >= floor]
        return sorted(scored, key=lambda item: -item[1])[:k]


def _agreed(kind: str, found: list[tuple[Sample, float]]) -> Lookup:
    if len({sample.risk for sample, _ in found}) > 1:
        return Lookup(conflict=[sample for sample, _ in found])
    sample, score = max(found, key=lambda item: (item[1], item[0].verified_at))
    return Lookup(match=Match(kind, sample, round(score, 3)))


_MEMORIES: dict[str, Memory] = {}


def memory(path: str) -> Memory:
    if path not in _MEMORIES:
        _MEMORIES[path] = Memory(path)
    return _MEMORIES[path]
