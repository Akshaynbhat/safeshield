"""Character n-gram hashing for one URL at a time, matching scikit-learn's HashingVectorizer exactly.

Training uses scikit-learn (fast on millions of URLs). The app scores one URL per request, so it uses this pure-Python
copy and needs neither scikit-learn nor anything else new. tests/url_detection/test_char_hashing.py checks that both give
the same indices and values.

Matches: HashingVectorizer(analyzer="char", ngram_range=(MIN_N, MAX_N), n_features=N_FEATURES, alternate_sign=False,
lowercase=False, norm=None), then TF-IDF weights and l2 normalisation applied here.
"""

from __future__ import annotations

import math
import re
from collections import Counter

MIN_N, MAX_N = 3, 5
N_FEATURES = 2**20
_WHITE = re.compile(r"\s\s+")


def _fmix(h: int) -> int:
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h


def murmurhash3_32(data: bytes, seed: int = 0) -> int:
    """Signed 32-bit MurmurHash3 (x86), as sklearn.utils.murmurhash3_32(..., positive=False)."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & 0xFFFFFFFF
    length = len(data)
    rounded = length - (length % 4)
    for start in range(0, rounded, 4):
        k = int.from_bytes(data[start:start + 4], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[rounded:]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if len(tail) >= 1:
        k ^= tail[0]
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= length
    h = _fmix(h)
    return h - 2**32 if h & 0x80000000 else h


def ngrams(text: str) -> list[str]:
    text = _WHITE.sub(" ", text)
    out = []
    for n in range(MIN_N, min(MAX_N + 1, len(text) + 1)):
        out += [text[i:i + n] for i in range(len(text) - n + 1)]
    return out


def index_of(token: str) -> int:
    h = murmurhash3_32(token.encode("utf-8"))
    if h == -2147483648:
        return (2147483647 - (N_FEATURES - 1)) % N_FEATURES
    return abs(h) % N_FEATURES


def counts(text: str) -> Counter[int]:
    return Counter(index_of(token) for token in ngrams(text))


def tfidf(text: str, idf, sublinear: bool = True) -> dict[int, float]:
    """Sparse TF-IDF vector, l2-normalised, as {index: value}. ``idf`` is indexable by feature index."""
    raw = counts(text)
    weighted = {index: ((1.0 + math.log(count)) if sublinear else float(count)) * float(idf[index]) for index, count in raw.items()}
    norm = math.sqrt(sum(value * value for value in weighted.values()))
    return {index: value / norm for index, value in weighted.items()} if norm else {}
