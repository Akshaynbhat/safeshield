"""Pure-Python reproduction of the scikit-learn TF-IDF vectorizers the email and website HTML models were trained with, so the app needs
neither scikit-learn nor pickles. Parity with scikit-learn is tested in tests/email_detection/test_text_vectors.py.

word: lower case, token pattern ``(?u)\\b[a-z][a-z0-9'_-]{1,30}\\b``, 1- and 2-grams.
char_wb: lower case, each whitespace-separated word padded with one space each side, 3- to 5-grams.
Both: sublinear TF (1 + log tf), times IDF, L2-normalised separately, then placed side by side.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from itertools import pairwise

WORD_PATTERN = re.compile(r"(?u)\b[a-z][a-z0-9'_-]{1,30}\b")
_WHITE = re.compile(r"\s\s+")


def word_ngrams(text: str, pattern: re.Pattern[str] = WORD_PATTERN, *, lowercase: bool = True, bigrams: bool = True) -> list[str]:
    """As scikit-learn's word analyzer with ngram_range (1, 2), or (1, 1) when ``bigrams`` is False."""
    tokens = pattern.findall(text.lower() if lowercase else text)
    return tokens + [f"{a} {b}" for a, b in pairwise(tokens)] if bigrams else tokens


def char_wb_ngrams(text: str, low: int = 3, high: int = 5) -> list[str]:
    """As scikit-learn's _char_wb_ngrams, including its early stop for words shorter than the n-gram."""
    text = _WHITE.sub(" ", text.lower())
    out: list[str] = []
    for word in text.split():
        padded = f" {word} "
        length = len(padded)
        for n in range(low, high + 1):
            offset = 0
            out.append(padded[offset:offset + n])
            while offset + n < length:
                offset += 1
                out.append(padded[offset:offset + n])
            if offset == 0:
                break
    return out


def tfidf(grams: list[str], vocabulary: dict[str, int], idf, offset: int = 0) -> dict[int, float]:
    counts = Counter(gram for gram in grams if gram in vocabulary)
    values = {offset + vocabulary[gram]: (1.0 + math.log(count)) * float(idf[vocabulary[gram]]) for gram, count in counts.items()}
    norm = math.sqrt(sum(value * value for value in values.values()))
    return {index: value / norm for index, value in values.items()} if norm else {}
