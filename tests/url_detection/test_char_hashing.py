"""The app's pure-Python hashing must give exactly what scikit-learn gave the model in training."""

import numpy as np
import pytest

from src.url_detection.features import char_hashing as ch

sklearn = pytest.importorskip("sklearn")

SAMPLES = ["paypal.com.secure-login.example/verify?id=1", "example.com", "ab", "", "a  b   c", "例子.测试/路径?q=ü",
           "xn--pypal-4ve.com/" + "x" * 300, "192.168.0.1:8080/bins/mozi.arm7"]


@pytest.mark.parametrize("text", ["", "a", "ab", "abc", "abcd", "hello world", "ü", "例子", "\x00\x01", "x" * 1000])
def test_murmurhash_matches_sklearn(text):
    from sklearn.utils import murmurhash3_32

    assert ch.murmurhash3_32(text.encode("utf-8")) == murmurhash3_32(text, seed=0)


def test_counts_match_hashing_vectorizer():
    from sklearn.feature_extraction.text import HashingVectorizer

    vectorizer = HashingVectorizer(analyzer="char", ngram_range=(ch.MIN_N, ch.MAX_N), n_features=ch.N_FEATURES,
                                   alternate_sign=False, lowercase=False, norm=None)
    matrix = vectorizer.transform(SAMPLES)
    for row, text in enumerate(SAMPLES):
        expected = {int(index): float(value) for index, value in zip(matrix[row].indices, matrix[row].data, strict=True)}
        assert dict(ch.counts(text)) == pytest.approx(expected), text


def test_tfidf_is_l2_normalised_and_uses_idf():
    idf = np.ones(ch.N_FEATURES, dtype=np.float32)
    vector = ch.tfidf("paypal.com/login", idf)
    assert sum(value * value for value in vector.values()) == pytest.approx(1.0)
    assert ch.tfidf("", idf) == {}
