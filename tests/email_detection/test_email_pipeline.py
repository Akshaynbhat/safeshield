"""Email parsing, features, the pure-Python TF-IDF reader and the email model's inference. Invented .example addresses only."""

from __future__ import annotations

import base64
import mailbox
from pathlib import Path

import numpy as np
import pytest

from src.email_detection import inference
from src.email_detection.features import (
    FEATURE_NAMES,
    engineered,
    indicators,
    mask,
    model_text,
)
from src.email_detection.parsing import iter_mbox, parse_bytes
from src.email_detection.text_vectors import char_wb_ngrams, tfidf, word_ngrams

PHISH = b"""From: "PayPal Service" <service@secure-pp.example>
Reply-To: help@other.example
Return-Path: <bounce@third.example>
To: someone@mail.example
Subject: =?UTF-8?B?VVJHRU5UOiBZb3VyIGFjY291bnQgaXMgc3VzcGVuZGVk?=
Authentication-Results: mx.example; spf=fail smtp.mailfrom=x; dkim=none; dmarc=fail
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=outer

--outer
Content-Type: multipart/alternative; boundary=inner

--inner
Content-Type: text/plain; charset=utf-8

Dear Customer, verify your password within 24 hours or your account will be suspended.
--inner
Content-Type: text/html; charset=utf-8
Content-Transfer-Encoding: base64

""" + base64.encodebytes(b'<p>Dear Customer, verify your password within 24 hours.</p><a href="http://192.0.2.1/login">https://www.paypal.com</a>'
                         b'<form action="http://evil.example/p"><input type=password></form>') + b"""
--inner--
--outer
Content-Type: application/octet-stream; name=invoice.html
Content-Disposition: attachment; filename=invoice.html

PGh0bWw+
--outer--
"""

PLAIN = b"""From: Alice <alice@company.example>
To: bob@company.example
Subject: Re: lunch on Friday
Date: Tue, 3 Jun 2025 10:00:00 +0000

Hi Bob, Friday at noon works. See you then.
Alice
"""


def test_mime_parsing_reads_headers_parts_links_and_attachments():
    parsed = parse_bytes(PHISH)
    assert parsed.subject == "URGENT: Your account is suspended"
    assert parsed.from_name == "PayPal Service" and parsed.from_address == "service@secure-pp.example" and parsed.from_domain == "secure-pp.example"
    assert parsed.reply_to == ["help@other.example"] and parsed.return_path == "bounce@third.example"
    assert parsed.auth == {"spf": "fail", "dkim": "none", "dmarc": "fail"}
    assert parsed.html_body and parsed.attachments == ["invoice.html"] and parsed.forms_in_body == 1
    assert "verify your password" in parsed.body
    shown = {(link.url, link.text) for link in parsed.links if link.in_html}
    assert ("http://192.0.2.1/login", "https://www.paypal.com") in shown


def test_features_flag_the_security_facts():
    facts = engineered(parse_bytes(PHISH))
    assert set(facts) == set(FEATURE_NAMES)
    for name in ("links_display_mismatch", "links_to_ip", "reply_to_mismatch", "return_path_mismatch", "display_name_brand_mismatch",
                 "risky_attachment", "generic_greeting", "forms_in_body"):
        assert facts[name] > 0, name
    said = " ".join(indicators(parse_bytes(PHISH)))
    assert "show one address" in said and "authentication failed" in said.lower()
    quiet = engineered(parse_bytes(PLAIN))
    assert quiet["reply_to_mismatch"] == 0 and quiet["links_display_mismatch"] == 0 and quiet["urgency"] == 0


def test_masking_removes_addresses_numbers_and_corpus_fingerprints():
    text = mask("Call John Smith/HOU/ECT@ECT about enron gas at jose@monkey.org or http://x.example/a on 12/05\nURL: http://feed.example\nDate: today")
    assert "@" not in text and "http" not in text and "enron" not in text.casefold() and "monkey" not in text and "12" not in text
    assert "emailtoken" in text and "feed.example" not in text
    assert model_text(parse_bytes(PLAIN)).startswith("re: lunch on friday")


def test_plain_text_without_headers_and_empty_input():
    parsed = parse_bytes("just pasted words with a link http://x.example/a, nothing else")
    assert parsed.links[0].url == "http://x.example/a" and "pasted words" in parsed.body
    assert parse_bytes(b"").problems == ["empty message"]
    assert parse_bytes(None).problems == ["empty message"]


def test_malformed_and_huge_messages_never_raise():
    for raw in (b"\x00\xff\xfe garbage", b"Content-Type: multipart/mixed; boundary=x\n\n--x\nbroken", b"From: <<<>>>\nSubject:\n\n" + b"A" * 6_000_000):
        parsed = parse_bytes(raw)
        assert isinstance(parsed.body, str)
    assert "truncated" in parse_bytes(b"Subject: x\n\n" + b"a" * 6_000_000).problems


def test_mbox_reading(tmp_path: Path):
    path = tmp_path / "box.mbox"
    box = mailbox.mbox(str(path))
    box.add(PHISH)
    box.add(PLAIN)
    box.flush()
    box.close()
    messages = list(iter_mbox(path))
    assert len(messages) == 2
    assert parse_bytes(messages[1][1]).subject == "Re: lunch on Friday"


def test_pure_python_tfidf_matches_scikit_learn():
    from scipy import sparse
    from sklearn.feature_extraction.text import TfidfVectorizer

    corpus = ["verify your account now", "lunch on friday at noon", "your account is locked, verify now!", "a", "naïve café über"]
    words = TfidfVectorizer(analyzer="word", ngram_range=(1, 2), sublinear_tf=True, token_pattern=r"(?u)\b[a-z][a-z0-9'_-]{1,30}\b").fit(corpus)
    chars = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True).fit(corpus)
    for text in [*corpus, "verify verify account account account", "unseen words only"]:
        expected = sparse.hstack([words.transform([text]), chars.transform([text])]).toarray()[0]
        ours = tfidf(word_ngrams(text), words.vocabulary_, words.idf_)
        ours |= tfidf(char_wb_ngrams(text), chars.vocabulary_, chars.idf_, offset=len(words.vocabulary_))
        got = np.zeros_like(expected)
        for index, value in ours.items():
            got[index] = value
        assert np.allclose(expected, got, atol=1e-6), text


def test_classify_without_a_model_reports_it(monkeypatch, tmp_path):
    monkeypatch.setenv("EMAIL_CLASSIFIER_DIR", str(tmp_path / "missing"))
    verdict = inference.classify(PHISH)
    assert verdict.status == "unavailable" and "isn't on this server" in (verdict.reason or "")
    monkeypatch.setenv("EMAIL_CLASSIFIER", "off")
    assert "turned off" in (inference.classify(PHISH).reason or "")
    monkeypatch.delenv("EMAIL_CLASSIFIER")
    assert inference.classify("").status == "not_enough_text"


def test_a_tampered_model_is_refused(tmp_path, monkeypatch):
    folder = inference.default_folder()
    if not (folder / "model.npz").exists():
        pytest.skip("email model not on this machine")
    copy = tmp_path / "copy"
    copy.mkdir()
    (copy / "metadata.json").write_text((folder / "metadata.json").read_text(encoding="utf-8"), encoding="utf-8")
    (copy / "model.npz").write_bytes((folder / "model.npz").read_bytes() + b"x")
    monkeypatch.setenv("EMAIL_CLASSIFIER_DIR", str(copy))
    verdict = inference.classify(PHISH)
    assert verdict.status == "unavailable" and "checksum" in (verdict.reason or "")


def test_the_real_model_when_it_is_on_this_machine(monkeypatch):
    monkeypatch.delenv("EMAIL_CLASSIFIER_DIR", raising=False)
    model, reason = inference.classifier()
    if model is None:
        pytest.skip(reason or "no model")
    phish = inference.classify(PHISH)
    plain = inference.classify(PLAIN)
    assert phish.status == "complete" and phish.level in ("high", "moderate") and phish.model_version == model.version
    assert phish.indicators and 0 <= (phish.risk_score or 0) <= 1
    assert plain.status == "complete" and plain.level == "none"
    short = inference.classify(b"Subject: hi\n\nok")
    assert short.status == "not_enough_text"
