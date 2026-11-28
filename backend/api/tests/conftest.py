"""Keep API tests the same on every machine, whatever models happen to be downloaded."""

import os
import tempfile
from pathlib import Path

import pytest

# Tests never download the public threat feeds or run the trust models.
os.environ["LINK_THREAT_FEEDS"] = "off"
os.environ["TRUST_MODELS"] = "off"
os.environ["TEXT_SCAM_CLASSIFIER_WARMUP"] = "off"
# Tests send many requests from one client; the limits have their own tests, which turn them on.
os.environ["RATE_LIMITS"] = "off"
# Tests clear the case store, so they must never share the database the running app uses.
os.environ["CASE_STORE_PATH"] = str(Path(tempfile.mkdtemp(prefix="trustfeed-tests-")) / "cases.db")

from backend.text import ner, scam_classifier, verification


@pytest.fixture(autouse=True)
def no_models_or_outside_services(monkeypatch, tmp_path):
    # An empty cache means the real models report "not downloaded", and nothing loads them.
    monkeypatch.setenv("HF_HUB_CACHE", str(tmp_path / "empty-model-cache"))
    monkeypatch.setattr(ner, "_default_runner", None)
    monkeypatch.setattr(scam_classifier, "_default_runner", None)
    monkeypatch.setattr(scam_classifier, "FINETUNED_DIR", tmp_path / "no-finetuned-model")
    scam_classifier.active_model.cache_clear()
    scam_classifier.fallback_reason.cache_clear()
    scam_classifier.calibration.cache_clear()
    monkeypatch.setattr(verification, "_comparer", None)
    monkeypatch.setattr(verification, "default_providers", list)


def pytest_configure(config):
    config.addinivalue_line("markers", "review_gate: run with the real review gate, as a submitter who is not a reviewer")


@pytest.fixture(autouse=True)
def reviewer_view(request, monkeypatch):
    """The tests written before the review gate (28 November 2026) check what the automated checks found, which only a
    reviewer may now see before review. So they read results as a reviewer does. Tests marked ``review_gate`` run with
    the real gate instead, and test_review.py checks it."""
    if request.node.get_closest_marker("review_gate") is None:
        from backend.api.app import review

        monkeypatch.setattr(review, "sees_unreviewed", lambda: True)
