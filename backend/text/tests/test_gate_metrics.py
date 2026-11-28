"""The registry gate's numbers, from levels the app gave (run_gate_metrics.py). No model runs here."""

import pytest

from backend.text import model_registry
from backend.text.evaluation.run_gate_metrics import eval_set_name, hardness, metrics


def rows():
    out = [
        {"text": "scam 1", "label": 1, "source": "abroad", "hard": False},
        {"text": "scam 2", "label": 1, "source": "abroad", "hard": True},
        {"text": "scam 3", "label": 1, "source": "unseen_generator", "hard": True},
        {"text": "ok 1", "label": 0, "source": "abroad", "hard": False},
        {"text": "ok 2", "label": 0, "source": "abroad", "hard": True},
        {"text": "ok 3", "label": 0, "source": "unseen_generator", "hard": True},
        {"text": "ok 4", "label": 0, "source": "unseen_generator", "hard": False},
    ]
    return out


def test_rates_come_from_high_and_critical_only():
    levels = ["critical", "moderate", "high", "low", "high", "inconclusive", "moderate"]
    scores = [0.9, 0.5, 0.7, 0.1, 0.65, 0.2, 0.4]
    out = metrics(rows(), levels, scores)
    assert out["recall_at_high"] == pytest.approx(2 / 3, abs=1e-4)
    assert out["hard_positive_recall"] == 0.5 and out["hard_positive_recall_n"] == 2
    assert out["genuine_at_high"] == 0.25 and out["hard_negative_at_high"] == 0.5
    assert out["precision_at_high"] == pytest.approx(2 / 3, abs=1e-4)
    assert out["by_source"]["unseen_generator"]["recall_at_high"] == 1.0
    low, high = out["recall_at_high_95"]
    assert low < out["recall_at_high"] < high


def test_log_loss_rewards_confident_right_answers():
    good = metrics(rows(), ["low"] * 7, [0.99, 0.99, 0.99, 0.01, 0.01, 0.01, 0.01])["log_loss"]
    bad = metrics(rows(), ["low"] * 7, [0.01, 0.01, 0.01, 0.99, 0.99, 0.99, 0.99])["log_loss"]
    assert good < 0.05
    assert bad > 4


def test_the_set_name_changes_with_any_row_and_names_its_sources():
    first = eval_set_name(rows())
    changed = rows()
    changed[0]["text"] = "scam 1!"
    assert first != eval_set_name(changed) and first == eval_set_name(rows())
    assert "abroad:4" in first and "unseen_generator:3" in first


def test_hardness_uses_the_dataset_definitions():
    sample = [
        {"text": "Your OTP for login is <NUMBER>. Never share it.", "label": 0},
        {"text": "see you at lunch", "label": 0},
        {"text": "Dear customer share the OTP to stop your account being blocked today", "label": 1},
        {"text": "hello how are you, long time", "label": 1},
    ]
    hardness(sample)
    assert [row["hard"] for row in sample] == [True, False, False, True]


def test_the_output_fits_the_registry_gate():
    out = metrics(rows(), ["critical", "moderate", "high", "low", "high", "inconclusive", "moderate"], [0.5] * 7)
    out |= {"eval_set": eval_set_name(rows()), "split": "held_out", "latency_ms_p50": 40.0, "peak_vram_mb": 1500.0}
    result = model_registry.compare(out, dict(out))
    assert result["passed"], result["checks"]
    worse = out | {"recall_at_high": out["recall_at_high"] - 0.1}
    assert not model_registry.compare(worse, out)["passed"]
