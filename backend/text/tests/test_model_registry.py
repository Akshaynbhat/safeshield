"""Candidate models reach use only after passing the gate, an approval and a deployment, and can be rolled back."""

import json

import pytest

from backend.text import model_registry as registry

BASE = {
    "eval_set": "dev+hard v1 sha256:abc", "split": "dev", "recall_at_high": 0.80, "hard_positive_recall": 0.60,
    "genuine_at_high": 0.039, "hard_negative_at_high": 0.12, "log_loss": 0.30, "latency_ms_p50": 40, "peak_vram_mb": 1500,
}


@pytest.fixture
def where(tmp_path):
    folder = tmp_path / "candidates" / "c1"
    folder.mkdir(parents=True)
    (folder / "model.safetensors").write_bytes(b"weights")
    (folder / "candidate_results.json").write_text(json.dumps({"retained": False}))
    return tmp_path / "registry.json", folder


def test_a_worse_candidate_is_rejected_and_never_deployed(where):
    path, folder = where
    registry.register("c1", folder=folder, path=path)
    worse = {**BASE, "recall_at_high": 0.70, "hard_negative_at_high": 0.20}
    entry = registry.evaluate("c1", worse, BASE, path=path)
    assert entry["status"] == "rejected"
    failed = {check["metric"] for check in entry["evaluation"]["checks"] if not check["ok"]}
    assert failed == {"recall_at_high", "hard_negative_at_high"}
    with pytest.raises(registry.RegistryError):
        registry.approve("c1", "reviewer", path=path)
    with pytest.raises(registry.RegistryError):
        registry.deploy("c1", "reviewer", path=path)
    assert registry.load(path)["active"] == registry.BASELINE and registry.active_entry(path) is None


def test_the_gate_refuses_different_rows_the_final_split_or_missing_metrics():
    assert not registry.compare({**BASE, "eval_set": "other"}, BASE)["passed"]
    assert not registry.compare({**BASE, "split": "final"}, {**BASE, "split": "final"})["passed"]
    assert not registry.compare({key: value for key, value in BASE.items() if key != "log_loss"}, BASE)["passed"]
    assert registry.compare(dict(BASE), BASE)["passed"]


def test_a_passing_candidate_needs_approval_its_own_fit_and_unchanged_files(where):
    path, folder = where
    registry.register("c1", folder=folder, path=path)
    registry.evaluate("c1", {**BASE, "genuine_at_high": 0.03}, BASE, path=path)
    with pytest.raises(registry.RegistryError, match="approved"):
        registry.deploy("c1", "reviewer", path=path)
    registry.approve("c1", "reviewer", path=path)
    with pytest.raises(registry.RegistryError, match="score fit"):
        registry.deploy("c1", "reviewer", path=path)
    (folder / "scam_fusion.json").write_text("{}")
    with pytest.raises(registry.RegistryError, match="aren't the ones registered"):
        registry.deploy("c1", "reviewer", path=path)


def test_deploy_and_roll_back(where):
    path, folder = where
    (folder / "scam_fusion.json").write_text("{}")
    registry.register("c1", folder=folder, path=path)
    registry.evaluate("c1", dict(BASE), BASE, path=path)
    registry.approve("c1", "reviewer", path=path)
    registry.deploy("c1", "reviewer", path=path)
    deployed = registry.active_entry(path)
    assert deployed is not None and deployed["name"] == "c1"
    assert registry.rollback("reviewer", path=path) == registry.BASELINE
    data = registry.load(path)
    assert data["candidates"]["c1"]["status"] == "rolled_back" and data["history"][-1]["rollback"]
    with pytest.raises(registry.RegistryError):
        registry.register("c1", folder=folder, path=path)


def test_weights_from_before_the_registry_are_never_registered(tmp_path):
    folder = tmp_path / "scam-classifier-in"
    folder.mkdir()
    (folder / "model.safetensors").write_bytes(b"x")
    with pytest.raises(registry.RegistryError):
        registry.register("live", folder=folder, path=tmp_path / "r.json")
    with pytest.raises(registry.RegistryError):
        registry.register("baseline", folder=folder, path=tmp_path / "r.json")
