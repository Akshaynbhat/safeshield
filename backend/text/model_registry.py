"""Candidate message models: register, evaluate against the live one, approve, deploy and roll back (28 November 2026).

The live model stays in use until a candidate has passed the gate below and a person has approved it. Nothing here
trains, and nothing here deploys by itself.

    python -m backend.text.model_registry status
    python -m backend.text.model_registry register NAME            (a folder in local_data/models/candidates)
    python -m backend.text.model_registry evaluate NAME --candidate-metrics c.json --baseline-metrics b.json
    python -m backend.text.model_registry approve NAME --by "reviewer name"
    python -m backend.text.model_registry deploy NAME --by "reviewer name"     (takes effect when the API restarts)
    python -m backend.text.model_registry rollback --by "reviewer name"

Metrics files hold the same keys for both models, measured on the same development or hard sets (never the final split):
    {"eval_set": "<name and sha256 of the rows>", "split": "dev", "recall_at_high": 0.8, "genuine_at_high": 0.03,
     "hard_negative_at_high": 0.1, "hard_positive_recall": 0.6, "log_loss": 0.3, "latency_ms_p50": 40, "peak_vram_mb": 1500}

Deploying writes only the registry file. The candidate keeps its folder and results file; the loader
(scam_classifier.py) checks every file's hash against that results file when the API starts, as it does for the live
model. A deployed candidate also needs its own score fit (scam_fusion.json beside it, from fit_scam_fusion.py), as
the fitted weights belong to one set of model scores.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from backend.text.paths import DATA_ROOT

MODELS = DATA_ROOT / "models"
CANDIDATES = MODELS / "candidates"
REGISTRY = Path(os.getenv("MODEL_REGISTRY_PATH", "") or MODELS / "registry.json")
BASELINE = "baseline"
# Folders that hold weights made before the registry. They are never registered, moved or written to.
PROTECTED = ("scam-classifier-in", "scam-classifier-in-before")

# What a candidate must do, compared with the live model on the same rows. Lower is better for the "max_*" keys.
GATE = {
    "recall_at_high": ("min_delta", -0.02),
    "hard_positive_recall": ("min_delta", -0.02),
    "genuine_at_high": ("max_delta", 0.01),
    "hard_negative_at_high": ("max_delta", 0.0),
    "log_loss": ("max_ratio", 1.05),
    "latency_ms_p50": ("max_ratio", 1.5),
    "peak_vram_mb": ("max_value", 5500),
}


class RegistryError(Exception):
    pass


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def load(path: Path | None = None) -> dict[str, Any]:
    path = path or REGISTRY
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"active": BASELINE, "history": [], "candidates": {}}


def _save(data: dict[str, Any], path: Path | None = None) -> None:
    path = path or REGISTRY
    path.parent.mkdir(parents=True, exist_ok=True)
    # Written beside and then renamed, so a crash never leaves half a registry.
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False, suffix=".tmp") as handle:
        json.dump(data, handle, indent=2)
    os.replace(handle.name, path)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def manifest(folder: Path) -> dict[str, dict[str, Any]]:
    return {item.name: {"bytes": item.stat().st_size, "sha256": _sha256(item)} for item in sorted(folder.iterdir()) if item.is_file()}


def register(name: str, *, folder: Path | None = None, path: Path | None = None) -> dict[str, Any]:
    if name == BASELINE or name in PROTECTED:
        raise RegistryError(f"{name} is reserved.")
    folder = folder or CANDIDATES / name
    if folder.name in PROTECTED or not (folder / "model.safetensors").exists():
        raise RegistryError(f"{folder} isn't a candidate folder with model.safetensors in it.")
    data = load(path)
    if name in data["candidates"]:
        raise RegistryError(f"{name} is already registered. Candidates are never replaced; train under a new name.")
    results = folder / "candidate_results.json"
    entry = {
        "name": name,
        "folder": str(folder),
        "registered_at": _now(),
        "status": "registered",
        "files": manifest(folder),
        "results": json.loads(results.read_text(encoding="utf-8")) if results.exists() else None,
        "evaluation": None,
        "decisions": [],
    }
    data["candidates"][name] = entry
    _save(data, path)
    return entry


def compare(candidate: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    """Apply the gate. Every check is listed with both values, so a refusal can be read and argued with."""
    checks, passed = [], True
    if candidate.get("eval_set") != baseline.get("eval_set") or not candidate.get("eval_set"):
        checks.append({"metric": "eval_set", "ok": False, "why": "The two models weren't measured on the same rows."})
        passed = False
    if "final" in (candidate.get("split"), baseline.get("split")):
        checks.append({"metric": "split", "ok": False, "why": "The final split is never used to choose a model."})
        passed = False
    for metric, (rule, limit) in GATE.items():
        mine, theirs = candidate.get(metric), baseline.get(metric)
        if mine is None or (theirs is None and rule != "max_value"):
            checks.append({"metric": metric, "ok": False, "candidate": mine, "baseline": theirs, "why": "Not measured for both."})
            passed = False
            continue
        if rule == "min_delta":
            ok = mine - theirs >= limit
        elif rule == "max_delta":
            ok = mine - theirs <= limit
        elif rule == "max_ratio":
            ok = mine <= theirs * limit
        else:
            ok = mine <= limit
        checks.append({"metric": metric, "ok": ok, "candidate": mine, "baseline": theirs, "rule": rule, "limit": limit})
        passed = passed and ok
    return {"passed": passed, "checks": checks}


def evaluate(name: str, candidate_metrics: dict[str, Any], baseline_metrics: dict[str, Any], *, path: Path | None = None) -> dict[str, Any]:
    data = load(path)
    entry = _entry(data, name)
    if entry["status"] in ("deployed", "retired"):
        raise RegistryError(f"{name} is {entry['status']}; its evaluation is kept as it was.")
    result = compare(candidate_metrics, baseline_metrics)
    entry["evaluation"] = {"at": _now(), "candidate": candidate_metrics, "baseline": baseline_metrics, **result}
    entry["status"] = "passed" if result["passed"] else "rejected"
    entry["decisions"].append({"at": _now(), "action": "evaluated", "outcome": entry["status"]})
    _save(data, path)
    return entry


def approve(name: str, by: str, *, path: Path | None = None) -> dict[str, Any]:
    data = load(path)
    entry = _entry(data, name)
    if entry["status"] != "passed":
        raise RegistryError(f"{name} is {entry['status']}. Only a candidate that passed evaluation can be approved.")
    entry["status"] = "approved"
    entry["decisions"].append({"at": _now(), "action": "approved", "by": by})
    _save(data, path)
    return entry


def deploy(name: str, by: str, *, path: Path | None = None) -> dict[str, Any]:
    data = load(path)
    entry = _entry(data, name)
    if entry["status"] != "approved":
        raise RegistryError(f"{name} is {entry['status']}. Only an approved candidate can be deployed.")
    folder = Path(entry["folder"])
    found = manifest(folder) if folder.exists() else {}
    if found != entry["files"]:
        raise RegistryError(f"The files in {folder} aren't the ones registered and evaluated. Register a new candidate.")
    if not (folder / "scam_fusion.json").exists():
        raise RegistryError("The candidate has no score fit of its own (scam_fusion.json). Run fit_scam_fusion.py for it first.")
    data["history"].append({"at": _now(), "from": data["active"], "to": name, "by": by})
    previous = data["candidates"].get(data["active"])
    if previous:
        previous["status"] = "retired"
    data["active"] = name
    entry["status"] = "deployed"
    entry["decisions"].append({"at": _now(), "action": "deployed", "by": by})
    _save(data, path)
    return entry


def rollback(by: str, *, path: Path | None = None) -> str:
    """Go back to the model that was active before the last deployment."""
    data = load(path)
    if not data["history"]:
        raise RegistryError("Nothing has been deployed, so the baseline is already in use.")
    last = data["history"][-1]
    current = data["candidates"].get(data["active"])
    if current:
        current["status"] = "rolled_back"
        current["decisions"].append({"at": _now(), "action": "rolled_back", "by": by})
    restored = data["candidates"].get(last["from"])
    if restored:
        restored["status"] = "deployed"
    data["history"].append({"at": _now(), "from": data["active"], "to": last["from"], "by": by, "rollback": True})
    data["active"] = last["from"]
    _save(data, path)
    return data["active"]


def active_entry(path: Path | None = None) -> dict[str, Any] | None:
    """The deployed candidate, or None while the model from before the registry is in use."""
    data = load(path)
    return None if data["active"] == BASELINE else data["candidates"].get(data["active"])


def status(path: Path | None = None) -> dict[str, Any]:
    data = load(path)
    return {
        "active": data["active"],
        "registry_file": str(path or REGISTRY),
        "history": data["history"],
        "candidates": {
            name: {key: entry.get(key) for key in ("status", "registered_at", "folder")}
            | {"passed": (entry.get("evaluation") or {}).get("passed")}
            for name, entry in data["candidates"].items()
        },
        "note": "A deployment takes effect when the API restarts.",
    }


def _entry(data: dict[str, Any], name: str) -> dict[str, Any]:
    if name not in data["candidates"]:
        raise RegistryError(f"No candidate named {name}.")
    return data["candidates"][name]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("status", "register", "evaluate", "approve", "deploy", "rollback"))
    parser.add_argument("name", nargs="?")
    parser.add_argument("--candidate-metrics", type=Path)
    parser.add_argument("--baseline-metrics", type=Path)
    parser.add_argument("--by", default="")
    args = parser.parse_args()
    try:
        if args.command == "status":
            print(json.dumps(status(), indent=2))
            return
        if args.command in ("approve", "deploy", "rollback") and not args.by.strip():
            parser.error("Say who decided, with --by.")
        if args.command == "rollback":
            print("Active:", rollback(args.by))
            return
        if not args.name:
            parser.error("Name the candidate.")
        if args.command == "register":
            out = register(args.name)
        elif args.command == "evaluate":
            if not (args.candidate_metrics and args.baseline_metrics):
                parser.error("evaluate needs --candidate-metrics and --baseline-metrics")
            out = evaluate(args.name, json.loads(args.candidate_metrics.read_text()), json.loads(args.baseline_metrics.read_text()))
        elif args.command == "approve":
            out = approve(args.name, args.by)
        else:
            out = deploy(args.name, args.by)
        print(json.dumps({key: out.get(key) for key in ("name", "status", "evaluation")}, indent=2, default=str))
    except RegistryError as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
