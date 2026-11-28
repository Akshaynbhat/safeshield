"""Start the API and dashboard from this checkout, and say plainly if the message model can't run.

Run from the repository root: python tools/start_demo.py
"""
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_PYTHON = "Scripts/python.exe" if os.name == "nt" else "bin/python"
# The one maintained environment (SETUP.md). Until 26 November 2026 this fell back to an older .venv, which still had
# a Pillow with known advisories. Without .venv312 the demo runs with whichever Python started it.
VENV = ROOT / ".venv312" / _PYTHON


def missing(names: tuple[str, ...]) -> list[str]:
    return [name for name in names if importlib.util.find_spec(name) is None]


def readiness() -> list[str]:
    """Say which checks will really run, so a demo never fails silently."""
    sys.path.insert(0, str(ROOT))
    lines = []
    try:
        from backend.text import scam_classifier

        reason = scam_classifier.HuggingFaceScamClassifier().is_ready()
        lines.append(f"Scam-message model: {'ready, ' + scam_classifier.active_model_label() if reason is None else 'NOT READY. ' + reason}")
        if reason is None and scam_classifier.active_model()[0] != "finetuned":
            lines.append(f"WARNING: {scam_classifier.fallback_reason()} The public model is used instead, and flags most genuine service messages. See SETUP.md.")
    except Exception as exc:  # noqa: BLE001 - a readiness report must not stop the demo.
        lines.append(f"Scam-message model: NOT READY ({type(exc).__name__}). Rules still run.")
    return lines


def optional_parts() -> list[str]:
    """Parts that run without, but report themselves as unavailable. Named here so nobody is surprised mid-demo."""
    if missing(("tldextract",)):
        return ["NOT READY: the Public Suffix List (a short list is used instead), as tldextract isn't installed."]
    return []


def main() -> int:
    # A global Python often lacks the packages, which is how the model silently ends up unavailable.
    if VENV.exists() and Path(sys.prefix).resolve() != VENV.parent.parent.resolve():
        return subprocess.call([str(VENV), __file__])
    if missing(("fastapi", "uvicorn")):
        print("The API's packages are missing. Run: pip install -r backend/api/requirements-dev.txt")
        return 1
    for line in [*readiness(), *optional_parts()]:
        print(line)
    npm = shutil.which("npm")
    if not npm:
        print("npm is missing. Install Node 18 or later.")
        return 1
    if not (ROOT / "frontend" / "node_modules").exists():
        subprocess.check_call([npm, "install"], cwd=ROOT / "frontend")
    env_file = ["--env-file", ".env"] if (ROOT / ".env").exists() else []
    api = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.api.app.main:app", "--port", "8010", *env_file], cwd=ROOT)
    try:
        print("Dashboard: http://localhost:5183")
        return subprocess.call([npm, "run", "dev"], cwd=ROOT / "frontend")
    except KeyboardInterrupt:
        return 0
    finally:
        api.terminate()


if __name__ == "__main__":
    sys.exit(main())
