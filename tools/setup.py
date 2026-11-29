"""Set up a fresh clone in one go: Python environment, packages, every model, and the dashboard's packages.

    python tools/setup.py

tools/start_demo.py offers to run this the first time, so `python tools/start_demo.py` is the only command anyone needs.
Run by hand, it lists any missing model and asks yes or no before downloading it. Each step is skipped when it's
already done, so running it again only fills in what is missing.

Steps:
  1. .venv312 with Python 3.12, made by uv, which downloads Python 3.12 when the machine lacks it. uv itself is
     installed with pip when missing, so any Python 3 can run this file;
  2. the API's packages and the model packages, pinned by requirements-lock-py312.txt. PyTorch comes as the CUDA 12.4
     build when an NVIDIA GPU is found (nvidia-smi), otherwise as the CPU build;
  3. every model (src/download_models.py): the small ones come with the repository and are checked; the large ones,
     about 1.6 GB, are downloaded once and checked;
  4. the dashboard's packages (npm ci), which needs Node 18 or later.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENV_DIR = ROOT / ".venv312"
VENV_PYTHON = VENV_DIR / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
LOCK = ROOT / "requirements-lock-py312.txt"
TORCH = "torch==2.6.0"
CUDA_INDEX = "https://download.pytorch.org/whl/cu124"


def run(command: list[str], **kwargs) -> None:
    print("  $ " + " ".join(command), flush=True)
    subprocess.check_call(command, cwd=kwargs.pop("cwd", ROOT), **kwargs)


def uv() -> list[str]:
    """The uv command. uv makes the environment and fetches Python 3.12 itself, so any Python 3 can start the setup.
    When it isn't installed, it is installed here with pip (the only package put outside .venv312)."""
    if shutil.which("uv"):
        return ["uv"]
    module = [sys.executable, "-m", "uv"]
    if subprocess.call([*module, "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 0:
        print("0. Installing uv, which sets up Python 3.12 and the packages")
        run([sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--user", "uv"])
    return module


def make_environment() -> None:
    if VENV_PYTHON.exists():
        print("1. Python environment: .venv312 is already there")
        return
    print("1. Python environment: creating .venv312 with Python 3.12 (uv downloads 3.12 if this machine lacks it)")
    run([*uv(), "venv", "--python", "3.12", str(VENV_DIR)])


def install(arguments: list[str]) -> None:
    """Install into .venv312 with uv, always constrained by the lock file where one applies."""
    run([*uv(), "pip", "install", "--python", str(VENV_PYTHON), *arguments])


def has_packages(*names: str) -> bool:
    code = "import importlib.util, sys; sys.exit(0 if all(importlib.util.find_spec(n) for n in sys.argv[1:]) else 1)"
    return subprocess.call([str(VENV_PYTHON), "-c", code, *names]) == 0


def install_packages() -> None:
    if has_packages("fastapi", "uvicorn", "tldextract", "reportlab", "numpy"):
        print("2a. API packages: already installed")
    else:
        print("2a. API packages")
        install(["-r", "backend/api/requirements-dev.txt", "-c", str(LOCK)])
    if has_packages("torch"):
        print("2b. PyTorch: already installed")
    else:
        gpu = shutil.which("nvidia-smi") is not None and subprocess.call(["nvidia-smi", "-L"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
        print(f"2b. PyTorch ({'CUDA 12.4, for the NVIDIA GPU found' if gpu else 'CPU: no NVIDIA GPU found'})")
        install([TORCH, *(["--index-url", CUDA_INDEX] if gpu else [])])
    if has_packages("transformers", "huggingface_hub", "safetensors"):
        print("2c. Model packages: already installed")
    else:
        print("2c. Model packages")
        install(["-r", "backend/text/requirements-model.txt", "-c", str(LOCK)])


def install_models(ask: bool) -> int:
    print("3. Models (the large ones download once, about 1.6 GB)")
    return subprocess.call([str(VENV_PYTHON), "-m", "src.download_models", *(["--ask"] if ask else [])], cwd=ROOT)


def install_dashboard() -> None:
    npm = shutil.which("npm")
    if not npm:
        raise SystemExit("Node 18 or later is needed for the dashboard (npm wasn't found). Install it and run this again.")
    if (ROOT / "frontend" / "node_modules").exists():
        print("4. Dashboard packages: already installed")
        return
    print("4. Dashboard packages")
    run([npm, "ci"], cwd=ROOT / "frontend")


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)  # each step's line before the commands it runs
    # --yes: tools/start_demo.py already asked. Run by hand, the models are listed and asked about before downloading.
    make_environment()
    install_packages()
    missing = install_models(ask="--yes" not in sys.argv[1:])
    install_dashboard()
    if missing:
        print("\nSet up, but some models couldn't be installed (listed above). The app runs, and each part that needs a missing model "
              "says it is unavailable. Run this again to retry.")
    else:
        print("\nSet up. Start it with: python tools/start_demo.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
