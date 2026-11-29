"""Make sure every model the app uses is on this machine, in its place, and the measured file. tools/start_demo.py runs
this check on every start and, when something is missing, lists it and asks yes or no before installing anything.

    .venv312\\Scripts\\python -m src.download_models            # install whatever is missing
    .venv312\\Scripts\\python -m src.download_models --ask      # list what is missing, then ask before installing
    .venv312\\Scripts\\python -m src.download_models --list     # say what is present; download nothing

Two kinds of model:
  * small ones (URL classifier, website HTML model, email model; about 18 MB) come with the repository itself. They are
    only checked here; a missing or damaged one (a partial clone, say) is fetched again from its GitHub Release;
  * large ones (about 1.6 GB) are downloaded once when missing: the trained scam-message model from this repository's
    GitHub Release, and the public models it relies on from Hugging Face at pinned revisions.
Every file is checked by SHA-256 (or by size and SHA-256 for the message model's files) before it is used. A file that
doesn't match is never kept. What is already present and right is left alone, so later runs take a few seconds.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "bhuvanbapat/SafeShield"
# In the repository. Folder under models/ -> (release tag holding a copy, {file name: the metadata.json key holding its SHA-256}).
SHIPPED = {
    "url_detection/url-charlr-2026.11.28": ("url-charlr-2026.11.28", {"model.npz": "weights_sha256"}),
    "html_detection/html-hybrid-2026.11.29": ("html-hybrid-2026.11.29", {"model.npz": "weights_sha256", "trees.json.gz": "trees_sha256"}),
    "email_detection/email-tfidf-svm-private-2026.11.30": ("email-tfidf-svm-private-2026.11.30", {"model.npz": "weights_sha256"}),
    # The version before it, kept so EMAIL_CLASSIFIER_VERSION can go back to it.
    "email_detection/email-tfidf-svm-private-2026.11.29": ("email-tfidf-svm-private-2026.11.29", {"model.npz": "weights_sha256"}),
}
RELEASED = SHIPPED  # older name, kept for anything that imported it
# Trained but not shipped, and why.
NOT_RELEASED = {
    "email_detection/email-tfidf-svm-2026.11.29": "superseded by the name-free email-tfidf-svm-private-2026.11.29; "
                                                  "this one's vocabulary holds name fragments of people in the Enron corpus",
}
# The trained scam-message model, packed by `python -m backend.text pack-scam-classifier` and attached to this release.
MESSAGE_MODEL_RELEASE = ("scam-classifier-in-2026.11.25", "scam-classifier-in.zip")
MODEL_PACKAGES = ("transformers", "huggingface_hub", "torch", "safetensors")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def expected(folder: Path, key: str) -> str:
    return json.loads((folder / "metadata.json").read_text(encoding="utf-8"))[key]


def download(url: str, target: Path, want: str | None = None) -> None:
    """Download to a temporary file beside the target, check it when a checksum is known, then move it into place."""
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False, suffix=".part") as handle:
        part = Path(handle.name)
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "safeshield-download-models"})
        with urllib.request.urlopen(request, timeout=120) as response, part.open("wb") as out:
            while block := response.read(1 << 20):
                out.write(block)
        if want is not None and (got := sha256(part)) != want:
            raise ValueError(f"checksum mismatch for {target.name}: got {got}, expected {want}")
        part.replace(target)
    finally:
        part.unlink(missing_ok=True)


fetch = download  # older name


# ---------------------------------------------------------------- small models in the repository


def shipped_status(models_dir: Path) -> list[tuple[str, Path, str, str]]:
    """(label, file, sha256 wanted, release url) for every shipped file that is missing or not the measured one."""
    out = []
    for relative, (tag, files) in SHIPPED.items():
        folder = models_dir / relative
        for name, key in files.items():
            target, want = folder / name, expected(folder, key)
            if not (target.exists() and sha256(target) == want):
                out.append((f"{relative}/{name}", target, want, f"https://github.com/{REPOSITORY}/releases/download/{tag}/{name}"))
    return out


# ---------------------------------------------------------------- large models, downloaded once


def _message_model_ready() -> bool:
    from backend.text import model_bundle, scam_classifier

    return scam_classifier.FINETUNED_DIR.exists() and not model_bundle.problems(scam_classifier.FINETUNED_DIR)


def _install_message_model(zip_path: Path | None = None) -> str:
    """Install the trained scam-message model from a packed zip: a local one, or this repository's GitHub Release."""
    from backend.text import model_bundle, scam_classifier

    if zip_path is None:
        tag, name = MESSAGE_MODEL_RELEASE
        zip_path = scam_classifier.FINETUNED_DIR.parent / name
        try:
            download(f"https://github.com/{REPOSITORY}/releases/download/{tag}/{name}", zip_path)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                raise RuntimeError(f"release {tag} has no {name} yet, so the public fallback model reads messages") from error
            raise
        try:
            return str(model_bundle.install(zip_path))
        finally:
            zip_path.unlink(missing_ok=True)
    return str(model_bundle.install(zip_path))


def large_models(message_zip: Path | None = None) -> list[tuple[str, str, Callable[[], bool], Callable[[], object]]]:
    """(name, size, is it here and right, install it) for each large model, in the order they are installed."""
    from backend.text import ner, scam_classifier, verify_models

    return [
        ("Trained scam-message model (MuRIL, 17 Indian languages)", "463 MB", _message_model_ready, lambda: _install_message_model(message_zip)),
        ("Public scam-message model, the fallback (rasheq/scam-shield-distilbert)", "257 MB",
         lambda: scam_classifier.weights_path().exists(), scam_classifier.download_model),
        ("Names and places in claims (dslim/bert-base-NER)", "414 MB", lambda: ner.weights_path().exists(), ner.download_model),
        ("Claim checking against sources (all-MiniLM-L6-v2 and DeBERTa-v3 NLI)", "451 MB",
         lambda: verify_models.HuggingFaceComparer().is_ready() is None, verify_models.download_models),
    ]


# ---------------------------------------------------------------- one pass over everything


def ask_yes_no(question: str) -> bool:
    """Ask on the console. With nobody to answer (no terminal, or input closed), the answer is no."""
    if not sys.stdin or not sys.stdin.isatty():
        return False
    try:
        return input(f"{question} [y/N] ").strip().casefold() in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        print()
        return False


def ensure(*, models_dir: Path = ROOT / "models", install: bool = True, message_zip: Path | None = None, say=print,
           confirm: Callable[[str], bool] | None = None) -> int:
    """Check every model. When some are missing and ``install`` is True, install them: straight away when ``confirm`` is
    None, otherwise only if ``confirm`` (asked once, with the list) says yes. Returns how many are still missing."""
    to_install: list[tuple[str, Callable[[], object], Callable[[], bool]]] = []
    for label, target, want, url in shipped_status(models_dir):
        to_install.append((label, lambda url=url, target=target, want=want: download(url, target, want), lambda target=target, want=want: target.exists()
                           and sha256(target) == want))
    absent = [name for name in MODEL_PACKAGES if importlib.util.find_spec(name) is None]
    if absent:
        say(f"missing  the model packages ({', '.join(absent)}): run `python tools/setup.py`, which installs them")
    else:
        for name, size, ready, put in large_models(message_zip):
            if not ready():
                to_install.append((f"{name}, {size}", put, ready))
    unreachable = len(large_models()) if absent else 0
    if not to_install:
        return unreachable
    for label, _, _ in to_install:
        say(f"missing  {label}")
    if not install:
        return len(to_install) + unreachable
    if confirm is not None and not confirm(f"Install the {len(to_install)} missing model(s) listed above now?"):
        say("Not installed. The parts that need them say they are unavailable; you'll be asked again next start.")
        return len(to_install) + unreachable
    still_missing = unreachable
    for label, put, ready in to_install:
        say(f"install  {label} ...")
        try:
            put()
            if not ready():
                raise RuntimeError("it was downloaded but doesn't check out")
            say(f"ready    {label}")
        except Exception as error:  # noqa: BLE001 - one model failing mustn't stop the others
            say(f"FAILED   {label}: {error}")
            still_missing += 1
    return still_missing


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install every model the app uses, checking each file.")
    parser.add_argument("--list", action="store_true", help="say what is present, download nothing")
    parser.add_argument("--ask", action="store_true", help="ask yes or no before installing anything that is missing")
    parser.add_argument("--message-model-zip", type=Path, help="install the trained message model from this packed zip instead of the release")
    parser.add_argument("--models-dir", type=Path, default=ROOT / "models", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    sys.path.insert(0, str(ROOT))
    missing = ensure(models_dir=args.models_dir, install=not args.list, message_zip=args.message_model_zip,
                     confirm=ask_yes_no if args.ask else None)
    for relative, why in NOT_RELEASED.items():
        print(f"not shipped: {relative} ({why})")
    print("All models are in place." if not missing else f"{missing} model(s) missing: the parts that need them report themselves as unavailable.")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
