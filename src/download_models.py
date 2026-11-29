"""Fetch the released model weights into models/ and check each against the SHA-256 in its metadata.json.

    .venv312\\Scripts\\python -m src.download_models            # every released model
    .venv312\\Scripts\\python -m src.download_models --list     # what is released, and what is on this machine

Weights aren't kept in git (they are git-ignored); they are attached to GitHub Releases of this repository. A file
whose checksum doesn't match is deleted, never kept. Files already present with the right checksum are left alone.
Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "bhuvanbapat/SafeShield"
# folder under models/ -> (release tag, {file name: the metadata.json key holding its SHA-256})
RELEASED = {
    "url_detection/url-charlr-2026.11.28": ("url-charlr-2026.11.28", {"model.npz": "weights_sha256"}),
    "html_detection/html-hybrid-2026.11.29": ("html-hybrid-2026.11.29", {"model.npz": "weights_sha256", "trees.json.gz": "trees_sha256"}),
    "email_detection/email-tfidf-svm-private-2026.11.30": ("email-tfidf-svm-private-2026.11.30", {"model.npz": "weights_sha256"}),
    # The version before it, kept so EMAIL_CLASSIFIER_VERSION can go back to it.
    "email_detection/email-tfidf-svm-private-2026.11.29": ("email-tfidf-svm-private-2026.11.29", {"model.npz": "weights_sha256"}),
}
# Trained but not released, and why.
NOT_RELEASED = {
    "email_detection/email-tfidf-svm-2026.11.29": "superseded by the name-free email-tfidf-svm-private-2026.11.29, which is released; "
                                                  "this one's vocabulary holds name fragments of people in the Enron corpus",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def expected(folder: Path, key: str) -> str:
    return json.loads((folder / "metadata.json").read_text(encoding="utf-8"))[key]


def fetch(url: str, target: Path, want: str) -> None:
    """Download to a temporary file beside the target, check it, then move it into place."""
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False, suffix=".part") as handle:
        part = Path(handle.name)
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "safeshield-download-models"})
        with urllib.request.urlopen(request, timeout=120) as response, part.open("wb") as out:
            while block := response.read(1 << 20):
                out.write(block)
        got = sha256(part)
        if got != want:
            raise ValueError(f"checksum mismatch for {target.name}: got {got}, expected {want}")
        part.replace(target)
    finally:
        part.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch the released model weights and check their SHA-256.")
    parser.add_argument("--list", action="store_true", help="show what is released and what is present, download nothing")
    parser.add_argument("--models-dir", type=Path, default=ROOT / "models", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    failures = 0
    for relative, (tag, files) in RELEASED.items():
        folder = args.models_dir / relative
        if not (folder / "metadata.json").exists():
            print(f"skip {relative}: no metadata.json (update the repository first)")
            failures += 1
            continue
        for name, key in files.items():
            target, want = folder / name, expected(folder, key)
            present = target.exists() and sha256(target) == want
            if args.list or present:
                print(f"{'ok     ' if present else 'missing'} {relative}/{name}")
                continue
            url = f"https://github.com/{REPOSITORY}/releases/download/{tag}/{name}"
            try:
                fetch(url, target, want)
                print(f"fetched {relative}/{name} (SHA-256 checked)")
            except Exception as error:  # noqa: BLE001 - report each file and carry on with the rest
                print(f"FAILED  {relative}/{name}: {error}")
                failures += 1
    for relative, why in NOT_RELEASED.items():
        print(f"not released: {relative} ({why})")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
