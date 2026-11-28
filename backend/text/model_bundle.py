"""Move the trained scam-message model between machines, and check that it arrived whole.

    python -m backend.text pack-scam-classifier out.zip       (on a machine that has it)
    python -m backend.text install-scam-classifier out.zip    (on the other one)
    python -m backend.text check-scam-classifier

The weights (475 MB) aren't in the repository. What is in it is the name, size and SHA-256 of every file the model needs
(``files`` in scam_model_finetune.json). Packing and installing refuse anything that doesn't match, and so does the app
when it starts, so a half-copied, older or altered model is never used silently.

The zip holds only those files, at its top level. Nothing in it is run: the weights are safetensors.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import zipfile
from pathlib import Path

from backend.text import scam_classifier

CHUNK = 1024 * 1024


class BundleError(Exception):
    """Says in plain words why a model can't be packed or installed."""


def expected_files() -> dict[str, dict]:
    files = (scam_classifier._read_json(scam_classifier.FINETUNE_RESULTS) or {}).get("files")
    if not files:
        raise BundleError("The results file doesn't list the model's files, so nothing can be checked.")
    return files


def problems(folder: Path) -> list[str]:
    """What is wrong with the model in ``folder``, one line per file. Empty means it is the measured one."""
    out = []
    for name, want in sorted(expected_files().items()):
        path = folder / name
        if not path.exists():
            out.append(f"{name} is missing.")
        elif path.stat().st_size != want["bytes"]:
            out.append(f"{name} has {path.stat().st_size:,} bytes instead of {want['bytes']:,}. It may be only partly copied.")
        elif scam_classifier.file_sha256(path) != want["sha256"]:
            out.append(f"{name} isn't the measured file: its SHA-256 differs.")
    return out


def pack(target: Path, folder: Path | None = None) -> int:
    folder = folder or scam_classifier.FINETUNED_DIR
    found = problems(folder)
    if found:
        raise BundleError("The model here can't be packed. " + " ".join(found))
    if target.exists():
        raise BundleError(f"{target} already exists.")
    # Weights don't compress, so they are stored as they are.
    with zipfile.ZipFile(target, "x", zipfile.ZIP_STORED) as archive:
        for name in sorted(expected_files()):
            archive.write(folder / name, name)
    return target.stat().st_size


def install(source: Path, folder: Path | None = None) -> Path:
    """Unpack into a new folder beside the target, check it, and only then put it in place."""
    folder = folder or scam_classifier.FINETUNED_DIR
    want = expected_files()
    if folder.exists() and not problems(folder):
        return folder
    folder.parent.mkdir(parents=True, exist_ok=True)
    fresh = Path(tempfile.mkdtemp(prefix=f"{folder.name}-new-", dir=folder.parent))
    try:
        try:
            with zipfile.ZipFile(source) as archive:
                names = {item.filename: item for item in archive.infolist()}
                missing = sorted(set(want) - set(names))
                if missing:
                    raise BundleError(f"{source.name} doesn't hold {', '.join(missing)}.")
                # Only the named files are read, so a path inside the zip can't point anywhere else.
                for name, item in want.items():
                    if names[name].file_size != item["bytes"]:
                        raise BundleError(f"{name} in {source.name} has the wrong size.")
                    with archive.open(names[name]) as packed, (fresh / name).open("wb") as out:
                        shutil.copyfileobj(packed, out, CHUNK)
        except (zipfile.BadZipFile, OSError) as exc:
            raise BundleError(f"{source.name} can't be read ({type(exc).__name__}).") from exc
        found = problems(fresh)
        if found:
            raise BundleError("The model in the zip isn't the measured one. " + " ".join(found))
        if folder.exists():
            # Whatever was there is kept, under another name.
            old = Path(tempfile.mkdtemp(prefix=f"{folder.name}-old-", dir=folder.parent))
            os.rmdir(old)
            folder.rename(old)
        fresh.rename(folder)
    except BaseException:
        shutil.rmtree(fresh, ignore_errors=True)
        raise
    return folder
