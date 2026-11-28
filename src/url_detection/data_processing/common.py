"""Shared paths and readers for the URL pipeline. Every reader streams: nothing loads a whole large file at once.

The downloaded files are data, never code: nothing in the download folder is imported or run.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sys
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
DOWNLOADS = ROOT / "safeshield_url_dataset_downloader"
RAW = DOWNLOADS / "datasets" / "raw" / "urls"
EXTRACTED = ROOT / "data" / "raw_extracted"
PROCESSED = ROOT / "data" / "processed" / "urls"
REPORTS = ROOT / "reports" / "url_pipeline"
MODELS = ROOT / "models" / "url_detection"
SEED = 20261128

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def csv_rows(path: Path, *, skip_comments: bool = False, encoding: str = "utf-8") -> Iterator[dict[str, str]]:
    """Rows as dicts. ``skip_comments`` drops lines starting with '#' (URLhaus)."""
    with path.open("r", encoding=encoding, errors="replace", newline="") as handle:
        lines = (line for line in handle if not (skip_comments and line.startswith("#")))
        yield from csv.DictReader(lines)


def zip_csv_rows(archive: Path, member: str) -> Iterator[dict[str, str]]:
    with zipfile.ZipFile(archive) as bundle, bundle.open(member) as raw:
        yield from csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline=""))


def json_array_objects(path: Path, chunk: int = 4 * 1024 * 1024) -> Iterator[dict[str, Any]]:
    """Objects of a top-level JSON array, decoded one at a time, so a 590 MB file never sits in memory whole."""
    decoder = json.JSONDecoder()
    buffer = ""
    started = False
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        while True:
            block = handle.read(chunk)
            if block:
                buffer += block
            position = 0
            while True:
                while position < len(buffer) and buffer[position] in " \t\r\n,":
                    position += 1
                if not started and position < len(buffer) and buffer[position] == "[":
                    started = True
                    position += 1
                    continue
                if position < len(buffer) and buffer[position] == "]":
                    return
                try:
                    value, end = decoder.raw_decode(buffer, position)
                except json.JSONDecodeError:
                    break
                yield value
                position = end
            buffer = buffer[position:]
            if not block:
                if buffer.strip():
                    raise ValueError(f"{path.name}: truncated JSON, {len(buffer)} characters left undecoded")
                return


def jsonl_rows(path: Path) -> Iterator[dict[str, Any]]:
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, default=str) + "\n", encoding="utf-8")
