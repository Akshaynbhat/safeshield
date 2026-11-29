"""Keeps the online server's SQLite database across restarts, by saving it to a private Hugging Face dataset.

Render's free plan wipes the disk whenever the service restarts or sleeps. With DB_SYNC_REPO and DB_SYNC_TOKEN set
(Render secrets), this:
  restore  downloads the last saved database before the API starts, if the server has none yet;
  watch    saves a consistent snapshot (SQLite's backup API) whenever the database changed, every DB_SYNC_SECONDS
           (15 by default), and once more when the service is stopped.

The repository is created private if it doesn't exist. Changes made in the last few seconds before a hard stop can
be lost. Without the two settings, both commands do nothing.
"""

from __future__ import annotations

import os
import signal
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

FILE = "cases.db"


def _settings() -> tuple[str, str, Path] | None:
    repo, token = os.getenv("DB_SYNC_REPO", "").strip(), os.getenv("DB_SYNC_TOKEN", "").strip()
    if not repo or not token:
        return None
    return repo, token, Path(os.getenv("CASE_STORE_PATH", "cases.db"))


def restore() -> None:
    settings = _settings()
    if settings is None:
        print("db_sync: DB_SYNC_REPO/DB_SYNC_TOKEN not set; the database is not kept across restarts.")
        return
    repo, token, path = settings
    from huggingface_hub import HfApi, hf_hub_download
    from huggingface_hub.utils import EntryNotFoundError, RepositoryNotFoundError

    api = HfApi(token=token)
    api.create_repo(repo, repo_type="dataset", private=True, exist_ok=True)
    if path.exists() and path.stat().st_size > 0:
        print(f"db_sync: {path} already exists; keeping it.")
        return
    try:
        saved = hf_hub_download(repo, FILE, repo_type="dataset", token=token, force_download=True)
    except (EntryNotFoundError, RepositoryNotFoundError):
        print("db_sync: nothing saved yet; starting with a new database.")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    source = sqlite3.connect(f"file:{saved}?mode=ro", uri=True)
    target = sqlite3.connect(path)
    source.backup(target)
    target.close()
    source.close()
    print(f"db_sync: restored the saved database into {path}.")


def _fingerprint(path: Path) -> tuple[float, int] | None:
    parts = [p for p in (path, Path(f"{path}-wal")) if p.exists()]
    if not parts:
        return None
    return max(p.stat().st_mtime for p in parts), sum(p.stat().st_size for p in parts)


def _save(repo: str, token: str, path: Path) -> None:
    from huggingface_hub import HfApi

    with tempfile.TemporaryDirectory() as folder:
        snapshot = Path(folder) / FILE
        source = sqlite3.connect(path)
        target = sqlite3.connect(snapshot)
        source.backup(target)
        target.close()
        source.close()
        HfApi(token=token).upload_file(path_or_fileobj=str(snapshot), path_in_repo=FILE, repo_id=repo,
                                       repo_type="dataset", commit_message="SafeShield database snapshot")


def watch() -> None:
    settings = _settings()
    if settings is None:
        return
    repo, token, path = settings
    every = max(5, int(os.getenv("DB_SYNC_SECONDS", "15")))
    last = _fingerprint(path)
    stopping = False

    def stop(*_: object) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while True:
        for _ in range(every):
            if stopping:
                break
            time.sleep(1)
        now = _fingerprint(path)
        if now is not None and now != last:
            try:
                _save(repo, token, path)
                last = now
            except Exception as problem:  # a failed save is retried next round; the API keeps running
                print(f"db_sync: save failed, will retry: {type(problem).__name__}: {problem}", flush=True)
        if stopping:
            return


if __name__ == "__main__":
    {"restore": restore, "watch": watch}[sys.argv[1]]()
