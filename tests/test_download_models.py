"""src/download_models.py without the network: good files are kept, bad downloads are never left behind."""

from __future__ import annotations

import hashlib
import io
import json

from src import download_models


def folder_with(tmp_path, content: bytes):
    folder = tmp_path / "url_detection" / "url-charlr-2026.11.28"
    folder.mkdir(parents=True)
    (folder / "metadata.json").write_text(json.dumps({"weights_sha256": hashlib.sha256(content).hexdigest()}), encoding="utf-8")
    return folder


def only_url(monkeypatch):
    monkeypatch.setattr(download_models, "RELEASED", {"url_detection/url-charlr-2026.11.28": ("url-charlr-2026.11.28", {"model.npz": "weights_sha256"})})


def serve(monkeypatch, body: bytes):
    calls = []

    def urlopen(request, timeout=0):
        calls.append(request.full_url)
        return io.BytesIO(body)

    monkeypatch.setattr(download_models.urllib.request, "urlopen", urlopen)
    return calls


def test_a_matching_download_is_kept(tmp_path, monkeypatch):
    only_url(monkeypatch)
    folder = folder_with(tmp_path, b"weights")
    calls = serve(monkeypatch, b"weights")
    assert download_models.main(["--models-dir", str(tmp_path)]) == 0
    assert (folder / "model.npz").read_bytes() == b"weights"
    assert calls == ["https://github.com/bhuvanbapat/SafeShield/releases/download/url-charlr-2026.11.28/model.npz"]


def test_a_bad_download_is_refused_and_removed(tmp_path, monkeypatch):
    only_url(monkeypatch)
    folder = folder_with(tmp_path, b"weights")
    serve(monkeypatch, b"tampered")
    assert download_models.main(["--models-dir", str(tmp_path)]) == 1
    assert not (folder / "model.npz").exists()
    assert not list(folder.glob("*.part"))


def test_a_good_file_already_present_is_not_downloaded_again(tmp_path, monkeypatch):
    only_url(monkeypatch)
    folder = folder_with(tmp_path, b"weights")
    (folder / "model.npz").write_bytes(b"weights")
    calls = serve(monkeypatch, b"weights")
    assert download_models.main(["--models-dir", str(tmp_path)]) == 0 and calls == []


def test_listing_downloads_nothing(tmp_path, monkeypatch):
    only_url(monkeypatch)
    folder_with(tmp_path, b"weights")
    calls = serve(monkeypatch, b"weights")
    assert download_models.main(["--models-dir", str(tmp_path), "--list"]) == 0 and calls == []
