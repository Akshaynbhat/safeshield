"""src/download_models.py without the network: good files are kept, bad downloads are never left behind, and missing
large models are installed (or reported) one by one."""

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


def only_url(monkeypatch, large=()):
    monkeypatch.setattr(download_models, "SHIPPED", {"url_detection/url-charlr-2026.11.28": ("url-charlr-2026.11.28", {"model.npz": "weights_sha256"})})
    monkeypatch.setattr(download_models, "MODEL_PACKAGES", ())
    monkeypatch.setattr(download_models, "large_models", lambda message_zip=None: list(large))


def serve(monkeypatch, body: bytes):
    calls = []

    def urlopen(request, timeout=0):
        calls.append(request.full_url)
        return io.BytesIO(body)

    monkeypatch.setattr(download_models.urllib.request, "urlopen", urlopen)
    return calls


def test_a_shipped_file_that_went_missing_is_fetched_and_checked(tmp_path, monkeypatch):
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


def test_a_file_shipped_with_the_repository_is_not_downloaded_again(tmp_path, monkeypatch):
    only_url(monkeypatch)
    folder = folder_with(tmp_path, b"weights")
    (folder / "model.npz").write_bytes(b"weights")
    calls = serve(monkeypatch, b"weights")
    assert download_models.main(["--models-dir", str(tmp_path)]) == 0 and calls == []


def test_listing_downloads_nothing(tmp_path, monkeypatch):
    only_url(monkeypatch)
    folder_with(tmp_path, b"weights")
    calls = serve(monkeypatch, b"weights")
    assert download_models.main(["--models-dir", str(tmp_path), "--list"]) == 1 and calls == []  # the shipped file is reported missing


def test_missing_large_models_are_installed_and_a_failure_is_reported(tmp_path, monkeypatch):
    present = {"ner": False, "message": False}

    def install_ner():
        present["ner"] = True

    def install_message():
        raise RuntimeError("release has no zip yet")

    only_url(monkeypatch, large=[("Message model", "463 MB", lambda: present["message"], install_message),
                                 ("NER", "414 MB", lambda: present["ner"], install_ner)])
    folder = folder_with(tmp_path, b"weights")
    (folder / "model.npz").write_bytes(b"weights")
    said: list[str] = []
    assert download_models.ensure(models_dir=tmp_path, say=said.append) == 1
    assert present["ner"] and any(line.startswith("ready    NER") for line in said)
    assert any("FAILED   Message model, 463 MB: release has no zip yet" in line for line in said)


def test_without_the_model_packages_large_models_are_reported_not_attempted(tmp_path, monkeypatch):
    only_url(monkeypatch, large=[("NER", "414 MB", lambda: False, lambda: 1 / 0)])
    monkeypatch.setattr(download_models, "MODEL_PACKAGES", ("a_package_that_is_not_installed",))
    folder = folder_with(tmp_path, b"weights")
    (folder / "model.npz").write_bytes(b"weights")
    said: list[str] = []
    assert download_models.ensure(models_dir=tmp_path, say=said.append) == 1
    assert any("tools/setup.py" in line for line in said)


def asked_about(monkeypatch, tmp_path, answer: bool):
    installed: list[str] = []
    questions: list[str] = []
    only_url(monkeypatch, large=[("NER", "414 MB", lambda: "NER" in installed, lambda: installed.append("NER"))])
    folder = folder_with(tmp_path, b"weights")
    (folder / "model.npz").write_bytes(b"weights")
    said: list[str] = []

    def confirm(question: str) -> bool:
        questions.append(question)
        return answer

    missing = download_models.ensure(models_dir=tmp_path, say=said.append, confirm=confirm)
    return missing, installed, questions, said


def test_a_missing_model_is_listed_and_installed_only_after_a_yes(tmp_path, monkeypatch):
    missing, installed, questions, said = asked_about(monkeypatch, tmp_path, True)
    assert missing == 0 and installed == ["NER"] and len(questions) == 1
    assert said[0] == "missing  NER, 414 MB"


def test_a_no_installs_nothing_and_says_it_will_ask_again(tmp_path, monkeypatch):
    missing, installed, questions, said = asked_about(monkeypatch, tmp_path, False)
    assert missing == 1 and installed == [] and len(questions) == 1
    assert any("asked again" in line for line in said)


def test_nothing_missing_asks_nothing(tmp_path, monkeypatch):
    only_url(monkeypatch)
    folder = folder_with(tmp_path, b"weights")
    (folder / "model.npz").write_bytes(b"weights")
    assert download_models.ensure(models_dir=tmp_path, say=lambda line: None, confirm=lambda question: 1 / 0) == 0


def test_with_nobody_at_the_keyboard_the_answer_is_no(monkeypatch):
    class Closed(io.StringIO):
        def isatty(self):
            return False

    monkeypatch.setattr(download_models.sys, "stdin", Closed(""))
    assert download_models.ask_yes_no("Install?") is False
