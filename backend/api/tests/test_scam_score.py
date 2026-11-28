"""The fused scam score: its factors, its fallbacks, and what a missing model is allowed to say."""

import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from backend.api.app.main import app
from backend.text import scam_classifier
from backend.text import scam_score as score_module
from backend.text.message_evidence import evidence, known_link
from backend.text.scam_model import PhishingOutcome, PhishingRunner
from backend.text.scam_score import POINTS, fits, scam_score
from backend.text.scams import NONE_FOUND, WARNING_SIGNS, find_signs

client = TestClient(app)


class Runner:
    def __init__(self, score):
        self.score = score

    def run(self, text):
        return PhishingOutcome("complete", score=self.score)


def analyze(text):
    return client.post("/api/cases/analyze", json={"text": text}).json()


def test_both_models_have_their_own_fit():
    assert set(fits()) >= {"finetuned", "base"}
    for fit in fits().values():
        # Links and phones are masked in reported scams and whole in adverts, so facts about them took no part in the fit.
        assert set(fit["weights"]) == {"model", "strong_rule"} and fit["weights"]["strong_rule"] > 0
    assert all(fits()[kind]["weights"]["model"] > 0 for kind in ("finetuned", "base"))


@pytest.mark.parametrize("kind", ["finetuned", "base"])
def test_score_rises_with_the_model_and_with_warning_evidence(kind):
    plain = "See you at the station at seven."
    values = [scam_score(plain, NONE_FOUND, raw, kind).value for raw in (0.01, 0.5, 0.99)]
    assert values == sorted(values)
    link = scam_score("Pay now at http://quick-bill-pay.top/x", NONE_FOUND, 0.5, kind).value
    assert link == scam_score("Pay now at the counter.", NONE_FOUND, 0.5, kind).value, "a link is judged by the link checks"
    asked = scam_score("Send your OTP to us now.", WARNING_SIGNS, 0.5, kind).value
    assert asked > link


def test_a_rule_no_longer_forces_high_when_everything_else_disagrees():
    text = "Dear customer, your SBI KYC is incomplete. Visit your home branch with ID proof so your account is not blocked."
    result = scam_score(text, find_signs(text).assessment, 0.02, "finetuned")
    assert result.value < 0.3
    assert [item.name for item in result.factors] == ["model"]


def test_factors_are_returned_strongest_first_and_explain_the_score():
    text = "Your SBI account will be blocked today. Update KYC at http://sbi-kyc-verify.top/login and share the OTP."
    result = scam_score(text, WARNING_SIGNS, 0.99, "finetuned")
    effects = [abs(item.effect) for item in result.factors]
    assert effects == sorted(effects, reverse=True)
    assert {"model", "strong_rule"} == {item.name for item in result.factors}
    assert result.value > 0.8


def test_without_a_model_the_points_are_used_and_labelled(monkeypatch):
    assert scam_score("Share your OTP", WARNING_SIGNS, None).basis == POINTS
    scam = analyze("Reply with the OTP we just sent you.")["scam_analysis"]
    assert scam["score_basis"] == POINTS
    assert "Not calibrated" in scam["score_meaning"]


def test_a_missing_model_can_never_read_low():
    body = analyze("The library opens at nine on weekdays.")
    assert body["scam_analysis"]["model_status"] == "unavailable"
    assert body["overall_risk"] == "inconclusive"
    assert "Scam message checks" in body["unified_risk"]["reason"]


def test_a_missing_fit_is_not_replaced_by_another_models_fit(monkeypatch):
    monkeypatch.setattr(score_module, "fits", lambda: {"finetuned": fits()["finetuned"]})
    assert scam_score("Hello there", NONE_FOUND, 0.9, "base").basis == POINTS


def test_the_api_says_what_the_score_means_and_what_moved_it(monkeypatch):
    monkeypatch.setattr(scam_classifier, "_default_runner", Runner(0.98))
    body = analyze("Your parcel is held. Pay Rs 25 at http://india-post-track.top/pay today.")
    scam = body["scam_analysis"]
    assert scam["score_basis"] == "base"
    assert "isn't the chance" in scam["score_meaning"]
    part = next(item for item in body["unified_risk"]["components"] if item["name"] == "scam")
    # The public model without a strong warning sign counts as Moderate at most.
    backed = any(item["name"] == "strong_rule" for item in scam["factors"])
    assert part["score"] == pytest.approx(scam["scam_score"] if backed else min(scam["scam_score"], 0.55), abs=1e-4)
    assert any("isn't on this machine" in line and "public model" in line for line in scam["limitations"])
    assert any(line.startswith("Raises the score") for line in part["evidence"])


@pytest.mark.parametrize(
    ("url", "known"),
    [
        ("https://www.hdfcbank.com/x", True), ("https://uidai.gov.in/en", True), ("https://docs.google.com/forms/d/e/1/viewform", False),
        ("https://bit.ly/3x", False), ("https://sbi-kyc.xyz/a", False), ("https://hdfc-login.weebly.com/", False),
    ],
)
def test_a_platform_page_is_never_a_known_organisations_link(url, known):
    assert known_link(url) is known


def test_mixed_links_count_as_unknown():
    found = evidence("Official: https://www.hdfcbank.com or verify at http://hdfc-kyc-update.top/a")
    assert found.unknown_link and not found.only_known_links


def test_weights_that_are_not_the_measured_ones_are_refused(monkeypatch, tmp_path):
    (tmp_path / "model.safetensors").write_bytes(b"something else")
    monkeypatch.setattr(scam_classifier, "FINETUNED_DIR", tmp_path)
    scam_classifier.active_model.cache_clear()
    scam_classifier.fallback_reason.cache_clear()
    try:
        assert scam_classifier.active_model() == ("base", None)
        assert "isn't the measured one" in (scam_classifier.fallback_reason() or "")
    finally:
        scam_classifier.active_model.cache_clear()
        scam_classifier.fallback_reason.cache_clear()


@pytest.fixture
def small_model(monkeypatch, tmp_path):
    """A folder that stands for the measured model, and a results file that describes it."""
    import json

    from backend.text.train_scam_classifier import described

    folder = tmp_path / "model"
    folder.mkdir()
    (folder / "model.safetensors").write_bytes(b"weights" * 100)
    (folder / "tokenizer.json").write_text("{}")
    results = tmp_path / "results.json"
    results.write_text(json.dumps({"retained": True, "files": described(folder)}))
    monkeypatch.setattr(scam_classifier, "FINETUNE_RESULTS", results)
    return folder


def test_a_model_moves_between_machines_whole(small_model, tmp_path):
    from backend.text import model_bundle

    model_bundle.pack(tmp_path / "m.zip", small_model)
    target = tmp_path / "other" / "scam"
    assert model_bundle.install(tmp_path / "m.zip", target) == target
    assert model_bundle.problems(target) == []
    assert model_bundle.install(tmp_path / "m.zip", target) == target


def test_a_changed_tokenizer_is_refused_and_named(small_model, tmp_path):
    from backend.text import model_bundle

    model_bundle.pack(tmp_path / "m.zip", small_model)
    (small_model / "tokenizer.json").write_text("[]")
    assert model_bundle.problems(small_model) == ["tokenizer.json isn't the measured file: its SHA-256 differs."]
    with pytest.raises(model_bundle.BundleError, match="can't be packed"):
        model_bundle.pack(tmp_path / "n.zip", small_model)
    # Installing over it keeps what was there.
    model_bundle.install(tmp_path / "m.zip", small_model)
    assert model_bundle.problems(small_model) == []
    assert [path.name for path in tmp_path.iterdir() if path.name.startswith("model-old-")]


@pytest.mark.parametrize("bad", ["not a zip", "missing file", "wrong bytes", "outside path"])
def test_a_bad_bundle_changes_nothing(small_model, tmp_path, bad):
    import zipfile

    from backend.text import model_bundle

    source, target = tmp_path / "m.zip", tmp_path / "target"
    if bad == "not a zip":
        source.write_bytes(b"hello")
    else:
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("model.safetensors", b"weightz" * 100 if bad == "wrong bytes" else b"weights" * 100)
            archive.writestr("../tokenizer.json" if bad == "outside path" else "config.json" if bad == "missing file" else "tokenizer.json", "{}")
    with pytest.raises(model_bundle.BundleError):
        model_bundle.install(source, target)
    assert not target.exists()
    assert not (tmp_path.parent / "tokenizer.json").exists()
    assert not [path for path in tmp_path.iterdir() if "-new-" in path.name]


def test_a_second_check_waits_for_the_model_instead_of_losing_it():
    class Slow:
        def is_ready(self):
            return None

        def predict(self, texts):
            time.sleep(0.2)
            return [0.5]

    runner = PhishingRunner(Slow(), timeout_seconds=5)
    with ThreadPoolExecutor(4) as pool:
        assert [item.status for item in pool.map(runner.run, ["a", "b", "c", "d"])] == ["complete"] * 4


def test_a_stuck_model_is_reported_rather_than_waited_for_forever():
    release = threading.Event()

    class Stuck:
        def is_ready(self):
            return None

        def predict(self, texts):
            release.wait(5)
            return [0.5]

    runner = PhishingRunner(Stuck(), timeout_seconds=0.2)
    try:
        assert runner.run("a").status == "unavailable"
        assert "busy" in (runner.run("b").reason or "")
    finally:
        release.set()


@pytest.mark.parametrize(("basis", "strong", "expected"), [("finetuned", False, 0.75), ("finetuned", True, 0.97), ("base", False, 0.55), ("base", True, 0.97)])
def test_wording_alone_is_capped_and_the_public_model_lower(basis, strong, expected):
    """An advert has links and phone numbers too, so only a strong warning sign backs the wording to Critical.

    The message holds an amount: since 26 November 2026 wording with nothing to act on stays Moderate (test_stress_fixes.py).
    """
    from backend.api.app.models import ScamFactor
    from backend.api.app.risk import _scam, load_weights
    from backend.api.app.scam_records import build_scam_analysis

    factors = [ScamFactor(name="phone", label="x", effect=0.6), ScamFactor(name="unknown_link", label="x", effect=0.4)]
    factors += [ScamFactor(name="strong_rule", label="x", effect=1.4)] if strong else []
    analysis = build_scam_analysis("Please pay the pending bill of Rs 500 at the office today.").model_copy(update={"score_basis": basis, "scam_score": 0.97, "factors": factors})
    assert _scam(analysis, load_weights()).score == pytest.approx(expected)


@pytest.mark.parametrize(("score", "strong", "expected"), [(0.75, False, 0.59), (0.95, False, 0.75), (0.1, True, 0.3), (0.75, True, 0.75), (0.1, False, 0.1)])
def test_wording_alone_reads_high_only_above_the_measured_line(score, strong, expected):
    """Between 0.6 and the line, too many genuine messages score the same. A strong warning sign never reads Low."""
    from backend.api.app.models import ScamFactor
    from backend.api.app.risk import _scam, load_weights
    from backend.api.app.scam_records import build_scam_analysis
    from backend.text.scam_score import wording_high_line

    assert 0.75 < wording_high_line("finetuned") < 0.95
    factors = [ScamFactor(name="strong_rule", label="x", effect=2.3)] if strong else []
    analysis = build_scam_analysis("Please pay the pending bill of Rs 500 at the office today.").model_copy(update={"score_basis": "finetuned", "scam_score": score, "factors": factors})
    part = _scam(analysis, load_weights())
    assert part.score == pytest.approx(expected)
    assert (score == expected) or "counts as" in part.note


# What the wording can and can't be blamed for


class Reader:
    """Stands for the model: a scam scores high alone, and 0.02 once ordinary text is read with it in one piece."""

    def is_ready(self):
        return None

    def predict(self, texts):
        return [0.97 if "blocked" in text and len(text.split()) < 60 else 0.02 for text in texts]


SCAM = "Dear customer your account will be blocked today. Update your PAN to continue."
PADDING = " ".join(f"We talked about item {number} of the plan for the garden and the gate." for number in range(12))


def test_a_long_message_is_read_in_windows_so_padding_cant_hide_a_scam():
    from backend.text.scam_classifier import LONG, WINDOW, windows

    count = lambda text: len(text.split())
    assert windows(SCAM, count) == [SCAM]
    for text in (f"{PADDING} {SCAM}", f"{SCAM} {PADDING}", f"{PADDING} {SCAM} {PADDING}"):
        assert count(text) > LONG
        found = windows(text, count)
        assert found[0] == text and all(count(part) <= WINDOW for part in found[1:])
        assert any("will be blocked today. Update your PAN" in part for part in found[1:]), "no window cuts a short scam in two"
        # Nothing is left unread.
        assert all(word in " ".join(found[1:]) for word in text.split())


def test_one_endless_sentence_is_still_read_whole():
    from backend.text.scam_classifier import windows

    words = [f"word{number}" for number in range(500)]
    found = windows(" ".join(words), lambda text: len(text.split()))
    assert set(" ".join(found[1:]).split()) == set(words)


def test_the_wording_is_explained_by_what_each_sentence_scores_alone(monkeypatch):
    monkeypatch.setattr(scam_classifier, "_default_runner", PhishingRunner(Reader(), 5))
    text = f"{SCAM} Thanks for reading all of this today."
    found = analyze(text)["scam_analysis"]["influences"]
    assert [(item["quote"], item["alone"]) for item in found] == [("Dear customer your account will be blocked today.", 0.97)]
    assert analyze("The library opens at nine on weekdays. It shuts at five.")["scam_analysis"]["influences"] == []


@pytest.mark.parametrize("text", ["Power went down, wifi disconnected, back in ten minutes", "hello how are you", "Hi team, I am having an issue with the laptop again"])
def test_a_message_with_nothing_a_scam_could_use_isnt_an_alarm(monkeypatch, text):
    monkeypatch.setattr(scam_classifier, "_default_runner", Runner(0.97))
    monkeypatch.setattr(scam_classifier, "active_model", lambda: ("finetuned", None))
    body = analyze(text)
    assert body["scam_analysis"]["nothing_asked"] is True
    part = next(item for item in body["unified_risk"]["components"] if item["name"] == "scam")
    assert part["score"] < 0.3 and "isn't counted" in part["note"]


@pytest.mark.parametrize(
    "text",
    [
        "Your power will be cut tonight, call the officer on 9876543210", "Send me the code you got", "Hi mum, this is my new number",
        "Click here", "You have a pending payment", "Visit hdfc-kyc.xyz", "आपका खाता बंद हो जाएगा", "Plеase respоnd now to keep it open", "Pay me on x@okaxis",
    ],
)
def test_anything_a_scam_could_use_keeps_the_wording_counted(text):
    from backend.text.message_evidence import nothing_asked

    assert nothing_asked(text) is False


def test_a_bare_link_is_judged_by_the_link_checks_only(monkeypatch):
    monkeypatch.setattr(scam_classifier, "_default_runner", Runner(0.77))
    body = analyze("https://example.com")
    part = next(item for item in body["unified_risk"]["components"] if item["name"] == "scam")
    assert body["overall_risk"] == "low" and part["counted"] is False


@pytest.mark.parametrize("text", ["hi", "?", "123456", "12 34 56 78 90", "नमस्ते"])
def test_too_few_words_is_inconclusive(monkeypatch, text):
    monkeypatch.setattr(scam_classifier, "_default_runner", Runner(0.83))
    assert analyze(text)["overall_risk"] == "inconclusive"


def test_a_window_says_moderate_and_no_more():
    from backend.text.scam_classifier import WINDOW_CAP, combined
    from backend.text.scam_score import wording_high_line

    assert combined([0.02, 0.97, 0.1]) == WINDOW_CAP and combined([0.97, 0.02]) == 0.97 and combined([0.3]) == 0.3
    assert 0.3 <= scam_score("x", NONE_FOUND, WINDOW_CAP, "finetuned").value < wording_high_line("finetuned")


@pytest.mark.parametrize(
    "text",
    ["a." * 9_990, "a-" * 9_990, "x\n" * 9_990, "www." * 4_990, "खाता " * 3_900, "OTP " * 4_900, "account " * 2_400, "1 " * 9_990],
    # Short names: pytest puts the test's name in an environment variable, and Windows refuses one over 32,767 characters.
    ids=["dots", "dashes", "newlines", "www", "devanagari", "otp", "account", "digits"],
)
def test_no_message_of_the_allowed_length_ties_the_server_up(text):
    """Line breaks once took the rules eight minutes, and "a.a.a" took the masking 25 seconds."""
    from backend.text.message import extract_urls
    from backend.text.message_evidence import evidence, nothing_asked, too_little

    started = time.perf_counter()
    for check in (find_signs, scam_classifier.mask, evidence, nothing_asked, too_little, extract_urls):
        check(text)
    assert time.perf_counter() - started < 10


def test_two_weak_signs_are_named_as_such():
    # message_evidence counts two weak signs as a strong one, and until 26 November 2026 the label said only "a strong sign".
    text = "Work from home and earn Rs 5000 daily. No experience needed, no interview. Message us on Telegram."
    signs = find_signs(text)
    assert signs.signs and all(item.strength == "weak" for item in signs.signs)
    factor = next(item for item in scam_score(text, signs.assessment, 0.4, "finetuned").factors if item.name == "strong_rule")
    assert "two weaker ones" in factor.label
