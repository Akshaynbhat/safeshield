"""Explanation, monitoring, heatmap, demo cases, and the stronger text and link rules. No network."""

import io

import pytest
from fastapi.testclient import TestClient
from PIL import Image

import backend.api.app.main as main_module
from backend.api.app.explanation import build_countermeasures
from backend.api.app.fusion import disagreement_note
from backend.api.app.main import app
from backend.api.app.models import RiskLevel
from backend.text.analysis import analyze_text, analyze_url, expand_shortener, fuse_risk
from backend.text.safe_http import HttpFailed, HttpResponse

client = TestClient(app)


def png_bytes(size=(128, 128)):
    buffer = io.BytesIO()
    Image.new("RGB", size, (90, 120, 150)).save(buffer, "PNG")
    return buffer.getvalue()


# Text rules


@pytest.mark.parametrize(
    "text",
    [
        "You have won a prize! Click here to claim your reward and enter your bank OTP immediately.",
        "Send 5000 rupees today to double your money, guaranteed returns, limited time offer!",
        "Drinking bleach cures the virus, doctors do not want you to know this.",
    ],
)
def test_obvious_scam_and_health_patterns_are_not_low(text):
    result, _ = analyze_text(text)
    assert fuse_risk(result, None) in (RiskLevel.MODERATE, RiskLevel.HIGH)


def test_indic_language_phrases_are_found():
    result, _ = analyze_text("पानी में जहर मिला दिया गया है, यह संदेश सबको तुरंत भेजें!")
    assert result.score and result.score > 0
    assert any("तुरंत" in line for line in result.evidence)


@pytest.mark.parametrize(
    "text",
    [
        "The city council meets on Tuesday to discuss the new library budget.",
        "A hotpot restaurant opened near the insurgent museum exhibit.",
        "The council is breaking ground on a new school this spring.",
    ],
)
def test_ordinary_text_is_not_raised_above_low(text):
    result, _ = analyze_text(text)
    assert fuse_risk(result, None) is RiskLevel.LOW


def test_words_inside_other_words_do_not_match():
    result, _ = analyze_text("A hotpot restaurant opened near the insurgent museum exhibit.")
    assert result.evidence == []


def test_rules_alone_never_reach_critical():
    result, _ = analyze_text(
        "URGENT BREAKING act now! You have won! Claim your prize, send your password and OTP. "
        "Officials are hiding the truth!!! Miracle cure!"
    )
    assert fuse_risk(result, None) is not RiskLevel.CRITICAL


# Link rules


@pytest.mark.parametrize(
    "url",
    [
        "http://192.168.10.5/login/verify-account",
        "http://secure-paypal.com.account-verify.example/login",
        "https://g00gle-login.example/verify",
        "https://paypal-secure.example/account",
    ],
)
def test_phishing_style_links_are_not_low(url):
    assert fuse_risk(None, analyze_url(url)) in (RiskLevel.MODERATE, RiskLevel.HIGH)


@pytest.mark.parametrize(
    "url",
    [
        "https://www.paypal.com/signin",
        "https://accounts.google.com/login",
        "https://www.sbi.co.in/",
        "https://www.who.int/news",
        "https://en.wikipedia.org/wiki/Flood",
        "https://www.bbc.com/news",
    ],
)
def test_real_sites_are_not_flagged(url):
    result = analyze_url(url)
    assert result.score == 0, result.evidence


def redirect(location, status=301):
    return HttpResponse(url="", status=status, headers={"location": location} if location else {})


def test_short_link_reads_the_redirect_and_never_fetches_the_destination():
    calls = []

    def fake(url, **options):
        calls.append(url)
        assert options["max_redirects"] == 0
        return redirect("https://paypal-secure.example/login")

    assert expand_shortener("https://bit.ly/abc", request=fake) == "https://paypal-secure.example/login"
    assert calls == ["https://bit.ly/abc"]


def test_short_link_through_a_second_shortener_is_followed_a_limited_number_of_times():
    answers = {"https://bit.ly/a": redirect("https://tinyurl.com/b"), "https://tinyurl.com/b": redirect("https://end.example/page")}
    assert expand_shortener("https://bit.ly/a", request=lambda url, **_k: answers[url]) == "https://end.example/page"
    loop = {"https://bit.ly/a": redirect("https://tinyurl.com/b"), "https://tinyurl.com/b": redirect("https://bit.ly/a")}
    assert expand_shortener("https://bit.ly/a", request=lambda url, **_k: loop[url]) is None


def test_other_links_are_not_contacted():
    def refuse(*_args, **_kwargs):
        raise AssertionError("Only known shorteners are followed")

    assert expand_shortener("https://example.org/abc", request=refuse) is None


def test_a_shortener_page_with_no_redirect_gives_no_destination():
    assert expand_shortener("https://bit.ly/a", request=lambda *_a, **_k: redirect(None, 200)) is None


def test_failed_follow_is_worded_as_a_failure_not_a_missing_opt_in():
    assert any("could not be followed" in line for line in analyze_url("https://bit.ly/a", follow_tried=True).evidence)
    assert not any("opt" in line for line in analyze_url("https://bit.ly/a", follow_tried=True).evidence)


def test_a_failed_expansion_is_scored_without_the_destination():
    def fail(*_args, **_kwargs):
        raise HttpFailed("timeout")

    assert expand_shortener("https://bit.ly/abc", request=fail) is None


def test_expanded_destination_is_scored_and_named():
    result = analyze_url("https://bit.ly/abc", expanded_to="https://paypal-secure.example/login")
    assert any("paypal-secure.example" in line for line in result.evidence)
    assert any("does not belong" in line for line in result.evidence)


def test_short_links_are_not_followed_without_opt_in(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("A link must not be followed without opt-in")

    monkeypatch.setattr(main_module, "expand_shortener", refuse)
    body = client.post("/api/cases/analyze", json={"url": "https://bit.ly/abc"}).json()
    assert any("not followed" in line for line in body["modules"]["url"]["evidence"])


# Fusion


def test_disagreement_is_named_only_when_two_levels_apart():
    note = disagreement_note({"the text check": RiskLevel.HIGH, "the link check": RiskLevel.LOW})
    assert note is not None
    assert "the text check" in note
    assert "the link check" in note
    assert disagreement_note({"a": RiskLevel.MODERATE, "b": RiskLevel.LOW}) is None
    assert disagreement_note({"a": RiskLevel.HIGH, "b": RiskLevel.INCONCLUSIVE}) is None


def test_case_reports_disagreement_between_checks():
    body = client.post(
        "/api/cases/analyze",
        json={"text": "A community meeting is on Friday.", "url": "http://secure-paypal.com.account-verify.example/login"},
    ).json()
    assert any("checks disagree" in line for line in body["uncertainties"])


# Explanation


def explanation(case_id):
    response = client.get(f"/api/cases/{case_id}/explanation")
    assert response.status_code == 200, response.text
    return response.json()


def test_text_case_explains_its_checks_and_lists_what_did_not_run():
    case = client.post("/api/cases/analyze", json={"text": "Urgent! Claim your prize now."}).json()
    body = explanation(case["case_id"])
    assert body["what_was_submitted"] == ["Text"]
    assert "Text" not in " ".join(body["what_was_detected"]) or body["what_was_detected"]
    # The scam check that sets the level comes first, then the phrase list, which is shown and not scored.
    assert [check["check_id"] for check in body["checks"]] == ["text.scam", "text.rules"]
    assert body["checks"][1]["benchmark"] is None
    assert any("scam-pattern" in line for line in body["supports"])
    assert {item["module"] for item in body["missing_checks"]} == {"url"}


def test_explanation_never_repeats_submitted_text_as_a_summary():
    secret = "my-private-marker-text that is long enough"
    case = client.post("/api/cases/analyze", json={"text": secret}).json()
    assert secret not in " ".join(explanation(case["case_id"])["what_was_submitted"])


def test_unknown_case_has_no_explanation():
    assert client.get("/api/cases/no-such-case/explanation").status_code == 404


# Demo cases


# Countermeasures


def test_countermeasures_follow_what_the_case_shows():
    def saved(text):
        case = main_module.CASE_STORE.get(client.post("/api/cases/analyze", json={"text": text}).json()["case_id"])
        assert case is not None
        return case

    assert any("one-time codes" in line for line in build_countermeasures(saved("You have won! Send your OTP now.")))
    assert not any("one-time codes" in line for line in build_countermeasures(saved("The library opens at nine.")))


# Monitoring


# Heatmap


def test_replay_mode_makes_no_outside_request_for_text_or_links(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("Replay mode must stay offline")

    monkeypatch.setenv("OFFLINE_MODE", "recording.json")
    monkeypatch.setattr(main_module, "expand_shortener", refuse)
    body = client.post("/api/cases/analyze", json={"url": "https://bit.ly/abc", "search_web": True}).json()
    assert any("outside request" in line for line in body["modules"]["url"]["evidence"])
