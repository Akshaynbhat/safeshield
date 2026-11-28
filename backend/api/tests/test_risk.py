"""Unified risk through the API and directly."""

import pytest
from fastapi.testclient import TestClient

from backend.api.app.main import app
from backend.api.app.models import ModuleResult, ModuleStatus, RiskLevel
from backend.api.app.risk import build_unified_risk, load_weights
from backend.text import scam_classifier
from backend.text.scam_model import PhishingOutcome

client = TestClient(app)
SCAM = "Pay a registration fee of Rs 500 to get this work from home job. Send your OTP now to claim your prize."


def build(**given):
    return build_unified_risk(
        **{"text": None, "url": None, "claims": None, "claim_analysis": None, "scam_analysis": None, "link_analysis": None, **given}
    )


def media(score):
    return ModuleResult(status=ModuleStatus.COMPLETE, score=score, evidence=["e"])


def components(body):
    return {item["name"]: item for item in body["unified_risk"]["components"]}


def test_nothing_measured_is_inconclusive_with_no_trust_score():
    risk = build()
    assert risk.level is RiskLevel.INCONCLUSIVE and risk.trust_score is None and risk.score is None


def test_lookalike_link_is_scored_and_trust_stays_capped():
    body = client.post("/api/cases/analyze", json={"url": "https://paypa1.com/a"}).json()
    assert body["overall_risk"] == "high" == body["unified_risk"]["level"]
    # Tests run without the URL model, and url_real_eval.json measures that model, so no results file is named.
    assert components(body)["link"]["counted"] and components(body)["link"]["results_file"] is None
    assert body["unified_risk"]["trust_score"] <= 25


def test_two_measured_signals_reach_critical():
    body = client.post("/api/cases/analyze", json={"text": SCAM, "url": "https://paypa1.com/a"}).json()
    assert body["overall_risk"] == "critical"


class _QuietModel:
    def run(self, text):
        return PhishingOutcome("complete", score=0.01)


def test_clean_text_and_link_read_low_and_never_above_fifty(monkeypatch):
    monkeypatch.setattr(scam_classifier, "_default_runner", _QuietModel())
    body = client.post(
        "/api/cases/analyze", json={"text": "The library opens at nine on weekdays.", "url": "https://example.org/hours"}
    ).json()
    assert body["overall_risk"] == "low"
    assert body["unified_risk"]["trust_score"] == 50


def test_language_rule_alone_is_shown_not_scored_and_blocks_low():
    body = client.post("/api/cases/analyze", json={"text": "Officials are hiding the truth about this."}).json()
    language = components(body)["language"]
    assert language["evidence"] and not language["counted"] and "measured" in language["note"]
    assert body["overall_risk"] == "inconclusive"
    assert "Language rules" in body["summary"]


@pytest.mark.parametrize("name", ["claims", "inconsistency"])
def test_unmeasured_components_are_never_counted(name):
    body = client.post("/api/cases/analyze", json={"text": "The library opens at nine."}).json()
    assert components(body)[name]["counted"] is False


def test_weights_are_configurable_and_bad_values_are_ignored(monkeypatch):
    assert load_weights('{"scam": 0.5, "link": true, "other": 1}') == {"scam": 0.5, "link": 1.0}
    assert load_weights('{"scam": 7}')["scam"] == 1.0
    assert load_weights("not json")["link"] == 1.0
    monkeypatch.setenv("RISK_WEIGHTS", '{"link": 0}')
    body = client.post("/api/cases/analyze", json={"url": "https://paypa1.com/a"}).json()
    assert body["unified_risk"]["score"] == 0 and components(body)["link"]["weight"] == 0
    assert body["overall_risk"] == "inconclusive"
    assert "Link checks" in body["summary"]


def test_a_live_check_that_failed_cannot_read_as_low(monkeypatch):
    from backend.api.app import main

    real = main.investigate_link

    def crash(url, *, offline_reason=None, **_kw):
        if offline_reason is None:
            raise ValueError("broken")
        return real(url, offline_reason=offline_reason)

    monkeypatch.setattr(main, "investigate_link", crash)
    body = client.post("/api/cases/analyze", json={"url": "https://example.org/", "search_web": True}).json()
    assert body["overall_risk"] == "inconclusive"
    assert "Could not finish" in components(body)["link"]["note"]


def test_an_offline_check_by_choice_can_read_low():
    body = client.post("/api/cases/analyze", json={"url": "https://example.org/"}).json()
    assert body["overall_risk"] == "low" and not body["link_analysis"]["live_failed"]


@pytest.mark.parametrize(
    "url",
    ["https://free-gift-claim.top/", "http://192.0.2.7/login.php", "https://lucky-prize-winner.example/x", "https://xn--pypal-4ve.com/", "https://login-check.pages.dev/", "https://portail-mlcrosoft.fr/"],
)
def test_dangerous_links_outside_the_brand_list_are_not_scored_as_nothing(url):
    body = client.post("/api/cases/analyze", json={"url": url}).json()
    assert body["overall_risk"] in {"moderate", "high", "critical"}
    assert body["unified_risk"]["trust_score"] <= 40


@pytest.mark.parametrize("url", ["https://bit.ly/abc", "http://smsd.in/bc0H1TrpB", "https://kotk.in/KOTAKD/Eg9Cu0"])
def test_a_short_link_is_unknown_rather_than_risky_or_safe(url):
    """Short links are no commoner in reported scams than in genuine messages, and the address shows nothing else."""
    body = client.post("/api/cases/analyze", json={"url": url}).json()
    assert body["overall_risk"] == "inconclusive"
    assert "short link" in components(body)["link"]["note"]
    assert body["safety_recommendations"][0]["id"] == "link-unjudgeable"


def test_a_check_that_found_nothing_adds_nothing():
    from backend.api.app.risk import _combine

    assert _combine([0.2, 0.5]) == 0.5
    assert _combine([0.29, 0.29]) == 0.29
    assert _combine([]) == 0


def test_critical_needs_a_sure_check_or_two_that_say_high():
    from backend.api.app.risk import _combine

    assert _combine([0.75, 0.59]) == 0.79
    assert _combine([0.75, 0.6]) >= 0.8
    assert _combine([0.95, 0.0]) >= 0.8
    assert 0.6 <= _combine([0.4, 0.4]) < 0.8


@pytest.mark.parametrize("text", ["Sale ends in 3 Days.Click here to shop", "T&C apply on talktime.Click bit.ly/abc"])
def test_a_new_sentence_is_not_a_site(text):
    from backend.text.message import extract_urls

    assert not any("Click" in url for url in extract_urls(text))


@pytest.mark.parametrize("text", ["Update at hdfckyc.Click", "sbi-kyc.Top/login", "Visit Amazon.In now", "go to example.click now"])
def test_a_capital_ending_doesnt_hide_a_link(text):
    from backend.text.message import extract_urls

    assert len(extract_urls(text)) == 1


def test_a_login_page_without_https_isnt_flagged_for_that_alone():
    body = client.post("/api/cases/analyze", json={"url": "http://evarsity.example.ac.in/ApplicantLogin/"}).json()
    assert body["overall_risk"] == "low"


def test_a_link_on_a_threat_feed_is_critical(monkeypatch):
    from backend.api.app import main
    from backend.text.links import ThreatFeeds
    from backend.text.safe_http import HttpResponse

    feed = HttpResponse(url="", status=200, body=b"# comment\nhttp://bad.example/payload.exe\n")
    feeds = ThreatFeeds({"TestFeed": "https://feed.example/"})
    real = main.investigate_link
    monkeypatch.setattr(main, "DEFAULT_FEEDS", feeds)
    monkeypatch.setenv("LINK_THREAT_FEEDS", "on")
    monkeypatch.setattr(main, "investigate_link", lambda url, **kw: real(url, request=lambda *_a, **_k: feed, **kw))
    listed = client.post("/api/cases/analyze", json={"url": "http://bad.example/payload.exe"}).json()
    assert listed["overall_risk"] == "critical" and listed["link_analysis"]["threat_lists"]["listed"]
    assert listed["unified_risk"]["trust_score"] <= 25
    # One listed page is a weak sign about the rest of its host, which can be shared or hacked.
    host = client.post("/api/cases/analyze", json={"url": "http://bad.example/other"}).json()
    assert host["overall_risk"] == "moderate"
    clean = client.post("/api/cases/analyze", json={"url": "https://town-notices.example/"}).json()
    assert clean["overall_risk"] == "low" and clean["link_analysis"]["threat_lists"]["status"] == "complete"


def test_unreadable_feeds_say_so_and_retry_later():
    from backend.text.links import ThreatFeeds
    from backend.text.safe_http import HttpFailed

    def fail(*_a, **_k):
        raise HttpFailed("network")

    result, signs = ThreatFeeds({"TestFeed": "https://feed.example/"}).check(["https://a.example/"], fail)
    assert result.status is ModuleStatus.UNAVAILABLE and signs == []


def test_a_host_only_feed_flags_the_host_but_not_a_brands_own_site():
    from backend.text.links import ThreatFeeds
    from backend.text.safe_http import HttpResponse

    feed = HttpResponse(url="", status=200, body=b"# comment\nbad-host.example\nsites.google.com\n")
    feeds = ThreatFeeds({"TestFeed": "https://feed.example/"})
    result, signs = feeds.check(["https://bad-host.example/a"], lambda *_a, **_k: feed)
    assert result.entries == 2 and [sign.sign for sign in signs] == ["threat_host_listed"]
    assert feeds.check(["https://sites.google.com/view/x"], lambda *_a, **_k: feed)[1] == []


def _vote(flagged, mean=0.63):
    return {"flagged": flagged, "total": 3, "mean": mean}


def _web(**extra):
    return {"searched": True, "earliest": "2024-03-05", "domains": 0, "similar": 0, "old_domains": 0, "warning_pages": 0, **extra}


def _link_with(url, **scores):
    from backend.text.analysis import analyze_url
    from backend.text.links import investigate_link

    analysis = investigate_link(url, offline_reason="test")
    for name, value in scores.items():
        setattr(analysis, name, value)
    return {"link_analysis": analysis, "url": analyze_url(url)}


def test_one_link_lowers_trust_once():
    # Until 26 November 2026 the host model lowered trust even where the URL model replaced it in the link score.
    url = "https://example-shop.in/cart"
    base = build(**_link_with(url, url_model_score=0.2, url_model_counts=False, url_model_risk=0.0))
    replaced = build(**_link_with(url, url_model_score=0.2, url_model_counts=False, url_model_risk=0.0, model_score=0.7))
    assert replaced.trust_score == base.trust_score and replaced.level is base.level
    # Above its line, without the URL model, the host model is in the link score, so trust isn't lowered again for it.
    counted = build(**_link_with(url, model_score=0.9))
    link = next(item for item in counted.components if item.name == "link")
    assert link.score == 0.3
    assert counted.trust_score == round(min(40, 100 * (1 - 0.3)), 2)
    # Below its line it is in no score, so it still lowers trust, as the only place it counts.
    alone = build(**_link_with(url, model_score=0.5))
    clean = build(**_link_with(url))
    assert alone.level is clean.level and alone.trust_score == round(clean.trust_score * (1 - 0.25 * 0.5), 2)
