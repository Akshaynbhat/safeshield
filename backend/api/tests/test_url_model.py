"""The whole-URL model and the host kinds: what counts, what doesn't, and what can't be judged."""

import math

import pytest
from fastapi.testclient import TestClient

from backend.api.app import address as address_module
from backend.api.app.address import Address, score_address
from backend.api.app.main import app
from backend.api.app.risk import _link, build_unified_risk, load_weights
from backend.text import url_model
from backend.text.analysis import analyze_url
from backend.text.host_kind import ORDINARY, HostKind, host_kind
from backend.text.links import investigate_link

client = TestClient(app)


def _analysis(url):
    analysis = investigate_link(url, offline_reason="test")
    score_address(analysis, url)
    return analysis


def _component(url):
    return _link(_analysis(url), analyze_url(url), load_weights())


def _level(url):
    return build_unified_risk(
        text=None, url=analyze_url(url), claims=None, claim_analysis=None, scam_analysis=None, link_analysis=_analysis(url)
    ).level.value


def test_scheme_and_www_do_not_change_the_features():
    assert url_model.features("https://www.example.org/a?b=1") == url_model.features("example.org/a?b=1")


def test_committed_weights_load_and_separate_obvious_cases():
    assert url_model.score_url("http://secure-update-account.paypal.com.verify-login.top/signin/webscr.php?cmd=_login") > 0.6
    assert url_model.score_url("https://en.wikipedia.org/wiki/India") < 0.2


def test_lines_come_from_the_results_files():
    assert 0.3 <= url_model.moderate_line() <= url_model.count_line() <= 0.98
    assert 0.05 <= url_model.popular_count_line() < 1


# Line 0.6 (High) and 0.45 (Moderate). Since 29 November 2026 the figure is placed in its band by how far the score is past
# the line (fusion.in_band): High 0.60-0.79, Moderate 0.30-0.59. The level reached is as before; a model alone never Critical.
@pytest.mark.parametrize(("score", "risk"), [(0.2, 0.0), (0.44, 0.0), (0.45, 0.30), (0.5, 0.3967), (0.6, 0.60), (0.61, 0.6048), (0.99, 0.7853), (1.0, 0.79)])
def test_the_model_adds_moderate_then_high_and_never_critical(score, risk):
    assert Address(HostKind(ORDINARY), score, 0.6, False, 0.45).risk == pytest.approx(risk, abs=1e-4)


def test_a_higher_model_score_never_reads_lower():
    risks = [Address(HostKind(ORDINARY), score / 100, 0.6, False, 0.45).risk for score in range(101)]
    assert risks == sorted(risks) and max(risks) <= 0.79


def test_a_login_path_barely_moves_the_score():
    """In the first version "/login" moved it by 6.6 in log-odds, so any domain with a login page read High.

    This is about the path. Some genuine domains still score high on their name alone.
    """
    domains = ("greenfield-pottery.in", "nilgiri-tea-house.com", "asha-dental-clinic.in", "kaveri-textiles.co.in")
    for path in ("/login", "/pay-bill", "/retail/login.htm"):
        shifts = [math.log(after / (1 - after)) - math.log(before / (1 - before)) for before, after in ((url_model.score_url(f"{d}/"), url_model.score_url(f"{d}{path}")) for d in domains)]
        assert abs(sum(shifts) / len(shifts)) < 1.0, (path, shifts)


@pytest.mark.parametrize("domain", ["greenfield-pottery.in", "nilgiri-tea-house.com", "sbi-kyc-update.xyz"])
def test_a_closing_slash_changes_nothing(domain):
    """Feeds list "site.in" and crawls list "site.in/". While the slash was a feature, every bare domain read as phishing."""
    assert url_model.features(domain) == url_model.features(f"https://{domain}/")
    assert url_model.features(f"{domain}/login") == url_model.features(f"{domain}/login/")


@pytest.mark.parametrize("url", ["https://pnb.bank.in", "https://hdfc.bank.in/login", "https://icici.bank.in/", "https://www.sbilife.co.in", "https://www.amazon.com.au/", "https://www.kodak.com/"])
def test_a_genuine_bank_or_brand_domain_is_not_flagged(url):
    """pnb.bank.in and sbilife.co.in read High, and hdfc.bank.in Moderate, before 25 November 2026."""
    assert _level(url) == "low"


def test_the_model_alone_says_moderate_at_most_on_a_shared_platform(monkeypatch):
    monkeypatch.setattr(address_module, "score_url", lambda url: 0.999)
    assert 0.3 <= address_module.read_address("https://quiet-garden-notes.vercel.app/").risk < 0.6


def test_a_brands_own_domain_is_not_scored_by_the_model(monkeypatch):
    monkeypatch.setattr(address_module, "popular_score", lambda url: 0.95)
    component = _component("https://www.onlinesbi.sbi/login")
    assert component.score == 0.0


def test_a_popular_domain_is_still_scored(monkeypatch):
    """Popularity lowers what a score means. It doesn't exempt the domain."""
    monkeypatch.setattr(address_module, "popular_score", lambda url: 0.995)
    component = _component("https://www.snapdeal.com/some/page")
    assert 0.6 <= component.score <= 0.79  # High, placed by how far 0.995 is past the popular line
    assert any("popular domains" in line for line in component.evidence)


def test_the_same_raw_score_means_less_on_a_popular_domain(monkeypatch):
    monkeypatch.setattr(url_model, "raw_score", lambda url: 0.6)
    assert url_model.popular_score("https://x.com/a") < url_model.score_url("https://x.com/a")


@pytest.mark.parametrize(
    ("url", "kind", "opaque"),
    [
        ("https://docs.google.com/forms/d/e/1FAIpQ/viewform", "user_content", True),
        ("https://forms.gle/Ab12", "user_content", True),
        ("https://drive.google.com/file/d/1a/view", "user_content", True),
        ("https://sites.google.com/view/some-page", "user_content", False),
        ("https://someone.github.io/hdfc-login", "user_content", False),
        ("https://github.com/a/b", "popular", False),
        ("https://phish.weebly.com/", "user_content", False),
        ("https://www.weebly.com/", "popular", False),
        ("https://bit.ly/3x", "shortener", False),
        ("https://cutt.ly/x", "shortener", False),
        ("https://abc.page.link/x", "shortener", False),
        ("https://uidai.gov.in/en", "vetted", False),
        ("https://www.flipkart.com/p", "popular", False),
        ("https://sbi-kyc-update.xyz/", "ordinary", False),
    ],
)
def test_host_kinds(url, kind, opaque):
    found = host_kind(url)
    assert (found.kind, found.opaque) == (kind, opaque)


@pytest.mark.parametrize("url", ["https://docs.google.com/forms/d/e/1FAIpQ/viewform", "https://forms.gle/Ab12", "https://drive.google.com/file/d/1a/view", "https://1drv.ms/b/s!Ab"])
def test_an_id_on_a_shared_platform_is_inconclusive_and_never_trusted(url):
    """docs.google.com belongs to Google. The form doesn't, so it must not read Low or score trust 90."""
    body = client.post("/api/cases/analyze", json={"url": url}).json()
    # Models are off in tests. Whether an address can be judged needs none.
    assert body["link_analysis"]["address_unjudgeable"] is True and body["overall_risk"] == "inconclusive"
    analysis = _analysis(url)
    assert analysis.address_unjudgeable and analysis.url_model_score is None
    unified = build_unified_risk(
        text=None, url=analyze_url(url), claims=None, claim_analysis=None, scam_analysis=None, link_analysis=analysis
    )
    assert unified.level.value == "inconclusive"
    assert (unified.trust_score or 0) <= 50


def test_brand_and_pretext_in_a_platform_page_are_a_strong_sign():
    for url in ("https://sites.google.com/view/sbi-kyc-update", "https://someone.github.io/paypal-login/", "https://x-bucket.s3.amazonaws.com/netflix/account.html"):
        assert any(item.sign == "platform_page_names_brand" for item in _analysis(url).signs), url
        assert _level(url) in ("high", "critical")


@pytest.mark.parametrize("url", ["https://pytorch.github.io/vision/stable/index.html", "https://annas-garden-diary.wordpress.com/2025/03/monsoon/"])
def test_an_ordinary_page_on_a_platform_is_not_flagged_for_being_there(url):
    assert _level(url) in ("low", "inconclusive")


def test_the_api_scores_a_link_with_the_url_model_when_models_are_on(monkeypatch):
    monkeypatch.setenv("TRUST_MODELS", "on")
    body = client.post("/api/cases/analyze", json={"url": "http://secure-update-account.paypal.com.verify-login.top/signin/webscr.php"}).json()
    assert body["link_analysis"]["url_model_counts"] is True
    link = next(item for item in body["unified_risk"]["components"] if item["name"] == "link")
    assert any("URL model" in line for line in link["evidence"])
    form = client.post("/api/cases/analyze", json={"url": "https://forms.gle/Ab12"}).json()
    assert form["overall_risk"] == "inconclusive"


def test_a_link_that_cannot_be_judged_gets_its_own_advice_without_an_alarm(monkeypatch):
    monkeypatch.setenv("TRUST_MODELS", "on")
    advice = client.post("/api/cases/analyze", json={"url": "https://forms.gle/Ab12"}).json()["safety_recommendations"]
    assert [item["id"] for item in advice] == ["link-unjudgeable"]
    assert advice[0]["priority"] == "advice"
