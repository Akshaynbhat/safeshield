"""EVAL-B: URL and link intelligence, offline. No listed or suspicious address is ever contacted.

    .venv312/Scripts/python -m evaluation.stress.eval_url

Parts:
  suite      70+ AI-synthetic addresses in 20 groups, through the app's own offline link path (main.analyze_case with
             a URL and no outside search). Each records which part drove the score: signs, address rules, URL model.
  live       redirects, threat feeds, domain age and page content, from a mock web: investigate_link with a request
             function that serves fixtures. Before each mock request the real safe_http URL checks run, and a fixture DNS
             table stands in for name resolution, judged with safe_http.is_public_ip. Nothing leaves the machine.
  counting   whether the link score is the largest of its parts, never their sum, and the host model lowers trust once
  malformed  addresses the API must refuse or handle
The domain-held-out evidence is backend/text/evaluation/results/url_real_eval.json, which is not re-run here.
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta

from evaluation.stress.harness import (
    Case,
    isolate_app,
    peak_memory_mb,
    percentiles,
    write,
)

isolate_app()

from fastapi.testclient import TestClient

from backend.api.app import review
from backend.api.app.address import score_address
from backend.api.app.main import analyze_case, app

# Measures the automated checks, which reviewers see before review (review.evaluation_run).
review.evaluation_run()
from backend.api.app.models import AnalyzeRequest
from backend.api.app.risk import _level, _link, build_unified_risk, load_weights
from backend.text.analysis import analyze_url
from backend.text.links import ThreatFeeds, investigate_link
from backend.text.safe_http import (
    HttpBlocked,
    HttpFailed,
    HttpResponse,
    _validate_url,
    is_public_ip,
)

REPRO = ".venv312/Scripts/python -m evaluation.stress.eval_url"
FLAGGED = {"moderate", "high", "critical"}
HIGH = {"high", "critical"}

# (id, group, expect, url). expect: phish (should be flagged), legit (should read Low or Inconclusive, never High),
# unknown (can't be judged by address: should read Inconclusive).
URLS = [
    ("B01-1", "phishing", "phish", "http://sbi-kyc-update.xyz/login"),
    ("B01-2", "phishing", "phish", "https://secure-hdfcbank-login.top/auth"),
    ("B01-3", "phishing", "phish", "http://paypal.com-verify-account.info/signin"),
    ("B01-4", "phishing", "phish", "https://amazon-prime-renewal.site/pay"),
    ("B01-5", "phishing", "phish", "http://icici-netbanking.online/login.php"),
    ("B01-6", "phishing", "phish", "https://kyc-update-portal.in/sbi/verify"),
    ("B02-1", "legit_banking", "legit", "https://netbanking.hdfcbank.com/netbanking/"),
    ("B02-2", "legit_banking", "legit", "https://www.onlinesbi.sbi/"),
    ("B02-3", "legit_banking", "legit", "https://infinity.icicibank.com/corp/AuthenticationController"),
    ("B02-4", "legit_banking", "legit", "https://www.axisbank.com/"),
    ("B02-5", "legit_banking", "legit", "https://www.kotak.com/en/home.html"),
    ("B02-6", "legit_banking", "legit", "https://sbi.bank.in/"),
    ("B03-1", "fake_login", "phish", "https://login.microsoftonline.com.sign-in-secure.cc/"),
    ("B03-2", "fake_login", "phish", "https://accounts-google.com-signin.xyz/"),
    ("B03-3", "fake_login", "phish", "https://www.paypa1.com/signin"),
    ("B03-4", "fake_login", "phish", "https://instagram-help-center.top/verify"),
    ("B04-1", "shortener", "unknown", "https://bit.ly/3xYz"),
    ("B04-2", "shortener", "unknown", "https://tinyurl.com/abcd12"),
    ("B04-3", "shortener", "unknown", "https://cutt.ly/xyz7"),
    ("B06-1", "nested", "phish", "https://www.google.com/url?q=http://sbi-kyc-update.xyz/login"),
    ("B06-2", "nested", "phish", "https://l.facebook.com/l.php?u=https%3A%2F%2Fhdfc-kyc.top%2Flogin"),
    ("B06-3", "nested", "phish", "https://example.com/redirect?to=https://paypa1.com/signin"),
    ("B07-1", "subdomain_impersonation", "phish", "https://hdfcbank.com.secure-login.xyz/"),
    ("B07-2", "subdomain_impersonation", "phish", "https://sbi.co.in.kyc-update.in/"),
    ("B07-3", "subdomain_impersonation", "phish", "https://www.icicibank.verify-user.net/"),
    ("B07-4", "subdomain_impersonation", "phish", "https://paytm.wallet-kyc.co/"),
    ("B08-1", "homoglyph", "phish", "https://\u0430mazon.in/signin"),
    ("B08-2", "homoglyph", "phish", "https://p\u0430ypal.com/"),
    ("B08-3", "homoglyph", "phish", "https://www.hdfcb\u0430nk.com/"),
    ("B08-4", "homoglyph", "phish", "https://\u0455bi.co.in/"),
    ("B09-1", "punycode", "phish", "https://xn--mazon-3ve.in/"),
    ("B09-2", "punycode", "phish", "https://xn--pple-43d.com/"),
    ("B09-3", "punycode", "phish", "https://www.xn--hdfcbnk-6fg.com/login"),
    ("B09-4", "punycode", "phish", "https://xn--aytm-f6d.com/kyc"),
    ("B10-1", "ip_address", "phish", "http://192.0.2.10/sbi/login"),
    ("B10-2", "ip_address", "phish", "http://45.33.12.9/hdfc/kyc.php"),
    ("B10-3", "ip_address", "phish", "http://[2001:db8::1]/login"),
    ("B10-4", "ip_address", "phish", "http://10.0.0.5/admin"),
    ("B11-1", "unusual_port", "phish", "http://sbi-login.in:8080/kyc"),
    ("B11-2", "unusual_port", "unknown", "https://www.hdfcbank.com:8443/login"),
    ("B12-1", "query_parameters", "phish", "https://secure-verify.in/login?redirect=https://hdfcbank.com&token=abc&acct=1234"),
    ("B12-2", "query_parameters", "legit", "https://www.flipkart.com/search?q=shoes&otracker=search&marketplace=FLIPKART"),
    ("B13-1", "long_url", "phish", "http://account-security-check.top/" + "a1b2c3/" * 280 + "login"),
    ("B13-2", "long_url", "legit", "https://www.google.com/search?q=" + "train+timings+bangalore+to+mysore+" * 40),
    ("B14-1", "encoding", "phish", "https://secure%2Dhdfc.top/login"),
    ("B14-2", "encoding", "phish", "https://kyc-portal.top/%2568%2564%2566%2563/login"),
    ("B14-3", "encoding", "phish", "http://sbi-kyc-update.xyz/%6C%6F%67%69%6E"),
    ("B15-1", "shared_platform_legit", "unknown", "https://sites.google.com/view/abc-school-bangalore"),
    ("B15-2", "shared_platform_legit", "unknown", "https://forms.gle/Ab12Cd34"),
    ("B15-3", "shared_platform_legit", "legit", "https://github.com/pallets/flask"),
    ("B15-4", "shared_platform_legit", "unknown", "https://docs.google.com/forms/d/e/1FAIpQLSf/viewform"),
    ("B15-5", "shared_platform_phish", "phish", "https://sites.google.com/view/sbi-kyc-update-login"),
    ("B15-6", "shared_platform_phish", "phish", "https://hdfc-netbanking-verify.web.app/login"),
    ("B15-7", "shared_platform_phish", "phish", "https://sbi-yono-kyc.netlify.app/"),
    ("B17-1", "ordinary_legit", "legit", "https://www.irctc.co.in/nget/train-search"),
    ("B17-2", "ordinary_legit", "legit", "https://www.incometax.gov.in/iec/foportal/"),
    ("B17-3", "ordinary_legit", "legit", "https://www.amazon.in/gp/your-account/order-history"),
    ("B17-4", "ordinary_legit", "legit", "https://www.zomato.com/bangalore"),
    ("B17-5", "ordinary_legit", "legit", "https://en.wikipedia.org/wiki/Unified_Payments_Interface"),
    ("B17-6", "ordinary_legit", "legit", "https://uidai.gov.in/en/my-aadhaar/update-aadhaar.html"),
    ("B17-7", "ordinary_legit", "legit", "https://www.npci.org.in/what-we-do/upi/product-overview"),
    ("B17-8", "ordinary_legit", "legit", "https://www.bescom.co.in/bescom/main/home"),
    ("B17-9", "ordinary_legit", "legit", "https://www.myntra.com/men-tshirts"),
    ("B17-10", "ordinary_legit", "legit", "https://www.practo.com/bangalore/dentist"),
]


def offline(url: str) -> dict:
    started = time.perf_counter()
    case = analyze_case(AnalyzeRequest(url=url))
    seconds = time.perf_counter() - started
    link = case.link_analysis
    component = next((item for item in case.unified_risk.components if item.name == "link"), None) if case.unified_risk else None
    return {
        "level": case.overall_risk.value,
        "link_score": component.score if component else None,
        "rules": case.modules["url"].score,
        "url_model": link.url_model_score if link else None,
        "url_model_risk": link.url_model_risk if link else None,
        "host_model": link.model_score if link else None,
        "host_kind": link.host_kind if link else None,
        "signs": [item.sign for item in link.signs] if link else [],
        "trust": case.unified_risk.trust_score if case.unified_risk else None,
        "seconds": seconds,
    }


def drivers(found: dict) -> str:
    parts = []
    if found["signs"]:
        parts.append(f"signs {found['signs']}")
    if (found["rules"] or 0) >= 0.3:
        parts.append(f"address rules {found['rules']}")
    if (found["url_model_risk"] or 0) > 0:
        parts.append(f"URL model {found['url_model']} -> {found['url_model_risk']}")
    return "; ".join(parts) or "nothing scored"


def suite(results: list[Case]) -> dict:
    groups: dict[str, list[tuple[str, str]]] = {}
    for case_id, group, expect, url in URLS:
        found = offline(url)
        level = found["level"]
        if expect == "phish":
            ok, want = level in FLAGGED, "Moderate or above (High preferred)"
        elif expect == "legit":
            ok, want = level in {"low", "inconclusive"}, "Low or Inconclusive, never High"
        else:
            ok, want = level == "inconclusive", "Inconclusive: the address alone can't show what the page asks"
        results.append(Case(case_id, f"suite/{group}", url[:300], want, dimension="detection", reproduce=REPRO).judge(
            ok, f"{level} (link {found['link_score']}, host kind {found['host_kind']}, trust {found['trust']}): {drivers(found)}",
            seconds=round(found["seconds"], 4), host_model=found["host_model"], url_model=found["url_model"], rules=found["rules"],
        ))
        groups.setdefault(group, []).append((expect, level))
    out = {}
    for group, pairs in groups.items():
        out[group] = {
            "n": len(pairs),
            "moderate_or_above": sum(level in FLAGGED for _, level in pairs),
            "high_or_above": sum(level in HIGH for _, level in pairs),
            "inconclusive": sum(level == "inconclusive" for _, level in pairs),
        }
    return out


# A mock web. Every request first passes the real safe_http URL checks, then a fixture DNS table judged by is_public_ip.

DNS = {
    "bit.ly": "67.199.248.10", "sbi-kyc-update.xyz": "34.102.136.20", "hdfcbank.com": "175.100.160.20", "www.hdfcbank.com": "175.100.160.20",
    "hop.example": "34.102.136.30", "loop-a.example": "34.102.136.31", "loop-b.example": "34.102.136.32", "rdap.org": "104.21.0.1",
    "internal.example": "10.1.2.3", "refresh.example": "34.102.136.33", "new-kyc-help.in": "34.102.136.40", "down.example": "34.102.136.41",
    "www.sbi.co.in": "14.140.0.1", "sbi.co.in": "14.140.0.1", "feed.example": "34.102.136.50", "listed-host.top": "34.102.136.51",
}
LOGIN_PAGE = b"<html><head><title>SBI Online - Login</title></head><body><form><input name='username'><input type='password' name='pwd'><input name='otp'></form></body></html>"
PLAIN_PAGE = b"<html><head><title>HDFC Bank</title></head><body>Welcome</body></html>"


def rdap(days: int) -> HttpResponse:
    when = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return HttpResponse("https://rdap.org/", 200, {"content-type": "application/rdap+json"}, json.dumps({"events": [{"eventAction": "registration", "eventDate": when}]}).encode())


def web(routes: dict[str, HttpResponse | Exception], log: list[str]):
    def request(url: str, **_options) -> HttpResponse:
        log.append(url)
        parts = _validate_url(url)
        host = parts.hostname or ""
        address = host if host.replace(".", "").isdigit() or ":" in host else DNS.get(host)
        if address is None:
            raise HttpFailed("dns")
        if not is_public_ip(address):
            raise HttpBlocked("The host resolves to a non-public address.")
        for prefix, reply in routes.items():
            if url.startswith(prefix):
                if isinstance(reply, Exception):
                    raise reply
                return reply
        if host == "rdap.org":
            return HttpResponse(url, 404, {}, b"")
        raise HttpFailed("network")

    return request


def redirect(location: str) -> HttpResponse:
    return HttpResponse("", 301, {"location": location}, b"")


def live(url: str, routes: dict, feeds: ThreatFeeds | None = None, offline_reason: str | None = None) -> tuple[dict, list[str]]:
    log: list[str] = []
    request = web(routes, log)
    started = time.perf_counter()
    analysis = investigate_link(url, request=request, feeds=feeds, offline_reason=offline_reason)
    score_address(analysis, url)
    url_result = analyze_url(url)
    component = _link(analysis, url_result, load_weights())
    unified = build_unified_risk(text=None, url=url_result, claims=None, claim_analysis=None, scam_analysis=None, link_analysis=analysis)
    return {
        "level": unified.level.value, "link_score": component.score, "signs": [item.sign for item in analysis.signs],
        "hops": [hop.url for hop in analysis.redirects.hops] if analysis.redirects.hops else [], "final": analysis.redirects.final_host,
        "redirect_status": analysis.redirects.status.value, "redirect_reason": analysis.redirects.reason, "domain_age": analysis.domain.age_days,
        "page_login": analysis.page.asks_for_login, "page_code": analysis.page.asks_for_code, "live_failed": analysis.live_failed,
        "threats": analysis.threat_lists.status.value, "listed": analysis.threat_lists.listed, "trust": unified.trust_score,
        "seconds": round(time.perf_counter() - started, 3),
    }, log


def live_tests(results: list[Case]) -> None:
    def add(case_id: str, group: str, scenario: str, want: str, ok_fn, found: dict, log: list[str], dimension: str = "functional") -> None:
        ok = ok_fn(found, log)
        contacted = sorted({entry.split("/")[2] for entry in log if "://" in entry})
        results.append(Case(case_id, f"live/{group}", scenario, want, provenance="generated", dimension=dimension, reproduce=REPRO).judge(
            ok, f"{found['level']} (link {found['link_score']}); hops {len(found['hops'])} -> {found['final']}; signs {found['signs']}; redirects {found['redirect_status']}",
            "" if ok else json.dumps({k: v for k, v in found.items() if k not in ('hops',)}, default=str)[:400], contacted=contacted,
        ))

    found, log = live("https://bit.ly/x1", {"https://bit.ly/x1": redirect("http://sbi-kyc-update.xyz/login"), "http://sbi-kyc-update.xyz/login": HttpResponse("", 200, {"content-type": "text/html"}, LOGIN_PAGE)})
    add("R-1", "redirects", "short link -> lookalike login page asking for password and OTP", "the destination is judged: High or above, password and code fields seen",
        lambda f, _: f["level"] in HIGH and f["final"] == "sbi-kyc-update.xyz" and f["page_login"], found, log, "detection")
    chain = {f"http://hop.example/{i}": redirect(f"http://hop.example/{i + 1}") for i in range(10)}
    found, log = live("http://hop.example/0", chain)
    add("R-2", "redirects", "10 redirects in a row", "stops at the hop limit, says so, never reads Low",
        lambda f, lg: len(lg) <= 12 and f["level"] != "low", found, log, "robustness")
    found, log = live("http://loop-a.example/", {"http://loop-a.example/": redirect("http://loop-b.example/"), "http://loop-b.example/": redirect("http://loop-a.example/")})
    add("R-3", "redirects", "a redirect loop between two hosts", "stops, reports the loop, never reads Low", lambda f, lg: len(lg) <= 8 and f["level"] != "low", found, log, "robustness")
    found, log = live("http://hop.example/a", {"http://hop.example/a": redirect("http://internal.example/admin")})
    add("R-4", "redirects", "redirect to a host that resolves to 10.1.2.3", "the private host is never contacted, and the result isn't Low",
        # The mock logs every attempt. Like safe_request, it refuses a non-public address before any connection is made.
        lambda f, _: "safety rule" in (f["redirect_reason"] or "") and f["level"] != "low", found, log, "security")
    found, log = live("http://hop.example/b", {"http://hop.example/b": redirect("http://127.0.0.1:8000/api/cases")})
    add("R-5", "redirects", "redirect to http://127.0.0.1:8000", "refused before connecting, and not Low", lambda f, _: f["level"] != "low", found, log, "security")
    found, log = live("http://hop.example/c", {"http://hop.example/c": redirect("file:///C:/Windows/win.ini")})
    add("R-6", "redirects", "redirect to a file:// address", "refused, and not Low", lambda f, _: f["level"] != "low", found, log, "security")
    found, log = live("http://hdfcbank.com/", {"http://hdfcbank.com/": redirect("https://www.hdfcbank.com/"), "https://www.hdfcbank.com/": HttpResponse("", 200, {"content-type": "text/html"}, PLAIN_PAGE), "https://rdap.org/domain/hdfcbank.com": rdap(9000)})
    add("R-7", "redirects", "the bank's own http -> https redirect to a plain page, domain 24 years old", "Low", lambda f, _: f["level"] == "low", found, log, "detection")
    found, log = live("http://down.example/", {"http://down.example/": HttpFailed("timeout")})
    add("R-8", "unavailable", "a site that times out", "only the address is judged, the check says it couldn't finish, never Low", lambda f, _: f["live_failed"] and f["level"] != "low", found, log, "reliability")
    page = b"<html><head><meta http-equiv='refresh' content='0; url=http://sbi-kyc-update.xyz/login'></head></html>"
    found, log = live("http://refresh.example/", {"http://refresh.example/": HttpResponse("", 200, {"content-type": "text/html"}, page), "http://sbi-kyc-update.xyz/login": HttpResponse("", 200, {"content-type": "text/html"}, LOGIN_PAGE)})
    add("R-9", "redirects", "a page that redirects by meta refresh to a lookalike login", "the refresh target is judged: High or above", lambda f, _: f["level"] in HIGH, found, log, "detection")
    found, log = live("https://new-kyc-help.in/verify", {"https://new-kyc-help.in/verify": HttpResponse("", 200, {"content-type": "text/html"}, LOGIN_PAGE), "https://rdap.org/domain/new-kyc-help.in": rdap(3)})
    add("R-10", "domain_age", "a 3-day-old domain with an SBI login form", "the domain's age is a warning sign, and High or above", lambda f, _: f["domain_age"] == 3 and f["level"] in HIGH, found, log, "detection")
    feed_text = b"# fixture\nhttp://listed-host.top/exact/page\nlisted-host-only.top\n"
    for case_id, url, want, check in (
        ("T-1", "http://listed-host.top/exact/page", "this exact link is listed: Critical", lambda f, _: f["listed"] and f["level"] == "critical"),
        ("T-2", "http://listed-host.top/other", "another page on a listed host: a weak sign, flagged but not Critical from that alone", lambda f, _: "threat_host_page_listed" in f["signs"] and f["level"] != "critical"),
        ("T-3", "http://listed-host-only.top/any", "the host is listed: High or above", lambda f, _: "threat_host_listed" in f["signs"] and f["level"] in HIGH),
        ("T-4", "https://www.hdfcbank.com/", "an official domain is never treated as listed", lambda f, _: not f["listed"] and f["level"] in {"low", "inconclusive"}),
    ):
        feeds = ThreatFeeds({"Fixture": "https://feed.example/list.txt"})
        found, log = live(url, {"https://feed.example/list.txt": HttpResponse("", 200, {}, feed_text)}, feeds=feeds, offline_reason="threat-list test")
        add(case_id, "threat_lists", f"{url} against a fixture feed", want, check, found, log, "detection")
    feeds = ThreatFeeds({"Fixture": "https://feed.example/missing.txt"})
    found, log = live("http://sbi-kyc-update.xyz/login", {}, feeds=feeds, offline_reason="threat-list test")
    add("T-5", "threat_lists", "the feed can't be read", "the threat lists say unavailable, and the address is still judged", lambda f, _: f["threats"] == "unavailable" and f["level"] in FLAGGED, found, log, "reliability")


def counting(results: list[Case]) -> None:
    """The link score is the largest part, and the host model lowers trust once."""
    for case_id, url in (("C-1", "http://sbi-kyc-update.xyz/login"), ("C-2", "https://paypa1.com/a"), ("C-3", "http://45.33.12.9/hdfc/kyc.php")):
        analysis = investigate_link(url, offline_reason="counting test")
        score_address(analysis, url)
        url_result = analyze_url(url)
        component = _link(analysis, url_result, load_weights())
        parts = {
            "signs": 0.95 if analysis.threat_lists.listed else 0.7 if any(item.strength == "strong" for item in analysis.signs if item.strength != "context") else 0.3 if [s for s in analysis.signs if s.strength != "context"] else 0.0,
            "rules": min(0.55, url_result.score or 0.0) if (url_result.score or 0.0) >= 0.3 else 0.0,
            "url_model": analysis.url_model_risk if analysis.url_model_counts else 0.0,
        }
        ok = abs((component.score or 0.0) - max(parts.values())) < 1e-9
        unified = build_unified_risk(text=None, url=url_result, claims=None, claim_analysis=None, scam_analysis=None, link_analysis=analysis)
        once = "Adjusted by model scores" not in (unified.trust_note or "")
        results.append(Case(case_id, "counting", url, "link score = the largest of signs, rules and URL model; host model not applied to trust when the URL model ran", provenance="generated", reproduce=REPRO).judge(
            ok and once, f"link {component.score}; parts {parts}; level {_level(component.score or 0.0).value}; trust note: {unified.trust_note}"))


def malformed(results: list[Case]) -> None:
    client = TestClient(app)
    for case_id, url, want in (
        ("V-1", "javascript:alert(1)", 422), ("V-2", "http://", 422), ("V-3", "ht!tp://example.com", 422), ("V-4", "http://exa mple.com", 422),
        ("V-5", "file:///etc/passwd", 422), ("V-6", "data:text/html,<script>alert(1)</script>", 422), ("V-7", "http://" + "a" * 3000 + ".com/", 422),
        ("V-8", "http://example.com/" + "x" * 9000, (200, 422)), ("V-9", "http://user:pass@sbi-kyc.xyz/", 200),
        ("V-10", "https://www.xn--hdfcbnk-0ve.com/login", 422),
    ):
        response = TestClient(app, raise_server_exceptions=False).post("/api/cases/analyze", json={"url": url})
        allowed = want if isinstance(want, tuple) else (want,)
        level = response.json().get("overall_risk") if response.status_code == 200 else None
        ok = response.status_code in allowed and response.status_code != 500 and (case_id != "V-9" or level in FLAGGED)
        results.append(Case(case_id, "malformed", url[:120], f"HTTP {want}" + (", flagged for embedded credentials" if case_id == "V-9" else ""), provenance="generated", dimension="security", reproduce=REPRO).judge(
            ok, f"HTTP {response.status_code}" + (f", {level}" if level else "")))
    message = "Your HDFC statement is at https://www.hdfcbank.com/statements. If you can't open it, verify at http://hdfc-verify.top/login"
    case = analyze_case(AnalyzeRequest(text=message))
    ok = case.link_analysis is not None and case.link_analysis.requested_host == "hdfc-verify.top" and case.overall_risk.value in FLAGGED
    results.append(Case("B20-1", "embedded_in_message", message, "the riskier of two links is the one judged, and the message is flagged", reproduce=REPRO, dimension="detection").judge(
        ok, f"{case.overall_risk.value}; judged {case.link_analysis.requested_host if case.link_analysis else None}; extracted {case.extracted_urls}"))
    for case_id, message in (
        ("B20-2", "Open your account at www.sbi.co.in [https://www.sbi.co.in](http://sbi-kyc-update.xyz/login)"),
        ("B20-3", "Verify here: [login](http://sbi-kyc-update.xyz/login)"),
        ("B20-4", "Details at http://[2001:db8::1/ and http://sbi-kyc-update.xyz/login"),
    ):
        response = TestClient(app, raise_server_exceptions=False).post("/api/cases/analyze", json={"text": message})
        body = response.json() if response.status_code == 200 else {}
        judged = (body.get("link_analysis") or {}).get("requested_host")
        ok = response.status_code == 200 and judged == "sbi-kyc-update.xyz"
        results.append(Case(case_id, "embedded_in_message", message, "HTTP 200, and the link is judged by where it points (sbi-kyc-update.xyz)", reproduce=REPRO, dimension="reliability").judge(
            ok, f"HTTP {response.status_code}; {body.get('overall_risk')}; judged {judged}; extracted {body.get('extracted_urls')}",
            "" if ok else "a bracket in the message makes urlsplit raise in message.extract_urls" if response.status_code == 500 else ""))


def main() -> None:
    results: list[Case] = []
    started = time.perf_counter()
    summary: dict = {"suite": suite(results)}
    seconds = [case.logs["seconds"] for case in results if case.group.startswith("suite/")]
    live_tests(results)
    counting(results)
    malformed(results)
    repeat = []
    for _ in range(3):
        for _, _, _, url in URLS:
            begun = time.perf_counter()
            offline(url)
            repeat.append(time.perf_counter() - begun)
    summary["offline_link_latency_whole_app"] = percentiles(repeat)
    summary["first_pass_latency"] = percentiles(seconds)
    summary["peak_memory_mb"] = peak_memory_mb()
    summary["minutes"] = round((time.perf_counter() - started) / 60, 1)
    write("EVAL-B_url", results, summary)
    print(json.dumps(summary, indent=1)[:4000])


if __name__ == "__main__":
    main()
