"""Regression tests for the fixes made after the 27 November 2026 pre-launch security audit.

Each test is named after the check it covers in TrustFeed's private audit of that date.
"""


import pytest
from fastapi.testclient import TestClient

from backend.api.app import main, security
from backend.api.app.auth import COOKIE_NAME, THROTTLE, AuthStore, _Throttle
from backend.api.app.main import app

EVIL = "https://evil.example"
PASSWORD = "a long enough password"


@pytest.fixture(autouse=True)
def clean():
    THROTTLE.clear()
    main.RATE_LIMITER.clear()
    yield
    THROTTLE.clear()
    main.RATE_LIMITER.clear()


def _account(email: str) -> TestClient:
    person = TestClient(app)
    assert person.post("/api/auth/signup", json={"email": email, "password": PASSWORD}).status_code == 201
    return person


# 6.5: cross-site requests


def test_65_a_cross_site_request_is_refused_when_signed_out():
    response = TestClient(app).post("/api/cases/analyze", json={"text": "Hello there everyone."}, headers={"Origin": EVIL})
    assert response.status_code == 403


def test_65_the_dashboard_the_extension_and_tools_without_an_origin_still_work():
    client = TestClient(app)
    for headers in ({"Origin": "http://localhost:5183"}, {"Origin": "chrome-extension://abcdefghijklmnop"}, {}):
        response = client.post("/api/cases/analyze", json={"text": "Please call me back about the parcel."}, headers=headers)
        assert response.status_code == 200, headers


# 2.1, 10.3: serving others


def test_21_another_computer_is_refused_unless_accounts_are_required(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXIES", "testclient")
    remote = {"X-Forwarded-For": "203.0.113.9"}
    assert TestClient(app).get("/api/cases", headers=remote).status_code == 403
    monkeypatch.setenv("AUTH_REQUIRED", "true")
    assert TestClient(app).get("/api/cases", headers=remote).status_code == 401


def test_21_a_client_cannot_claim_to_be_local_through_a_forwarded_header(monkeypatch):
    # The header is believed only from a trusted proxy, so a remote caller writing it gains nothing.
    remote = TestClient(app, client=("203.0.113.9", 4000))
    assert remote.get("/api/cases", headers={"X-Forwarded-For": "127.0.0.1"}).status_code == 403


def test_103_api_docs_are_for_this_computer_only(monkeypatch):
    assert TestClient(app).get("/openapi.json").status_code == 200
    remote = TestClient(app, client=("203.0.113.9", 4000))
    assert {remote.get(path).status_code for path in ("/docs", "/redoc", "/openapi.json")} == {403}
    # With accounts required, another computer is served, but still gets no API map.
    monkeypatch.setenv("AUTH_REQUIRED", "true")
    assert {remote.get(path).status_code for path in ("/docs", "/redoc", "/openapi.json")} == {404}


# 6.1, 8.1: rate limits and concurrency


def test_61_sign_ups_are_limited_per_address(monkeypatch):
    monkeypatch.setenv("RATE_LIMITS", "on")
    codes = [
        TestClient(app).post("/api/auth/signup", json={"email": f"bulk{i}@example.test", "password": PASSWORD}).status_code
        for i in range(6)
    ]
    assert codes[:5] == [201] * 5 and codes[5] == 429


def test_61_analyses_are_limited_and_say_when_to_retry(monkeypatch):
    monkeypatch.setenv("RATE_LIMITS", "on")
    monkeypatch.setitem(security.LIMITS, "analyze", security.Limit("analyze", 3, 60))
    client = TestClient(app)
    codes = [client.post("/api/cases/analyze", json={"text": f"message number {i} hello"}).status_code for i in range(4)]
    assert codes == [200, 200, 200, 429]
    refused = client.post("/api/cases/analyze", json={"text": "one more"})
    assert refused.json()["detail"]["code"] == "rate_limited" and int(refused.headers["Retry-After"]) >= 1


def test_61_limits_survive_a_restart(monkeypatch, tmp_path):
    limiter = security.RateLimiter(str(tmp_path / "limits.db"))
    limit = security.Limit("test", 2, 60)
    assert limiter.allow(limit, "someone")[0] and limiter.allow(limit, "someone")[0]
    assert not security.RateLimiter(str(tmp_path / "limits.db")).allow(limit, "someone")[0]


# 2.4, 2.5: sign-in


def test_24_lockouts_survive_a_restart(tmp_path):
    store = AuthStore(str(tmp_path / "accounts.db"))
    first = _Throttle()
    first.attach(store)
    for _ in range(5):
        first.failed("someone@example.test", "198.51.100.1")
    restarted = _Throttle()
    restarted.attach(store)
    assert restarted.blocked("someone@example.test", "198.51.100.2")


def test_25_the_cookie_is_secure_over_https():
    client = TestClient(app, base_url="https://testserver")
    response = client.post("/api/auth/signup", json={"email": "secure@example.test", "password": PASSWORD})
    assert "secure" in response.headers["set-cookie"].casefold().replace("samesite", "")


# 3.1, 6.4: watches belong to whoever started them


# 12.3: deleting an account, and what a deleted case leaves behind


def test_123_an_account_can_be_deleted_with_its_cases():
    alice = _account("leaving@example.test")
    case_id = alice.post("/api/cases/analyze", json={"text": "Alice's own message to delete later."}).json()["case_id"]
    assert alice.request("DELETE", "/api/auth/account", json={"password": "the wrong password"}).status_code == 401
    response = alice.request("DELETE", "/api/auth/account", json={"password": PASSWORD})
    assert response.status_code == 200 and response.json()["cases_deleted"] == 1
    assert main.CASE_STORE.owner_of(case_id) == (False, None)
    assert TestClient(app).post("/api/auth/login", json={"email": "leaving@example.test", "password": PASSWORD}).status_code == 401
    assert COOKIE_NAME not in alice.cookies or not alice.cookies.get(COOKIE_NAME)


def test_123_deleting_an_account_needs_a_session():
    assert TestClient(app).request("DELETE", "/api/auth/account", json={"password": PASSWORD}).status_code == 401


# 8.1, 8.2: the Gemini call


# 10.1: headers


def test_101_security_headers_are_sent_even_on_refusals():
    client = TestClient(app)
    for response in (client.get("/health"), client.post("/api/cases/analyze", json={"text": "hi there"}, headers={"Origin": EVIL})):
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in response.headers["content-security-policy-report-only"]
