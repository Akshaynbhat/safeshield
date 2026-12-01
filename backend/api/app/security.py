"""Request-level protections: who is asking (client address), how often (rate limits), and a security event log.

Added after a pre-launch security audit of TrustFeed on 27 November 2026. Limits are kept in the case
store's SQLite file, so a restart doesn't reset them. Nothing here logs submitted text, emails or passwords.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import sqlite3
import threading
import time
from dataclasses import dataclass

from fastapi import Request

security_log = logging.getLogger("trustfeed.security")


def env_flag(name: str, default: str = "") -> bool:
    return os.getenv(name, default).strip().casefold() in {"1", "true", "yes", "on"}


def trusted_proxies() -> set[str]:
    """Addresses of reverse proxies whose X-Forwarded-For and X-Forwarded-Proto headers are believed."""
    return {item.strip() for item in os.getenv("TRUSTED_PROXIES", "").split(",") if item.strip()}


def trusted_proxy_hops() -> int:
    """TRUSTED_PROXY_HOPS: how many proxies always stand in front of the API and append to X-Forwarded-For (1 on Render,
    whose load balancer addresses change, so they can't be listed in TRUSTED_PROXIES). 0, the default, trusts none."""
    try:
        return max(0, min(5, int(os.getenv("TRUSTED_PROXY_HOPS", "0"))))
    except ValueError:
        return 0


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def client_ip(request: Request) -> str:
    """The caller's address. Forwarded headers count only when the direct peer is a trusted proxy.

    Then the right-most address that isn't a trusted proxy is used, because a client can write anything into the
    left of X-Forwarded-For. With TRUSTED_PROXY_HOPS=n (1 December 2026), the n-th address from the right is used: what
    the last of n proxies saw connecting. Behind Render every request came from its load balancer, so every user
    shared one address and one set of address limits: 20 wrong passwords locked everyone out.
    """
    peer = request.client.host if request.client else "unknown"
    proxies = trusted_proxies()
    hops = [hop.strip() for hop in request.headers.get("x-forwarded-for", "").split(",") if hop.strip()]
    if peer in proxies:
        for hop in reversed(hops):
            if hop not in proxies:
                return hop
    count = trusted_proxy_hops()
    if count and not is_local(peer) and len(hops) >= count and _is_ip(hops[-count]):
        return hops[-count]
    return peer


def client_scheme(request: Request) -> str:
    if request.client and request.client.host in trusted_proxies():
        forwarded = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().casefold()
        if forwarded in {"http", "https"}:
            return forwarded
    return request.url.scheme


def is_local(address: str) -> bool:
    """True for this computer. A peer that isn't an IP address only comes from the in-process test client."""
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return True


@dataclass(frozen=True)
class Limit:
    name: str
    count: int
    seconds: int


# Generous for one person at a dashboard, and far below what a script can send. Each is counted per signed-in
# account, or per address when signed out.
LIMITS = {
    "analyze": Limit("analyze", 30, 60),
    "search": Limit("search", 60, 60),
    "replay": Limit("replay", 30, 60),
    # Per address, whoever is signed in: these protect the accounts themselves.
    "signup": Limit("signup", 5, 3600),
    "login": Limit("login", 30, 600),
    "account_delete": Limit("account_delete", 5, 3600),
    "review": Limit("review", 120, 60),
    "feedback": Limit("feedback", 20, 3600),
}


def limit_for(method: str, path: str, query: str) -> Limit | None:
    if method == "POST":
        if path == "/api/cases/analyze":
            return LIMITS["analyze"]
        if path.startswith("/api/replay/"):
            return LIMITS["replay"]
        if path == "/api/auth/signup":
            return LIMITS["signup"]
        if path == "/api/auth/login":
            return LIMITS["login"]
        if path.startswith("/api/admin/"):
            return LIMITS["review"]
        if path.startswith("/api/cases/") and "/feedback" in path:
            return LIMITS["feedback"]
    if method == "DELETE" and path == "/api/auth/account":
        return LIMITS["account_delete"]
    if method == "GET" and path == "/api/cases" and ("q=" in query or "kind=" in query):
        return LIMITS["search"]
    return None


def limits_enabled() -> bool:
    return os.getenv("RATE_LIMITS", "on").strip().casefold() not in {"0", "false", "no", "off"}


class RateLimiter:
    """A sliding window per key, kept in SQLite so that limits survive a restart and are shared by workers."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        with self._connect() as connection:
            connection.execute("CREATE TABLE IF NOT EXISTS rate_events (bucket TEXT NOT NULL, at REAL NOT NULL)")
            connection.execute("CREATE INDEX IF NOT EXISTS rate_events_bucket ON rate_events (bucket, at)")

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=10)

    def allow(self, limit: Limit, who: str, now: float | None = None) -> tuple[bool, int]:
        """Count one request. Returns whether it is allowed and, when it isn't, how many seconds to wait."""
        now = time.time() if now is None else now
        bucket = f"{limit.name}:{who}"
        with self._lock, self._connect() as connection:
            connection.execute("DELETE FROM rate_events WHERE bucket = ? AND at <= ?", (bucket, now - limit.seconds))
            rows = connection.execute(
                "SELECT at FROM rate_events WHERE bucket = ? ORDER BY at", (bucket,)
            ).fetchall()
            if len(rows) >= limit.count:
                return False, max(1, int(rows[0][0] + limit.seconds - now) + 1)
            connection.execute("INSERT INTO rate_events (bucket, at) VALUES (?, ?)", (bucket, now))
        return True, 0

    def clear(self) -> None:
        with self._lock, self._connect() as connection:
            connection.execute("DELETE FROM rate_events")


def event(name: str, request: Request | None = None, **fields: object) -> None:
    """Log a security event. Never pass emails, passwords, tokens or submitted content."""
    parts = [f"event={name}"]
    if request is not None:
        parts.append(f"path={request.url.path}")
    parts += [f"{key}={value}" for key, value in fields.items()]
    security_log.warning(" ".join(parts))
