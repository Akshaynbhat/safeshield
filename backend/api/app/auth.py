"""Dashboard accounts: sign-up, sign-in and sessions, using only the standard library.

Passwords are hashed with scrypt, and a session token is stored only as its hash, so a copied
database gives neither. Passwords, tokens and email addresses are never logged. There is no
password reset, because that needs an email service.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading
import time
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator

from backend.api.app.security import client_ip, client_scheme, event

COOKIE_NAME = "ai_ps01_session"
SESSION_DAYS = 7
MIN_PASSWORD = 10
MAX_PASSWORD = 200
_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "maxmem": 64 * 1024 * 1024, "dklen": 32}
_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s.]+(\.[^@\s.]+)+$")
_MAX_FAILURES = 5
_MAX_FAILURES_PER_ADDRESS = 20
_LOCK_SECONDS = 15 * 60


ROLE_USER, ROLE_ADMIN = "user", "admin"


@dataclass(frozen=True)
class User:
    id: str
    email: str
    # "admin" may review every case (since 28 November 2026). Granted only from the command line, never over the API.
    role: str = ROLE_USER

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN


# Set per request by the middleware in main.py.
CURRENT_USER: ContextVar[User | None] = ContextVar("current_user", default=None)


def current_owner() -> str | None:
    user = CURRENT_USER.get()
    return user.id if user else None


def current_is_admin() -> bool:
    user = CURRENT_USER.get()
    return bool(user and user.is_admin)


def self_review_allowed() -> bool:
    """Whether an administrator may decide their own feedback, their own case, and training for a sample they verified.

    On by default since 29 November 2026, so one administrator can run the whole review. ADMIN_SELF_REVIEW=off brings back
    the two-person rule. Every self-review is marked as one in the audit log either way.
    """
    return os.getenv("ADMIN_SELF_REVIEW", "on").strip().casefold() not in {"0", "off", "false", "no"}


def auth_required() -> bool:
    """Set by whoever runs the server. Off keeps the offline demo working with no account."""
    return os.getenv("AUTH_REQUIRED", "").casefold() in {"1", "true", "yes"}


def signup_enabled() -> bool:
    return os.getenv("AUTH_SIGNUP_ENABLED", "true").casefold() not in {"0", "false", "no"}


def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# Checked when an address is unknown, so a wrong address takes as long as a wrong password.
_DUMMY_SALT = secrets.token_bytes(16)
_DUMMY_HASH = _hash_password("not a real password", _DUMMY_SALT)


class AuthStore:
    def __init__(self, path: str) -> None:
        self.path = path
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS login_failures (key TEXT PRIMARY KEY, count INTEGER NOT NULL, since REAL NOT NULL)"
            )
        # Adds the role column and the review tables; it copies a database holding data before changing it.
        from backend.api.app import migrations

        migrations.apply(path)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        return connection

    def create_user(self, email: str, password: str) -> User | None:
        """Return the new user, or None when the address is already taken."""
        salt = secrets.token_bytes(16)
        user = User(id=str(uuid4()), email=email)
        try:
            with self._connect() as connection:
                connection.execute(
                    "INSERT INTO users (id, email, salt, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
                    (user.id, email, salt, _hash_password(password, salt), datetime.now(UTC).isoformat()),
                )
        except sqlite3.IntegrityError:
            return None
        return user

    def check_password(self, email: str, password: str) -> User | None:
        with self._connect() as connection:
            row = connection.execute("SELECT id, email, salt, password_hash, role FROM users WHERE email = ?", (email,)).fetchone()
        if row is None:
            hmac.compare_digest(_hash_password(password, _DUMMY_SALT), _DUMMY_HASH)
            return None
        if not hmac.compare_digest(_hash_password(password, row["salt"]), row["password_hash"]):
            return None
        return User(id=row["id"], email=row["email"], role=row["role"] or ROLE_USER)

    def start_session(self, user: User) -> str:
        token = secrets.token_urlsafe(32)
        expires = datetime.now(UTC) + timedelta(days=SESSION_DAYS)
        with self._connect() as connection:
            connection.execute(
                "DELETE FROM sessions WHERE expires_at < ?", (datetime.now(UTC).isoformat(),)
            )
            connection.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                (_token_hash(token), user.id, expires.isoformat()),
            )
        return token

    def user_for_token(self, token: str | None) -> User | None:
        if not token:
            return None
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT users.id, users.email, users.role, sessions.expires_at FROM sessions
                JOIN users ON users.id = sessions.user_id WHERE sessions.token_hash = ?
                """,
                (_token_hash(token),),
            ).fetchone()
        if row is None or datetime.fromisoformat(row["expires_at"]) < datetime.now(UTC):
            return None
        return User(id=row["id"], email=row["email"], role=row["role"] or ROLE_USER)

    def end_session(self, token: str | None) -> None:
        if token:
            with self._connect() as connection:
                connection.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))

    def set_role(self, email: str, role: str) -> bool:
        """Grant or remove the reviewer role. Returns False when no account has that address."""
        if role not in (ROLE_USER, ROLE_ADMIN):
            raise ValueError(f"Unknown role {role!r}")
        with self._connect() as connection:
            changed = connection.execute("UPDATE users SET role = ? WHERE email = ?", (role, email.strip().casefold())).rowcount
        return changed > 0

    def reset_password(self, email: str, password: str) -> bool:
        """Set a new password and end every session of that account. Returns False when no account has that address."""
        salt = secrets.token_bytes(16)
        with self._connect() as connection:
            row = connection.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
            if row is None:
                return False
            connection.execute("UPDATE users SET salt = ?, password_hash = ? WHERE id = ?", (salt, _hash_password(password, salt), row["id"]))
            connection.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
        return True

    def delete_user(self, user_id: str) -> None:
        """Remove the account and every session it has (27 November 2026). Its cases are removed by the caller."""
        with self._connect() as connection:
            connection.execute("PRAGMA secure_delete = ON")
            connection.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            connection.execute("DELETE FROM users WHERE id = ?", (user_id,))


class _Throttle:
    """Slow password guessing.

    Since 27 November 2026 the counts are kept in the accounts database, so a restart doesn't clear them, and the
    table is never emptied wholesale: until then it was cleared once it held 10,000 entries, which let anyone able to
    send that many failures reset every lockout. Until attached to a store it counts in memory.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._memory: dict[str, tuple[int, float]] = {}
        self._store: AuthStore | None = None

    def attach(self, store: AuthStore) -> None:
        self._store = store

    def _read(self, key: str, now: float) -> tuple[int, float]:
        if self._store is None:
            count, since = self._memory.get(key, (0, now))
        else:
            with self._store._connect() as connection:
                row = connection.execute("SELECT count, since FROM login_failures WHERE key = ?", (key,)).fetchone()
            count, since = (row["count"], row["since"]) if row else (0, now)
        return (0, now) if now - since > _LOCK_SECONDS else (count, since)

    def _write(self, key: str, count: int, since: float, now: float) -> None:
        if self._store is None:
            self._memory[key] = (count, since)
            return
        with self._store._connect() as connection:
            connection.execute("DELETE FROM login_failures WHERE since < ?", (now - _LOCK_SECONDS,))
            connection.execute(
                "INSERT INTO login_failures (key, count, since) VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET count = excluded.count, since = excluded.since",
                (key, count, since),
            )

    def blocked(self, email: str, address: str) -> bool:
        now = time.time()
        with self._lock:
            return (
                self._read(f"e:{email}", now)[0] >= _MAX_FAILURES
                or self._read(f"a:{address}", now)[0] >= _MAX_FAILURES_PER_ADDRESS
            )

    def failed(self, email: str, address: str) -> None:
        now = time.time()
        with self._lock:
            for key in (f"e:{email}", f"a:{address}"):
                count, since = self._read(key, now)
                self._write(key, count + 1, since if count else now, now)

    def passed(self, email: str) -> None:
        with self._lock:
            if self._store is None:
                self._memory.pop(f"e:{email}", None)
            else:
                with self._store._connect() as connection:
                    connection.execute("DELETE FROM login_failures WHERE key = ?", (f"e:{email}",))

    def clear(self) -> None:
        with self._lock:
            self._memory.clear()
            if self._store is not None:
                with self._store._connect() as connection:
                    connection.execute("DELETE FROM login_failures")


THROTTLE = _Throttle()


class Credentials(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=MAX_PASSWORD)

    @field_validator("email")
    @classmethod
    def clean_email(cls, value: str) -> str:
        value = value.strip().casefold()
        if not _EMAIL.match(value):
            raise ValueError("Enter a valid email address")
        return value


class PasswordCheck(BaseModel):
    """The password again, before something that can't be undone."""

    password: str = Field(max_length=MAX_PASSWORD)


class AccountState(BaseModel):
    email: str | None = None
    auth_required: bool
    signup_enabled: bool
    # True for a reviewer. Added 28 November 2026.
    is_admin: bool = False


def build_router(store: AuthStore) -> APIRouter:
    router = APIRouter(prefix="/api/auth")
    THROTTLE.attach(store)

    def begin(request: Request, response: Response, user: User) -> AccountState:
        response.set_cookie(
            COOKIE_NAME,
            store.start_session(user),
            max_age=SESSION_DAYS * 24 * 3600,
            httponly=True,
            samesite="lax",
            # Also Secure whenever the page is served over HTTPS, not only when the setting is on (27 November 2026).
            secure=os.getenv("AUTH_COOKIE_SECURE", "").casefold() in {"1", "true", "yes"} or client_scheme(request) == "https",
            path="/",
        )
        return AccountState(email=user.email, auth_required=auth_required(), signup_enabled=signup_enabled(), is_admin=user.is_admin)

    @router.get("/me")
    def me(request: Request) -> AccountState:
        user = store.user_for_token(request.cookies.get(COOKIE_NAME))
        return AccountState(
            email=user.email if user else None,
            auth_required=auth_required(),
            signup_enabled=signup_enabled(),
            is_admin=bool(user and user.is_admin),
        )

    @router.post("/signup", status_code=201)
    def signup(credentials: Credentials, request: Request, response: Response) -> AccountState:
        if not signup_enabled():
            raise HTTPException(status_code=403, detail="Sign-up is turned off on this server.")
        if len(credentials.password) < MIN_PASSWORD:
            raise HTTPException(status_code=422, detail=f"Use a password of at least {MIN_PASSWORD} characters.")
        # The administrator's address is kept for the administrator (1 December 2026): signing it up first would otherwise
        # be a way in. The answer is the one a taken address gets.
        if reserved_admin_email() == credentials.email:
            event("signup_reserved_refused", request)
            raise HTTPException(status_code=409, detail="An account with this email already exists.")
        user = store.create_user(credentials.email, credentials.password)
        if user is None:
            raise HTTPException(status_code=409, detail="An account with this email already exists.")
        event("signup", request, user=user.id)
        return begin(request, response, user)

    @router.post("/login")
    def login(credentials: Credentials, request: Request, response: Response) -> AccountState:
        address = client_ip(request)
        if THROTTLE.blocked(credentials.email, address):
            event("login_locked", request)
            raise HTTPException(status_code=429, detail="Too many failed tries. Wait 15 minutes, then try again.")
        user = store.check_password(credentials.email, credentials.password)
        if user is None:
            THROTTLE.failed(credentials.email, address)
            event("login_failed", request)
            raise HTTPException(status_code=401, detail="That email and password don't match.")
        THROTTLE.passed(credentials.email)
        return begin(request, response, user)

    @router.post("/logout")
    def logout(request: Request, response: Response) -> AccountState:
        store.end_session(request.cookies.get(COOKIE_NAME))
        response.delete_cookie(COOKIE_NAME, path="/")
        return AccountState(auth_required=auth_required(), signup_enabled=signup_enabled())

    return router


# A sample administrator for local demos. Never made automatically: only ``seed-demo-admin`` creates it, on the machine
# where it is run, as anyone who reads this public repository knows the password. Don't run it on a shared deployment.
DEMO_ADMIN_EMAIL = "admin@123.example"
DEMO_ADMIN_PASSWORD = "adminadmin"


def seed_demo_admin(store: AuthStore, email: str = DEMO_ADMIN_EMAIL, password: str = DEMO_ADMIN_PASSWORD) -> str:
    """Create the sample administrator if it is missing and give it the admin role. Returns what was done."""
    email = Credentials.clean_email(email)
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"Use a password of at least {MIN_PASSWORD} characters.")
    created = store.create_user(email, password) is not None
    store.set_role(email, ROLE_ADMIN)
    return "created" if created else "already existed (password unchanged)"


def reserved_admin_email() -> str | None:
    """ADMIN_EMAIL, cleaned, when the server sets one. Nobody can sign up with it."""
    value = os.getenv("ADMIN_EMAIL", "").strip()
    if not value:
        return None
    try:
        return Credentials.clean_email(value)
    except ValueError:
        return None


def ensure_admin(store: AuthStore, email: str, password: str) -> str:
    """Make sure the deployment's administrator exists, holds ``password`` and has the admin role (deploy/start.sh).

    Since 1 December 2026 an existing account with that address is given ``password`` and signed out everywhere when its
    password differs: until then it kept its own, so whoever signed the address up first became the administrator.
    """
    email = Credentials.clean_email(email)
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"Use a password of at least {MIN_PASSWORD} characters.")
    if store.create_user(email, password) is not None:
        outcome = "created"
    elif store.check_password(email, password) is not None:
        outcome = "already existed"
    else:
        store.reset_password(email, password)
        event("admin_password_reset")
        outcome = "already existed with another password: reset to ADMIN_PASSWORD and signed out everywhere"
    store.set_role(email, ROLE_ADMIN)
    return outcome


def main() -> None:
    """``python -m backend.api.app.auth grant-admin someone@example.com [--db cases.db]``, ``revoke-admin``, or
    ``seed-demo-admin`` (local demos only: admin@123.example / adminadmin)."""
    import argparse

    parser = argparse.ArgumentParser(description="Give an existing account the reviewer role, take it away, or make the demo admin.")
    parser.add_argument("command", choices=("grant-admin", "revoke-admin", "seed-demo-admin"))
    parser.add_argument("email", nargs="?")
    parser.add_argument("--db", default=os.getenv("CASE_STORE_PATH", "cases.db"))
    args = parser.parse_args()
    store = AuthStore(args.db)
    if args.command == "seed-demo-admin":
        print(f"Demo admin {DEMO_ADMIN_EMAIL} {seed_demo_admin(store, args.email or DEMO_ADMIN_EMAIL)}. "
              "Local demos only: the password is public.")
        event("role_changed", role=ROLE_ADMIN)
        return
    if not args.email:
        parser.error("grant-admin and revoke-admin need an email address.")
    role = ROLE_ADMIN if args.command == "grant-admin" else ROLE_USER
    if not store.set_role(args.email, role):
        raise SystemExit("No account has that address. Sign up in the dashboard first.")
    event("role_changed", role=role)
    print(f"Role set to {role}.")


if __name__ == "__main__":
    main()
