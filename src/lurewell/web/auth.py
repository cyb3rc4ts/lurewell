"""Passwords, server-side sessions, roles, CSRF and login throttling."""

import hashlib
import hmac
import secrets
import time
from collections import deque
from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError
from fastapi import HTTPException, Request
from sqlalchemy import delete, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..db.models import SessionRow, UserRow, utcnow

COOKIE = "lurewell_session"
MIN_PASSWORD = 12
MAX_PASSWORD = 256
_hasher = PasswordHasher()
_DUMMY_HASH = _hasher.hash("timing-equaliser-not-a-password")


class Role(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"


RANK = {Role.VIEWER: 0, Role.ANALYST: 1, Role.ADMIN: 2}


class NotAuthenticated(Exception):
    pass


@dataclass(frozen=True)
class Principal:
    user_id: int
    username: str
    role: Role
    csrf: str
    token_hash: str

    def can(self, role: str) -> bool:
        return RANK[self.role] >= RANK[Role(role)]


def hash_password(password: str) -> str:
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise ValueError(f"password must be {MIN_PASSWORD} to {MAX_PASSWORD} characters")
    return _hasher.hash(password)


def verify_password(stored: str | None, password: str) -> bool:
    """Verify in similar time whether or not the account exists."""
    try:
        _hasher.verify(stored or _DUMMY_HASH, password[:MAX_PASSWORD])
    except (Argon2Error, InvalidHashError):
        return False
    return stored is not None


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class LoginThrottle:
    """Count recent failures in memory, with bounded size. Fails closed when full."""

    WINDOW = 900.0
    MAX_KEYS = 10_000

    def __init__(self) -> None:
        self._failures: dict[str, deque[float]] = {}

    def _recent(self, key: str) -> int:
        now = time.monotonic()
        window = self._failures.get(key, deque())
        while window and now - window[0] > self.WINDOW:
            window.popleft()
        if not window:
            self._failures.pop(key, None)
        return len(window)

    def blocked(self, ip: str, username: str) -> bool:
        if len(self._failures) >= self.MAX_KEYS:
            for key in list(self._failures):
                self._recent(key)
            if len(self._failures) >= self.MAX_KEYS:
                return True
        return self._recent(ip) >= 20 or self._recent(f"{ip}|{username}") >= 5

    def failed(self, ip: str, username: str) -> None:
        for key in (ip, f"{ip}|{username}"):
            self._failures.setdefault(key, deque(maxlen=20)).append(time.monotonic())


def check_origin(request: Request) -> None:
    """Refuse cross-site form posts, including login forgery."""
    origin = request.headers.get("origin")
    if origin and urlsplit(origin).netloc != request.headers.get("host"):
        raise HTTPException(403, "Cross-origin request refused")


def create_session(db: Session, user: UserRow, hours: int) -> tuple[str, str]:
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    now = utcnow()
    db.add(
        SessionRow(
            token_hash=_digest(token),
            user_id=user.id,
            csrf=csrf,
            last_seen=now,
            expires=now + timedelta(hours=hours),
        )
    )
    return token, csrf


def end_sessions(db: Session, user_id: int) -> None:
    db.execute(delete(SessionRow).where(SessionRow.user_id == user_id))


def current_user(request: Request) -> Principal:
    token = request.cookies.get(COOKIE)
    if not token:
        raise NotAuthenticated
    settings = request.app.state.settings
    with request.app.state.sessions.begin() as db:
        row = db.execute(
            select(SessionRow, UserRow)
            .join(UserRow, UserRow.id == SessionRow.user_id)
            .where(SessionRow.token_hash == _digest(token))
        ).first()
        if row is None:
            raise NotAuthenticated
        session, user = row
        now = utcnow()
        idle = timedelta(minutes=settings.session_idle_minutes)
        if not user.active or now >= session.expires or now - session.last_seen > idle:
            raise NotAuthenticated
        session.last_seen = now
        return Principal(user.id, user.username, Role(user.role), session.csrf, session.token_hash)


def require(role: Role):  # type: ignore[no-untyped-def]
    """Dependency: a signed-in user with at least ``role``; CSRF-checked when unsafe."""

    async def dependency(request: Request) -> Principal:
        user = await run_in_threadpool(current_user, request)
        if request.method not in ("GET", "HEAD"):
            check_origin(request)
            sent = request.headers.get("x-csrf-token")
            if sent is None and "form" in request.headers.get("content-type", ""):
                sent = str((await request.form()).get("csrf", ""))
            if not sent or not hmac.compare_digest(sent.encode(), user.csrf.encode()):
                raise HTTPException(403, "CSRF token missing or invalid")
        if not user.can(role):
            raise HTTPException(403, "Insufficient role")
        return user

    return dependency
