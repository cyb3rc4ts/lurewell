"""Operations shared by the API, the dashboard and the command line."""

import re

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..core.events import clean
from ..db import repository
from ..db.models import AlertRow, SessionRow, UserRow
from . import auth
from .auth import Principal, Role


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def login(request: Request, username: str, password: str) -> tuple[str, str]:
    """Return ``(session token, csrf token)`` or raise 401/429."""
    auth.check_origin(request)
    app, ip, username = request.app.state, client_ip(request), clean(username, 64)
    if app.throttle.blocked(ip, username):
        raise HTTPException(429, "Too many failed attempts; try again later")
    with app.sessions.begin() as db:
        user = db.scalar(select(UserRow).where(UserRow.username == username))
        valid = auth.verify_password(user.password_hash if user else None, password)
        if user and valid and user.active:
            repository.audit(db, username, "login.success", ip=ip)
            return auth.create_session(db, user, app.settings.session_hours)
        app.throttle.failed(ip, username)
        repository.audit(db, username, "login.failure", ip=ip)
    raise HTTPException(401, "Invalid username or password")


def logout(request: Request, user: Principal) -> None:
    with request.app.state.sessions.begin() as db:
        row = db.get(SessionRow, user.token_hash)
        if row:
            db.delete(row)
        repository.audit(db, user.username, "logout", ip=client_ip(request))


def create_user(db: Session, username: str, password: str, role: Role) -> UserRow:
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username):
        raise ValueError("username: 3 to 64 letters, digits, dot, dash or underscore")
    if db.scalar(select(UserRow.id).where(UserRow.username == username)) is not None:
        raise ValueError("username already exists")
    user = UserRow(username=username, password_hash=auth.hash_password(password), role=str(role))
    db.add(user)
    db.flush()
    return user


def update_user(db: Session, actor: Principal, user_id: int, role: Role, active: bool) -> None:
    user = db.get(UserRow, user_id)
    if user is None:
        raise HTTPException(404, "No such user")
    if user.id == actor.user_id:
        raise HTTPException(400, "You cannot change your own role or status")
    user.role, user.active = str(role), active
    auth.end_sessions(db, user.id)
    repository.audit(db, actor.username, "user.update", f"{user.username} {role} active={active}")


def change_password(db: Session, user: Principal, current: str, new: str) -> None:
    row = db.get_one(UserRow, user.user_id)
    if not auth.verify_password(row.password_hash, current):
        raise ValueError("current password is wrong")
    row.password_hash = auth.hash_password(new)
    auth.end_sessions(db, row.id)
    repository.audit(db, user.username, "password.change")


def acknowledge(db: Session, user: Principal, alert_id: int) -> None:
    alert = db.get(AlertRow, alert_id)
    if alert is None:
        raise HTTPException(404, "No such alert")
    alert.acknowledged_by = user.username
    repository.audit(db, user.username, "alert.acknowledge", str(alert_id))


def save_settings(
    request: Request, user: Principal, retention_days: int, disabled_rules: list[str]
) -> None:
    known = {rule.id for rule in request.app.state.rules}
    if not 1 <= retention_days <= 3650 or not set(disabled_rules) <= known:
        raise HTTPException(422, "Invalid retention period or unknown rule")
    with request.app.state.sessions.begin() as db:
        repository.set_setting(db, "retention_days", retention_days)
        repository.set_setting(db, "disabled_rules", sorted(set(disabled_rules)))
        detail = f"retention_days={retention_days} disabled={sorted(disabled_rules)}"
        repository.audit(db, user.username, "settings.update", detail, client_ip(request))


def read_settings(request: Request, db: Session) -> tuple[int, list[str]]:
    default = request.app.state.settings.retention_days
    return (
        repository.get_setting(db, "retention_days", default),
        repository.get_setting(db, "disabled_rules", []),
    )
