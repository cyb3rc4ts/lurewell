"""REST API, version 1."""

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from ..db import repository
from ..db.models import AuditRow, Base, EventRow, UserRow
from . import services
from .auth import COOKIE, Principal, Role, require

router = APIRouter(prefix="/api/v1")
Viewer = Annotated[Principal, Depends(require(Role.VIEWER))]
Analyst = Annotated[Principal, Depends(require(Role.ANALYST))]
Admin = Annotated[Principal, Depends(require(Role.ADMIN))]
Limit = Annotated[int, Query(ge=1, le=200)]
Offset = Annotated[int, Query(ge=0, le=100_000)]
RowId = Annotated[int, Path(ge=1, le=2_147_483_647)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Credentials(Strict):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class NewUser(Credentials):
    role: Role


class UserChange(Strict):
    role: Role
    active: bool


class SettingsBody(Strict):
    retention_days: int = Field(ge=1, le=3650)
    disabled_rules: list[str] = Field(max_length=100)


def as_dict(row: Base) -> dict[str, Any]:
    return {
        c.name: getattr(row, c.name) for c in row.__table__.columns if c.name != "password_hash"
    }


def set_cookie(request: Request, response: Response, token: str) -> None:
    response.set_cookie(
        COOKIE,
        token,
        httponly=True,
        samesite="strict",
        secure=request.app.state.settings.cookie_secure,
    )


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@router.post("/login")
def login(request: Request, response: Response, body: Credentials) -> dict[str, str]:
    token, csrf = services.login(request, body.username, body.password)
    set_cookie(request, response, token)
    return {"csrf_token": csrf}


@router.post("/logout", status_code=204)
def logout(request: Request, user: Viewer) -> None:
    services.logout(request, user)


@router.get("/me")
def me(user: Viewer) -> dict[str, str]:
    return {"username": user.username, "role": user.role, "csrf_token": user.csrf}


@router.get("/events")
def events(
    request: Request,
    _: Viewer,
    type: str | None = None,
    service: str | None = None,
    source: str | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: Limit = 50,
    offset: Offset = 0,
) -> list[dict[str, Any]]:
    # Times without a zone are read as UTC.
    since, until = (t.replace(tzinfo=t.tzinfo or UTC) if t else None for t in (since, until))
    wanted = repository.EventFilter(type, service, source, q, since, until)
    with request.app.state.sessions() as db:
        return [as_dict(r) for r in repository.find_events(db, wanted, limit, offset)]


@router.get("/events/{row_id}")
def event(request: Request, _: Viewer, row_id: RowId) -> dict[str, Any]:
    with request.app.state.sessions() as db:
        row = db.get(EventRow, row_id)
        if row is None:
            raise HTTPException(404, "No such event")
        return as_dict(row)


@router.get("/alerts")
def alerts(
    request: Request,
    _: Viewer,
    severity: str | None = None,
    limit: Limit = 50,
    offset: Offset = 0,
) -> list[dict[str, Any]]:
    with request.app.state.sessions() as db:
        return [as_dict(r) for r in repository.find_alerts(db, severity, limit, offset)]


@router.post("/alerts/{alert_id}/ack", status_code=204)
def acknowledge(request: Request, user: Analyst, alert_id: RowId) -> None:
    with request.app.state.sessions.begin() as db:
        services.acknowledge(db, user, alert_id)


@router.get("/stats")
def stats(request: Request, _: Viewer) -> dict[str, Any]:
    with request.app.state.sessions() as db:
        return repository.statistics(db)


@router.get("/settings")
def get_settings(request: Request, _: Admin) -> dict[str, Any]:
    with request.app.state.sessions() as db:
        days, disabled = services.read_settings(request, db)
    rules = [r.model_dump(mode="json") for r in request.app.state.rules]
    return {"retention_days": days, "disabled_rules": disabled, "rules": rules}


@router.put("/settings", status_code=204)
def put_settings(request: Request, user: Admin, body: SettingsBody) -> None:
    services.save_settings(request, user, body.retention_days, body.disabled_rules)


@router.get("/users")
def users(request: Request, _: Admin) -> list[dict[str, Any]]:
    with request.app.state.sessions() as db:
        return [as_dict(r) for r in db.scalars(select(UserRow).order_by(UserRow.username))]


@router.post("/users", status_code=201)
def add_user(request: Request, user: Admin, body: NewUser) -> dict[str, Any]:
    try:
        with request.app.state.sessions.begin() as db:
            row = services.create_user(db, body.username, body.password, body.role)
            repository.audit(db, user.username, "user.create", f"{body.username} {body.role}")
            return as_dict(row)
    except ValueError as error:
        raise HTTPException(422, str(error)) from error


@router.patch("/users/{user_id}", status_code=204)
def change_user(request: Request, user: Admin, user_id: RowId, body: UserChange) -> None:
    with request.app.state.sessions.begin() as db:
        services.update_user(db, user, user_id, body.role, body.active)


@router.get("/audit")
def audit_log(
    request: Request, _: Admin, limit: Limit = 100, offset: Offset = 0
) -> list[dict[str, Any]]:
    query = select(AuditRow).order_by(AuditRow.id.desc()).limit(limit).offset(offset)
    with request.app.state.sessions() as db:
        return [as_dict(r) for r in db.scalars(query)]


@router.get("/openapi.json")
def openapi(request: Request, _: Viewer) -> dict[str, Any]:
    return request.app.openapi()  # type: ignore[no-any-return]
