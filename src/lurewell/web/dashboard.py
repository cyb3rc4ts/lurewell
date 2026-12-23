"""Server-rendered dashboard. No JavaScript."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import select

from ..db import repository
from ..db.models import AuditRow, EventRow, UserRow
from . import services
from .api import RowId, set_cookie
from .auth import COOKIE, Principal, Role, require

router = APIRouter(include_in_schema=False)
templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
Viewer = Annotated[Principal, Depends(require(Role.VIEWER))]
Analyst = Annotated[Principal, Depends(require(Role.ANALYST))]
Admin = Annotated[Principal, Depends(require(Role.ADMIN))]
Page = Annotated[int, Query(ge=1, le=1000)]
PAGE_SIZE = 50


def page(
    request: Request, name: str, user: Principal | None, status: int = 200, **context: Any
) -> Response:
    context["user"] = user
    return templates.TemplateResponse(request, name, context, status_code=status)


def redirect(path: str) -> RedirectResponse:
    return RedirectResponse(path, status_code=303)


def parse_time(value: str) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise HTTPException(422, "Invalid date") from error
    return parsed.replace(tzinfo=parsed.tzinfo or UTC)


@router.get("/login")
def login_form(request: Request) -> Response:
    return page(request, "login.html", None)


@router.post("/login")
def login(
    request: Request,
    username: Annotated[str, Form()] = "",
    password: Annotated[str, Form()] = "",
) -> Response:
    try:
        token, _ = services.login(request, username, password)
    except HTTPException as error:
        return page(request, "login.html", None, error.status_code, error=error.detail)
    response = redirect("/")
    set_cookie(request, response, token)
    return response


@router.post("/logout")
def logout(request: Request, user: Viewer) -> Response:
    services.logout(request, user)
    response = redirect("/login")
    response.delete_cookie(COOKIE)
    return response


@router.get("/")
def overview(request: Request, user: Viewer) -> Response:
    with request.app.state.sessions() as db:
        stats = repository.statistics(db)
        recent = repository.find_events(db, repository.EventFilter(), 10, 0)
        alerts = repository.find_alerts(db, limit=5)
    peak = max([p["connections"] for p in stats["timeline"]] + [1])
    return page(
        request, "overview.html", user, stats=stats, recent=recent, alerts=alerts, peak=peak
    )


@router.get("/events")
def events(
    request: Request,
    user: Viewer,
    type: str = "",
    service: str = "",
    source: str = "",
    q: Annotated[str, Query(max_length=100)] = "",
    since: str = "",
    until: str = "",
    number: Page = 1,
) -> Response:
    wanted = repository.EventFilter(type, service, source, q, parse_time(since), parse_time(until))
    with request.app.state.sessions() as db:
        rows = repository.find_events(db, wanted, PAGE_SIZE, (number - 1) * PAGE_SIZE)
    form = {
        "type": type,
        "service": service,
        "source": source,
        "q": q,
        "since": since,
        "until": until,
    }
    return page(
        request,
        "events.html",
        user,
        rows=rows,
        form=form,
        number=number,
        more=len(rows) == PAGE_SIZE,
        query=urlencode(form),
    )


@router.get("/events/{row_id}")
def event(request: Request, user: Viewer, row_id: RowId) -> Response:
    with request.app.state.sessions() as db:
        row = db.get(EventRow, row_id)
    if row is None:
        raise HTTPException(404, "No such event")
    return page(request, "event.html", user, row=row)


@router.get("/alerts")
def alerts(request: Request, user: Viewer, severity: str = "", number: Page = 1) -> Response:
    with request.app.state.sessions() as db:
        rows = repository.find_alerts(db, severity, PAGE_SIZE, (number - 1) * PAGE_SIZE)
    return page(
        request,
        "alerts.html",
        user,
        rows=rows,
        severity=severity,
        number=number,
        more=len(rows) == PAGE_SIZE,
    )


@router.post("/alerts/{alert_id}/ack")
def acknowledge(request: Request, user: Analyst, alert_id: RowId) -> Response:
    with request.app.state.sessions.begin() as db:
        services.acknowledge(db, user, alert_id)
    return redirect("/alerts")


@router.get("/settings")
def settings_form(request: Request, user: Admin) -> Response:
    with request.app.state.sessions() as db:
        days, disabled = services.read_settings(request, db)
    return page(
        request,
        "settings.html",
        user,
        days=days,
        disabled=disabled,
        rules=request.app.state.rules,
    )


@router.post("/settings")
def save_settings(
    request: Request,
    user: Admin,
    retention_days: Annotated[int, Form()],
    enabled: Annotated[list[str] | None, Form()] = None,
) -> Response:
    disabled = [r.id for r in request.app.state.rules if r.id not in (enabled or [])]
    services.save_settings(request, user, retention_days, disabled)
    return redirect("/settings")


def users_page(request: Request, user: Principal, error: str = "") -> Response:
    with request.app.state.sessions() as db:
        rows = list(db.scalars(select(UserRow).order_by(UserRow.username)))
    status = 422 if error else 200
    return page(request, "users.html", user, status, rows=rows, roles=list(Role), error=error)


@router.get("/users")
def users(request: Request, user: Admin) -> Response:
    return users_page(request, user)


@router.post("/users")
def add_user(
    request: Request,
    user: Admin,
    username: Annotated[str, Form()],
    password: Annotated[str, Form()],
    role: Annotated[Role, Form()],
) -> Response:
    try:
        with request.app.state.sessions.begin() as db:
            services.create_user(db, username, password, role)
            repository.audit(db, user.username, "user.create", f"{username} {role}")
    except ValueError as error:
        return users_page(request, user, str(error))
    return redirect("/users")


@router.post("/users/{user_id}")
def change_user(
    request: Request,
    user: Admin,
    user_id: RowId,
    role: Annotated[Role, Form()],
    active: Annotated[bool, Form()] = False,
) -> Response:
    with request.app.state.sessions.begin() as db:
        services.update_user(db, user, user_id, role, active)
    return redirect("/users")


@router.get("/audit")
def audit_log(request: Request, user: Admin) -> Response:
    with request.app.state.sessions() as db:
        rows = list(db.scalars(select(AuditRow).order_by(AuditRow.id.desc()).limit(200)))
    return page(request, "audit.html", user, rows=rows)


@router.get("/account")
def account(request: Request, user: Viewer) -> Response:
    return page(request, "account.html", user)


@router.post("/account")
def change_password(
    request: Request,
    user: Viewer,
    current: Annotated[str, Form()],
    new: Annotated[str, Form()],
) -> Response:
    try:
        with request.app.state.sessions.begin() as db:
            services.change_password(db, user, current, new)
    except ValueError as error:
        return page(request, "account.html", user, 422, error=str(error))
    return redirect("/login")
