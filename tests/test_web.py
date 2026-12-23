import os
from datetime import timedelta

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from fastapi.testclient import TestClient
from sqlalchemy import select

from lurewell.core.events import Event, EventType
from lurewell.db import repository
from lurewell.db.database import alembic_config, make_engine, upgrade
from lurewell.db.models import AuditRow, Base, EventRow, SessionRow, utcnow
from lurewell.ingest.normaliser import parse_line
from lurewell.ingest.service import IngestSettings, build_reader, open_database
from lurewell.web import services
from lurewell.web.admin import main as admin
from lurewell.web.app import create_app
from lurewell.web.auth import Role
from lurewell.web.config import WebSettings

PASSWORD = "correct-horse-battery"


@pytest.fixture
def url(tmp_path):
    url = os.environ.get("HP_TEST_DATABASE_URL") or f"sqlite:///{(tmp_path / 't.db').as_posix()}"
    command.downgrade(alembic_config(url), "base")
    upgrade(url)
    return url


@pytest.fixture
def app(url):
    app = create_app(WebSettings(database_url=url))
    with app.state.sessions.begin() as db:
        for role in Role:
            services.create_user(db, f"{role}-user", PASSWORD, role)
    yield app
    app.state.sessions.kw["bind"].dispose()


def client(app, role=None):
    browser = TestClient(app, base_url="https://localhost")
    if role:
        body = {"username": f"{role}-user", "password": PASSWORD}
        response = browser.post("/api/v1/login", json=body)
        assert response.status_code == 200
        browser.headers["x-csrf-token"] = response.json()["csrf_token"]
    return browser


def event(number=0, **details):
    return Event(
        event_id=f"e{number}",
        type=EventType.AUTH_ATTEMPT,
        service="ssh",
        session_id="s",
        source_ip="192.0.2.1",
        source_port=1,
        details=details,
    )


def test_migration_matches_models(url):
    engine = make_engine(url)
    with engine.connect() as connection:
        assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
    engine.dispose()


def test_anonymous_access_is_refused(app):
    anonymous = client(app)
    for path in ("events", "alerts", "stats", "users", "settings", "audit", "openapi.json"):
        assert anonymous.get(f"/api/v1/{path}").status_code == 401
    for path in ("/", "/events", "/users"):
        response = anonymous.get(path, follow_redirects=False)
        assert (response.status_code, response.headers["location"]) == (303, "/login")


def test_dashboard_login_and_every_page(app):
    with app.state.sessions.begin() as db:
        repository.add_events(db, [event(username="<script>alert(1)</script>")])
    browser = client(app)
    form = {"username": "admin-user", "password": PASSWORD}
    response = browser.post("/login", data=form, follow_redirects=False)
    assert response.status_code == 303
    cookie = response.headers["set-cookie"].lower()
    assert all(flag in cookie for flag in ("httponly", "secure", "samesite=strict"))
    for path in ("/", "/events?q=script&since=2000-01-01T00:00", "/alerts?severity=high",
                 "/settings", "/users", "/audit", "/account", "/static/app.css"):  # fmt: skip
        page = browser.get(path)
        assert page.status_code == 200, path
        assert "default-src 'none'" in page.headers["content-security-policy"]
    row = browser.get("/api/v1/events").json()[0]
    detail = browser.get(f"/events/{row['id']}").text
    assert "<script>alert" not in detail and "&lt;script&gt;" in detail


def test_roles_are_enforced(app):
    viewer, analyst = client(app, "viewer"), client(app, "analyst")
    assert viewer.get("/api/v1/events").status_code == 200
    assert viewer.get("/api/v1/users").status_code == 403
    assert viewer.post("/api/v1/alerts/1/ack").status_code == 403
    assert analyst.post("/api/v1/alerts/1/ack").status_code == 404
    assert analyst.get("/settings").status_code == 403
    body = {"retention_days": 7, "disabled_rules": []}
    assert analyst.put("/api/v1/settings", json=body).status_code == 403


def test_csrf_origin_host_and_body_limits(app):
    admin_client = client(app, "admin")
    body = {"retention_days": 7, "disabled_rules": ["long-session"]}
    bad = {"x-csrf-token": "wrong"}
    assert admin_client.put("/api/v1/settings", json=body, headers=bad).status_code == 403
    foreign = {"origin": "https://evil.example"}
    assert admin_client.put("/api/v1/settings", json=body, headers=foreign).status_code == 403
    assert admin_client.put("/api/v1/settings", json=body).status_code == 204
    assert admin_client.get("/api/v1/settings").json()["retention_days"] == 7
    assert admin_client.get("/", headers={"host": "evil.example"}).status_code == 400
    assert admin_client.post("/login", content=b"x" * 70_000).status_code == 413
    unknown = {"retention_days": 7, "disabled_rules": ["nope"]}
    assert admin_client.put("/api/v1/settings", json=unknown).status_code == 422


def test_login_is_throttled_and_audited(app):
    anonymous = client(app)
    wrong = {"username": "admin-user", "password": "wrong-password-value"}
    codes = [anonymous.post("/api/v1/login", json=wrong).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]
    with app.state.sessions() as db:
        actions = list(db.scalars(select(AuditRow.action)))
        details = " ".join(db.scalars(select(AuditRow.detail)))
    assert actions.count("login.failure") == 5
    assert "wrong-password" not in details


def test_sessions_end_on_logout_expiry_and_account_change(app):
    viewer, admin_client = client(app, "viewer"), client(app, "admin")
    ids = {u["username"]: u["id"] for u in admin_client.get("/api/v1/users").json()}
    change = {"role": "viewer", "active": False}
    assert admin_client.patch(f"/api/v1/users/{ids['admin-user']}", json=change).status_code == 400
    assert admin_client.patch(f"/api/v1/users/{ids['viewer-user']}", json=change).status_code == 204
    assert viewer.get("/api/v1/me").status_code == 401
    analyst = client(app, "analyst")
    with app.state.sessions.begin() as db:
        for row in db.scalars(select(SessionRow)):
            row.last_seen = utcnow() - timedelta(hours=1)
    assert analyst.get("/api/v1/me").status_code == 401
    analyst = client(app, "analyst")
    assert analyst.post("/api/v1/logout").status_code == 204
    assert analyst.get("/api/v1/me").status_code == 401


def test_user_creation_hides_hashes(app):
    admin_client = client(app, "admin")
    new = {"username": "second", "password": PASSWORD, "role": "viewer"}
    response = admin_client.post("/api/v1/users", json=new)
    assert response.status_code == 201 and "password_hash" not in response.json()
    assert admin_client.post("/api/v1/users", json=new).status_code == 422


def test_ingest_stores_events_alerts_and_applies_retention(url, tmp_path):
    spool = tmp_path / "data" / "spool"
    spool.mkdir(parents=True)
    lines = "".join(event(i).model_dump_json() + "\n" for i in range(6))
    (spool / "events.jsonl").write_text(lines, encoding="utf-8")
    settings = IngestSettings(data_dir=tmp_path / "data", database_url=url)
    sessions = open_database(settings)
    assert sessions
    assert build_reader(settings, sessions).run_once() == 6
    (tmp_path / "data" / "state" / "offsets.json").unlink()  # force a replay
    build_reader(settings, sessions).run_once()
    with sessions.begin() as db:
        stats = repository.statistics(db)
        assert stats["total_events"] == 6 and stats["severities"] == {"high": 1}
        wanted = repository.EventFilter(q="%", source="192.0.2.1")
        assert repository.find_events(db, wanted, 10, 0) == []
        db.scalars(select(EventRow)).first().timestamp = utcnow() - timedelta(days=40)
        db.flush()
        repository.purge(db, 30)
        assert repository.statistics(db)["total_events"] == 5
    sessions.kw["bind"].dispose()


def test_values_a_database_would_reject_are_filtered():
    scoped = event().model_dump_json().replace("192.0.2.1", "fe80::1%" + "x" * 200)
    assert parse_line(scoped.encode()).source_ip == "fe80::1"
    infinite = event(n=1.5).model_dump_json().replace("1.5", "Infinity")
    assert parse_line(infinite.encode()) is None


def test_admin_command(url, monkeypatch, capsys):
    import io

    monkeypatch.setenv("HP_DATABASE_URL", url)
    admin(["init-db"])
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    admin(["create-user", "cli-admin", "--role", "admin", "--password-stdin"])
    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    with pytest.raises(SystemExit):
        admin(["set-password", "cli-admin", "--password-stdin"])
    assert PASSWORD not in capsys.readouterr().out


def test_hostile_input_gives_no_server_error(app):
    anonymous = client(app)
    nul = {"username": "a\x00b", "password": PASSWORD}
    assert anonymous.post("/api/v1/login", json=nul).status_code == 401
    admin_client = client(app, "admin")
    assert admin_client.get("/api/v1/events?q=%00").status_code == 400
    assert admin_client.get(f"/api/v1/events/{10**20}").status_code == 422
    assert admin_client.get(f"/events/{10**20}").status_code == 422


def test_large_batches_are_stored(app):
    with app.state.sessions.begin() as db:
        repository.add_events(db, [event(i) for i in range(2500)])
    with app.state.sessions.begin() as db:
        repository.add_events(db, [event(i) for i in range(2600)])
    with app.state.sessions() as db:
        assert repository.statistics(db)["total_events"] == 2600
