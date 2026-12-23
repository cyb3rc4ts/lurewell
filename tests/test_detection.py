from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from lurewell.core.events import Event, EventType
from lurewell.detection.engine import DetectionEngine
from lurewell.detection.rules import Rule, load_rules

START = datetime(2026, 1, 1, tzinfo=UTC)


def make(kind, second=0, ip="192.0.2.1", service="http", **details):
    return Event(
        type=kind,
        service=service,
        session_id="s",
        source_ip=ip,
        source_port=1,
        timestamp=START + timedelta(seconds=second),
        details=details,
    )


def fired(events):
    engine = DetectionEngine(load_rules())
    return [alert.rule_id for event in events for alert in engine.process(event)]


def test_bruteforce_fires_once_per_window():
    events = [make(EventType.AUTH_ATTEMPT, i) for i in range(12)]
    assert fired(events) == ["auth-bruteforce"]


def test_slow_attempts_and_separate_sources_do_not_fire():
    assert fired([make(EventType.AUTH_ATTEMPT, i * 30) for i in range(10)]) == []
    assert fired([make(EventType.AUTH_ATTEMPT, i, f"192.0.2.{i}") for i in range(10)]) == []


@pytest.mark.parametrize(
    ("rule_id", "events"),
    [
        ("connection-burst", [make(EventType.CONNECTION_OPENED, i) for i in range(20)]),
        ("path-scan", [make(EventType.HTTP_REQUEST, i, path=f"/{i}") for i in range(10)]),
        ("repeated-request", [make(EventType.HTTP_REQUEST, i, path="/a") for i in range(15)]),
        ("sensitive-path", [make(EventType.HTTP_REQUEST, path="/app/.ENV")]),
        ("protocol-anomaly", [make(EventType.PROTOCOL_ERROR, i) for i in range(5)]),
        ("long-session", [make(EventType.CONNECTION_CLOSED, duration_seconds=16.0)]),
        (
            "multi-service-probe",
            [
                make(EventType.CONNECTION_OPENED, 0),
                make(EventType.CONNECTION_OPENED, 1, service="ssh"),
            ],
        ),
    ],
)
def test_each_default_rule(rule_id, events):
    assert fired(events) == [rule_id]


def test_memory_is_bounded():
    engine = DetectionEngine(load_rules(), max_keys=5)
    for i in range(50):
        engine.process(make(EventType.AUTH_ATTEMPT, ip=f"192.0.2.{i}"))
    assert len(engine._states) == 5


def test_invalid_rules_are_refused(tmp_path):
    with pytest.raises(ValidationError):
        Rule(
            id="x",
            description="x",
            severity="low",
            event="auth.attempt",
            threshold=1,
            window_seconds=1,
            field="path",
        )
    path = tmp_path / "rules.toml"
    path.write_text("rules = []\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        load_rules(path)
