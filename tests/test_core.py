import asyncio
import json

import pytest
from pydantic import ValidationError

from lurewell.core.config import Settings
from lurewell.core.events import Event, EventType, clean, password_details
from lurewell.core.limits import ConnectionLimiter
from lurewell.core.spool import SpoolSink
from lurewell.sensor import run


def event() -> Event:
    return Event(
        type=EventType.CONNECTION_OPENED,
        service="ssh",
        session_id="s",
        source_ip="192.0.2.1",
        source_port=1,
    )


def test_safe_defaults():
    settings = Settings()
    assert settings.bind_host == "127.0.0.1"
    assert settings.fingerprint_key is None


@pytest.mark.parametrize(
    "values",
    [
        {"tls_cert": "cert.pem"},
        {"fingerprint_key": "short"},
        {"http_server_header": "x\r\nInjected: 1"},
        {"ssh_port": 70000},
    ],
)
def test_invalid_settings_are_refused(values):
    with pytest.raises(ValidationError):
        Settings(**values)


def test_text_is_sanitised_and_fingerprint_is_optional():
    assert clean("a\r\n\x1b[31m" + "b" * 500, 10) == "a???[31mbb"
    assert password_details("pw", None) == {"password_length": 2}


def test_limiter_releases_and_expires():
    now = [0.0]
    limiter = ConnectionLimiter(1, 1, 2, clock=lambda: now[0])
    assert limiter.acquire("a")
    assert not limiter.acquire("b")
    limiter.release("a")
    assert limiter.acquire("a")
    limiter.release("a")
    assert not limiter.acquire("a")
    now[0] = 61
    assert limiter.acquire("a")


async def test_spool_is_capped_and_keeps_old_evidence(tmp_path):
    sink = SpoolSink(tmp_path, max_file_bytes=1000, max_files=2)
    sink.start()
    first = event()
    sink.emit(first)
    for _ in range(50):
        sink.emit(event())
    await sink.close()
    files = sorted(tmp_path.glob("*.jsonl"))
    assert len(files) == 2
    assert all(f.stat().st_size <= 1000 for f in files)
    assert sink.dropped > 0
    lines = (tmp_path / "events-0000000001.jsonl").read_text().splitlines()
    assert json.loads(lines[0])["event_id"] == first.event_id


async def test_sensor_starts_and_stops(settings):
    stop = asyncio.Event()
    task = asyncio.create_task(run(settings, stop))
    await asyncio.sleep(0.2)
    stop.set()
    await asyncio.wait_for(task, 5)
