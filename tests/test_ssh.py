import asyncio
import os

import asyncssh
import pytest

from lurewell.core.events import EventType
from lurewell.core.limits import ConnectionLimiter
from lurewell.emulators.ssh import start_ssh


async def test_authentication_always_fails(settings, sink):
    limiter = ConnectionLimiter(10, 10, 100)
    server = await start_ssh(settings, sink, limiter)
    port = server.get_port()
    with pytest.raises((asyncssh.Error, OSError)):
        await asyncssh.connect(
            "127.0.0.1",
            port,
            username="root",
            password="Hunter2-Value",
            known_hosts=None,
            client_keys=None,
            agent_path=None,
            config=None,
        )
    server.close()
    await server.wait_closed()
    await asyncio.sleep(0.1)
    attempts = [e for e in sink.events if e.type is EventType.AUTH_ATTEMPT]
    assert attempts and attempts[0].details["username"] == "root"
    assert "Hunter2-Value" not in sink.dump()
    assert sink.events[-1].type is EventType.CONNECTION_CLOSED
    if os.name == "posix":  # Windows has no POSIX permission bits
        assert (settings.data_dir / "ssh_host_key").stat().st_mode & 0o077 == 0


async def test_rate_limited_source_is_rejected(settings, sink):
    limiter = ConnectionLimiter(10, 10, 1)
    assert limiter.acquire("127.0.0.1")
    server = await start_ssh(settings, sink, limiter)
    with pytest.raises((asyncssh.Error, OSError)):
        await asyncssh.connect("127.0.0.1", server.get_port(), known_hosts=None, config=None)
    server.close()
    await server.wait_closed()
    assert [e.type for e in sink.events] == [EventType.CONNECTION_REJECTED]
