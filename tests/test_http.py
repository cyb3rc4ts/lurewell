import asyncio

import pytest

from lurewell.core.events import EventType
from lurewell.core.limits import ConnectionLimiter
from lurewell.emulators.http import start_http


async def exchange(settings, sink, payload: bytes, limiter=None) -> bytes:
    server = await start_http(settings, sink, limiter or ConnectionLimiter(10, 10, 100))
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(payload)
    try:
        response = await asyncio.wait_for(reader.read(), 5)
    except ConnectionError:
        response = b""
    writer.close()
    server.close()
    await server.wait_closed()
    return response


async def test_login_never_succeeds_and_password_is_not_stored(settings, sink):
    body = b"username=admin&password=S3cret-Value"
    request = b"POST /login?token=abc123 HTTP/1.1\r\nContent-Length: %d\r\n\r\n%s" % (
        len(body),
        body,
    )
    response = await exchange(settings, sink, request)
    assert response.startswith(b"HTTP/1.1 401")
    assert "S3cret-Value" not in sink.dump()
    assert "abc123" not in sink.dump()
    attempt = next(e for e in sink.events if e.type is EventType.AUTH_ATTEMPT)
    assert attempt.details["username"] == "admin"
    assert attempt.details["password_length"] == 12


@pytest.mark.parametrize(
    "payload",
    [
        b"garbage\r\n\r\n",
        b"GET / HTTP/1.1\r\nContent-Length: 99999\r\n\r\n",
        b"GET / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
        b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nX: " + b"a" * 20000 + b"\r\n\r\n",
    ],
)
async def test_malformed_requests_are_dropped(settings, sink, payload):
    assert await exchange(settings, sink, payload) == b""
    assert any(e.type is EventType.PROTOCOL_ERROR for e in sink.events)
    assert sink.events[-1].type is EventType.CONNECTION_CLOSED


async def test_rate_limited_source_is_rejected(settings, sink):
    limiter = ConnectionLimiter(10, 10, 1)
    assert limiter.acquire("127.0.0.1")
    assert await exchange(settings, sink, b"GET / HTTP/1.1\r\n\r\n", limiter) == b""
    assert sink.events[0].type is EventType.CONNECTION_REJECTED
