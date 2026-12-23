import asyncio
import contextlib

from test_core import event

from lurewell.core.events import EventType
from lurewell.core.limits import ConnectionLimiter
from lurewell.core.spool import SpoolSink
from lurewell.emulators.http import Request, describe, start_http
from lurewell.emulators.ssh import load_host_key


def test_double_slash_path_is_kept():
    details, _ = describe(Request("GET", "//admin/config.php?a=1", {}, b""), None)
    assert details["path"] == "//admin/config.php"
    assert details["query_names"] == "a"


def test_ipv6_neighbours_share_a_limit():
    limiter = ConnectionLimiter(10, 1, 10)
    assert limiter.acquire("2001:db8::1")
    assert not limiter.acquire("2001:db8::2")
    assert limiter.acquire("2001:db8:0:1::1")
    limiter.release("2001:db8::1")
    assert limiter.acquire("2001:db8::2")


async def test_rejection_flood_is_recorded_once(settings, sink):
    limiter = ConnectionLimiter(10, 10, 1)
    assert limiter.acquire("127.0.0.1")
    server = await start_http(settings, sink, limiter)
    for _ in range(5):
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", server.sockets[0].getsockname()[1]
        )
        with contextlib.suppress(ConnectionError):
            await asyncio.wait_for(reader.read(), 5)
        writer.close()
    server.close()
    await server.wait_closed()
    assert [e.type for e in sink.events] == [EventType.CONNECTION_REJECTED]


async def test_writer_survives_unexpected_errors(tmp_path, monkeypatch):
    sink = SpoolSink(tmp_path, max_file_bytes=10_000, max_files=2)

    def broken(data: bytes) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(sink, "_write", broken)
    sink.start()
    sink.emit(event())
    sink.emit(event())
    await asyncio.wait_for(sink.close(), 2)
    assert sink.dropped == 2


def test_host_key_is_stable_across_restarts(tmp_path):
    path = tmp_path / "ssh_host_key"
    first = load_host_key(path).export_public_key()
    assert load_host_key(path).export_public_key() == first
    assert list(tmp_path.iterdir()) == [path]
