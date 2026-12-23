"""Sensor process: start the enabled listeners and shut down cleanly on a signal."""

import asyncio
import logging
import signal
from typing import Any

from .core.config import Settings
from .core.limits import ConnectionLimiter
from .core.spool import SpoolSink
from .emulators.http import start_http
from .emulators.ssh import start_ssh

log = logging.getLogger("lurewell.sensor")


async def run(settings: Settings, stop: asyncio.Event) -> None:
    sink = SpoolSink(
        settings.data_dir / "spool", settings.spool_max_file_bytes, settings.spool_max_files
    )
    sink.start()
    limiter = ConnectionLimiter(
        settings.max_connections,
        settings.max_connections_per_ip,
        settings.connections_per_minute_per_ip,
    )
    servers: list[Any] = []
    try:
        if settings.ssh_enabled:
            servers.append(await start_ssh(settings, sink, limiter))
        if settings.http_enabled:
            servers.append(await start_http(settings, sink, limiter))
            if settings.tls_cert:
                servers.append(await start_http(settings, sink, limiter, tls=True))
        if not servers:
            raise SystemExit("No service is enabled")
        log.info("sensor_started bind=%s listeners=%d", settings.bind_host, len(servers))
        await stop.wait()
    finally:
        for server in servers:
            server.close()
        # Sessions are bounded by session_timeout, so give them that long to finish.
        try:
            async with asyncio.timeout(settings.session_timeout):
                await asyncio.gather(*(server.wait_closed() for server in servers))
        except TimeoutError:
            log.warning("shutdown_timeout")
        await sink.close()


async def _serve() -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(signum, stop.set)
        except NotImplementedError:  # Windows event loops
            signal.signal(signum, lambda *_: loop.call_soon_threadsafe(stop.set))
    await run(Settings(), stop)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO, format="time=%(asctime)s level=%(levelname)s %(message)s"
    )
    logging.getLogger("asyncssh").setLevel(logging.WARNING)
    asyncio.run(_serve())
