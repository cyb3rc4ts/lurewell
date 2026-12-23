"""SSH honeypot: performs the handshake, records authentication, always refuses."""

import asyncio
import os
from pathlib import Path

import asyncssh

from ..core.config import Settings
from ..core.events import EventSink, EventType, clean, password_details
from ..core.limits import ConnectionLimiter
from .session import Session


class _Server(asyncssh.SSHServer):
    def __init__(self, settings: Settings, sink: EventSink, limiter: ConnectionLimiter) -> None:
        self._settings, self._sink, self._limiter = settings, sink, limiter
        self._session: Session | None = None
        self._conn: asyncssh.SSHServerConnection | None = None
        self._timer: asyncio.TimerHandle | None = None
        self._attempts = 0

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self._conn = conn
        host, port = conn.get_extra_info("peername")[:2]
        session = Session("ssh", (host, port), self._sink)
        if not self._limiter.acquire(host):
            if self._limiter.should_report(host):
                session.emit(EventType.CONNECTION_REJECTED, reason="rate_limit")
            conn.abort()
            return
        self._session = session
        session.emit(EventType.CONNECTION_OPENED)
        loop = asyncio.get_running_loop()
        self._timer = loop.call_later(self._settings.session_timeout, conn.abort)

    def connection_lost(self, exc: Exception | None) -> None:
        if self._timer:
            self._timer.cancel()
        if self._session:
            self._session.close(self._limiter)
            self._session = None

    def begin_auth(self, username: str) -> bool:
        return True  # authentication is always required

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        if self._session is None or self._conn is None:
            return False
        self._attempts += 1
        key = self._settings.fingerprint_key
        secret = key.get_secret_value().encode() if key else None
        client = str(self._conn.get_extra_info("client_version", ""))
        self._session.emit(
            EventType.AUTH_ATTEMPT,
            username=clean(username, 128),
            client_version=clean(client),
            **password_details(password, secret),
        )
        if self._attempts >= self._settings.ssh_max_auth_attempts:
            self._conn.abort()
        return False


def load_host_key(path: Path) -> asyncssh.SSHKey:
    """Load the decoy host key, generating it (mode 0600) on first start."""
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        key = asyncssh.generate_private_key("ssh-ed25519")
        # Write then rename, so an interrupted start cannot leave a truncated key.
        temporary = path.with_suffix(".tmp")
        temporary.unlink(missing_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        with os.fdopen(os.open(temporary, flags, 0o600), "wb") as handle:
            handle.write(key.export_private_key())
        temporary.replace(path)
    return asyncssh.read_private_key(path)


async def start_ssh(
    settings: Settings, sink: EventSink, limiter: ConnectionLimiter
) -> asyncssh.SSHAcceptor:
    return await asyncssh.listen(
        settings.bind_host,
        settings.ssh_port,
        server_factory=lambda: _Server(settings, sink, limiter),
        server_host_keys=[load_host_key(settings.data_dir / "ssh_host_key")],
        server_version=settings.ssh_version,
        login_timeout=settings.session_timeout,
        gss_host=None,
        agent_forwarding=False,
        allow_scp=False,
    )
