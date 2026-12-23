"""HTTP/HTTPS honeypot: one bounded request per connection, static decoy responses."""

import asyncio
import html
import ssl
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from ..core.config import Settings
from ..core.events import EventSink, EventType, Scalar, clean, password_details
from ..core.limits import ConnectionLimiter
from .session import Session

MAX_HEAD = 8192
MAX_BODY = 4096
METHODS = {"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"}


class BadRequest(Exception):
    pass


@dataclass(frozen=True)
class Request:
    method: str
    target: str
    headers: dict[str, str]
    body: bytes


async def read_request(reader: asyncio.StreamReader) -> Request:
    """Parse a request, refusing anything oversized or ambiguous."""
    head = await reader.readuntil(b"\r\n\r\n")
    if len(head) > MAX_HEAD:
        raise BadRequest("headers too large")
    request_line, *lines = head[:-4].decode("latin-1").split("\r\n")
    parts = request_line.split(" ")
    if len(parts) != 3 or parts[0] not in METHODS or not parts[2].startswith("HTTP/1."):
        raise BadRequest("invalid request line")
    headers: dict[str, str] = {}
    for line in lines:
        name, separator, value = line.partition(":")
        name = name.lower()
        if not separator or not name or name != name.strip():
            raise BadRequest("invalid header")
        if name == "content-length" and name in headers:
            raise BadRequest("duplicate content-length")
        headers[name] = value.strip()
    if "transfer-encoding" in headers:
        raise BadRequest("transfer-encoding not accepted")
    length_text = headers.get("content-length", "0")
    if not (length_text.isascii() and length_text.isdigit() and len(length_text) <= 7):
        raise BadRequest("invalid content-length")
    length = int(length_text)
    if length > MAX_BODY:
        raise BadRequest("body too large")
    body = await reader.readexactly(length) if length else b""
    return Request(parts[0], parts[1], headers, body)


def split_target(target: str) -> tuple[str, str]:
    """Return path and query. ``//a/b`` is a path here, not a host name."""
    if target.startswith("/"):
        path, _, query = target.partition("?")
        return path, query
    url = urlsplit(target)
    return url.path, url.query


def describe(request: Request, key: bytes | None) -> tuple[dict[str, Scalar], str | None]:
    """Return safe request metadata, plus a submitted password if there is one."""
    path, query = split_target(request.target)
    names = [name for name, _ in parse_qsl(query, keep_blank_values=True)[:20]]
    details: dict[str, Scalar] = {
        "method": request.method,
        "path": clean(path),
        "query_names": clean(",".join(names)),
        "host": clean(request.headers.get("host", "")),
        "user_agent": clean(request.headers.get("user-agent", "")),
        "header_names": clean(",".join(request.headers), 512),
        "body_length": len(request.body),
    }
    password = None
    if request.method == "POST" and path == "/login":
        form = dict(parse_qsl(request.body.decode("utf-8", "replace"), keep_blank_values=True))
        details["username"] = clean(form.get("username", ""), 128)
        password = form.get("password")
        if password is not None:
            details.update(password_details(password, key))
    return details, password


def render(settings: Settings, status: str, body: str, head_only: bool = False) -> bytes:
    payload = body.encode()
    header = (
        f"HTTP/1.1 {status}\r\nServer: {settings.http_server_header}\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n"
    ).encode()
    return header if head_only else header + payload


def respond(settings: Settings, request: Request) -> bytes:
    path, _ = split_target(request.target)
    title = html.escape(settings.http_title)
    if path not in ("/", "/login"):
        status, body = "404 Not Found", "<h1>404 Not Found</h1>"
    else:
        failed = request.method == "POST" and path == "/login"
        status = "401 Unauthorized" if failed else "200 OK"
        notice = "<p>Invalid username or password.</p>" if failed else ""
        body = (
            f"<!doctype html><title>{title}</title><h1>{title}</h1>{notice}"
            '<form method="post" action="/login"><input name="username" placeholder="Username">'
            '<input name="password" type="password" placeholder="Password">'
            "<button>Sign in</button></form>"
        )
    return render(settings, status, body, head_only=request.method == "HEAD")


class HttpHoneypot:
    def __init__(
        self,
        settings: Settings,
        sink: EventSink,
        limiter: ConnectionLimiter,
        service: str = "http",
    ) -> None:
        self._settings, self._sink, self._limiter = settings, sink, limiter
        self._service = service

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        if peer is None:  # reset before we could look
            writer.close()
            return
        host, port = peer[:2]
        session = Session(self._service, (host, port), self._sink)
        if not self._limiter.acquire(host):
            if self._limiter.should_report(host):
                session.emit(EventType.CONNECTION_REJECTED, reason="rate_limit")
            writer.transport.abort()
            return
        session.emit(EventType.CONNECTION_OPENED)
        try:
            async with asyncio.timeout(self._settings.session_timeout):
                await self._exchange(session, reader, writer)
        except (BadRequest, asyncio.LimitOverrunError, ValueError) as error:
            session.emit(EventType.PROTOCOL_ERROR, reason=clean(str(error)))
        except TimeoutError:
            session.emit(EventType.PROTOCOL_ERROR, reason="timeout")
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            session.emit(EventType.PROTOCOL_ERROR, reason="disconnected")
        finally:
            writer.close()
            session.close(self._limiter)

    async def _exchange(
        self, session: Session, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        request = await read_request(reader)
        key = self._settings.fingerprint_key
        secret = key.get_secret_value().encode() if key else None
        details, password = describe(request, secret)
        session.emit(EventType.HTTP_REQUEST, **details)
        if password is not None:
            session.emit(
                EventType.AUTH_ATTEMPT,
                username=details["username"],
                **password_details(password, secret),
            )
        writer.write(respond(self._settings, request))
        await writer.drain()


async def start_http(
    settings: Settings,
    sink: EventSink,
    limiter: ConnectionLimiter,
    *,
    tls: bool = False,
) -> asyncio.Server:
    context = None
    if tls:
        if settings.tls_cert is None or settings.tls_key is None:
            raise ValueError("TLS certificate and key are required")
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(settings.tls_cert, settings.tls_key)
    honeypot = HttpHoneypot(settings, sink, limiter, "https" if tls else "http")
    return await asyncio.start_server(
        honeypot.handle,
        settings.bind_host,
        settings.https_port if tls else settings.http_port,
        limit=MAX_HEAD,
        ssl=context,
        ssl_handshake_timeout=settings.session_timeout if tls else None,
    )
