"""Per-connection bookkeeping shared by all emulators."""

import time
from uuid import uuid4

from ..core.events import Event, EventSink, EventType, Scalar
from ..core.limits import ConnectionLimiter


class Session:
    def __init__(self, service: str, peer: tuple[str, int], sink: EventSink) -> None:
        self.service = service
        self.ip, self.port = peer
        self.id = str(uuid4())
        self._sink = sink
        self._started = time.monotonic()

    def emit(self, kind: EventType, **details: Scalar) -> None:
        self._sink.emit(
            Event(
                type=kind,
                service=self.service,
                session_id=self.id,
                source_ip=self.ip,
                source_port=self.port,
                details=details,
            )
        )

    def close(self, limiter: ConnectionLimiter) -> None:
        duration = round(time.monotonic() - self._started, 3)
        self.emit(EventType.CONNECTION_CLOSED, duration_seconds=duration)
        limiter.release(self.ip)
