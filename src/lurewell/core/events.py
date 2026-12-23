"""The event schema shared by emulators and, later, the ingester."""

import hashlib
import hmac
from datetime import UTC, datetime
from enum import StrEnum
from typing import Protocol
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

MAX_TEXT = 256
Scalar = str | int | float | bool | None


class EventType(StrEnum):
    CONNECTION_OPENED = "connection.opened"
    CONNECTION_CLOSED = "connection.closed"
    CONNECTION_REJECTED = "connection.rejected"
    AUTH_ATTEMPT = "auth.attempt"
    HTTP_REQUEST = "http.request"
    PROTOCOL_ERROR = "protocol.error"


class Event(BaseModel):
    """A single observation. ``details`` must already be sanitised."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    type: EventType
    service: str
    session_id: str
    source_ip: str
    source_port: int
    details: dict[str, Scalar] = Field(default_factory=dict)


class EventSink(Protocol):
    def emit(self, event: Event) -> None:
        """Accept an event without blocking."""


def clean(value: str, limit: int = MAX_TEXT) -> str:
    """Truncate attacker-controlled text and replace non-printable characters."""
    return "".join(c if c.isprintable() else "?" for c in value[:limit])


def password_details(password: str, key: bytes | None) -> dict[str, Scalar]:
    """Describe a password without retaining it."""
    details: dict[str, Scalar] = {"password_length": len(password)}
    if key:
        raw = password.encode("utf-8", "surrogatepass")
        details["password_fingerprint"] = hmac.new(key, raw, hashlib.sha256).hexdigest()
    return details
