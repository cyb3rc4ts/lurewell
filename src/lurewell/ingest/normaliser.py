"""Validate spool lines. The sensor may be compromised, so nothing is trusted."""

from ipaddress import ip_address
from math import isfinite

from ..core.events import Event, clean

MAX_LINE = 16_384
MAX_DETAILS = 32
MAX_VALUE = 512


def parse_line(line: bytes) -> Event | None:
    """Return a sanitised event, or ``None`` if the line is not acceptable."""
    if len(line) > MAX_LINE:
        return None
    try:
        event = Event.model_validate_json(line)
        address = str(ip_address(event.source_ip.split("%")[0]))
    except ValueError:  # includes pydantic.ValidationError
        return None
    if (
        event.timestamp.tzinfo is None
        or not 2000 <= event.timestamp.year < 2100
        or any(isinstance(v, float) and not isfinite(v) for v in event.details.values())
        or len(event.details) > MAX_DETAILS
        or not 0 <= event.source_port <= 65535
    ):
        return None
    return event.model_copy(
        update={
            "event_id": clean(event.event_id, 64),
            "service": clean(event.service, 32),
            "session_id": clean(event.session_id, 64),
            "source_ip": address,
            "details": {
                clean(k, 64): clean(v, MAX_VALUE) if isinstance(v, str) else v
                for k, v in event.details.items()
            },
        }
    )
