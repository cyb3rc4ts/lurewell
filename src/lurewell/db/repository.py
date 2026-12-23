"""All queries. Values are always bound parameters."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Select, Text, cast, delete, func, or_, select
from sqlalchemy.orm import Session

from ..core.events import Event
from ..detection.engine import Alert
from .models import AlertRow, AuditRow, EventRow, SessionRow, SettingRow, utcnow

AUDIT_DAYS = 365


@dataclass(frozen=True)
class EventFilter:
    type: str | None = None
    service: str | None = None
    source: str | None = None
    q: str | None = None
    since: datetime | None = None
    until: datetime | None = None


def add_events(db: Session, events: Sequence[Event]) -> None:
    """Insert events, ignoring ones already stored (the spool may be replayed)."""
    unique = {e.event_id: e for e in events}
    ids, known = list(unique), set[str]()
    for start in range(0, len(ids), 1000):  # stay under driver parameter limits
        batch = ids[start : start + 1000]
        known.update(db.scalars(select(EventRow.event_id).where(EventRow.event_id.in_(batch))))
    db.add_all(
        EventRow(**e.model_dump(exclude={"type"}), type=str(e.type))
        for key, e in unique.items()
        if key not in known
    )


def add_alerts(db: Session, alerts: Sequence[Alert]) -> None:
    unique = {(a.rule_id, a.event_id): a for a in alerts}
    for (rule_id, event_id), alert in unique.items():
        same = select(AlertRow.id).where(AlertRow.rule_id == rule_id, AlertRow.event_id == event_id)
        if db.scalar(same) is None:
            values = alert.model_dump(exclude={"alert_id", "severity"})
            db.add(AlertRow(**values, severity=str(alert.severity)))


def _filtered(query: Select[Any], f: EventFilter) -> Select[Any]:
    for column, value in (
        (EventRow.type, f.type),
        (EventRow.service, f.service),
        (EventRow.source_ip, f.source),
    ):
        if value:
            query = query.where(column == value)
    if f.q:
        query = query.where(
            or_(
                EventRow.source_ip.contains(f.q, autoescape=True),
                cast(EventRow.details, Text).contains(f.q, autoescape=True),
            )
        )
    if f.since:
        query = query.where(EventRow.timestamp >= f.since)
    if f.until:
        query = query.where(EventRow.timestamp <= f.until)
    return query


def find_events(db: Session, f: EventFilter, limit: int, offset: int) -> list[EventRow]:
    query = _filtered(select(EventRow), f).order_by(EventRow.timestamp.desc(), EventRow.id.desc())
    return list(db.scalars(query.limit(limit).offset(offset)))


def find_alerts(
    db: Session, severity: str | None = None, limit: int = 50, offset: int = 0
) -> list[AlertRow]:
    query = select(AlertRow).order_by(AlertRow.timestamp.desc(), AlertRow.id.desc())
    if severity:
        query = query.where(AlertRow.severity == severity)
    return list(db.scalars(query.limit(limit).offset(offset)))


def statistics(db: Session, now: datetime | None = None) -> dict[str, Any]:
    now = now or utcnow()
    opened = EventRow.type == "connection.opened"

    def grouped(column: Any, *where: Any) -> dict[str, int]:
        query = select(column, func.count()).where(*where).group_by(column)
        return {str(key): count for key, count in db.execute(query)}

    first_hour = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=23)
    timeline = []
    for hour in range(24):
        start = first_hour + timedelta(hours=hour)
        query = select(func.count()).where(
            opened, EventRow.timestamp >= start, EventRow.timestamp < start + timedelta(hours=1)
        )
        timeline.append({"hour": start.isoformat(), "connections": db.scalar(query) or 0})
    return {
        "total_events": db.scalar(select(func.count()).select_from(EventRow)) or 0,
        "total_connections": db.scalar(select(func.count()).where(opened)) or 0,
        "services": grouped(EventRow.service, opened),
        "severities": grouped(AlertRow.severity),
        "timeline": timeline,
    }


def get_setting(db: Session, key: str, default: Any) -> Any:
    row = db.get(SettingRow, key)
    return default if row is None else row.value


def set_setting(db: Session, key: str, value: Any) -> None:
    db.merge(SettingRow(key=key, value=value))


def audit(db: Session, actor: str, action: str, detail: str = "", ip: str = "") -> None:
    db.add(AuditRow(actor=actor[:64], action=action, detail=detail[:500], ip=ip[:64]))


def purge(db: Session, retention_days: int) -> None:
    """Apply retention to events, alerts, expired sessions and the audit log."""
    now = utcnow()
    cutoff = now - timedelta(days=retention_days)
    db.execute(delete(EventRow).where(EventRow.timestamp < cutoff))
    db.execute(delete(AlertRow).where(AlertRow.timestamp < cutoff))
    db.execute(delete(SessionRow).where(SessionRow.expires < now))
    db.execute(delete(AuditRow).where(AuditRow.timestamp < now - timedelta(days=AUDIT_DAYS)))
