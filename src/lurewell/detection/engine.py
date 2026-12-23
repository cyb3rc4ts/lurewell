"""Sliding-window rule evaluation with bounded memory.

Time comes from the events themselves, so replaying a spool gives the same result.
"""

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime
from uuid import uuid4

from pydantic import BaseModel, Field

from ..core.events import Event
from ..core.limits import source_key
from .rules import Rule, Severity


class Alert(BaseModel):
    alert_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime
    rule_id: str
    severity: Severity
    description: str
    source: str
    event_id: str


@dataclass
class _State:
    times: deque[float] = field(default_factory=deque)
    values: OrderedDict[str, float] = field(default_factory=OrderedDict)
    last_alert: float | None = None


def _value(event: Event, name: str) -> object:
    return event.service if name == "service" else event.details.get(name)


def _matches(rule: Rule, event: Event) -> bool:
    if event.type is not rule.event:
        return False
    if rule.field is None:
        return True
    value = _value(event, rule.field)
    if rule.contains:
        return isinstance(value, str) and any(n.lower() in value.lower() for n in rule.contains)
    return rule.minimum is not None and isinstance(value, int | float) and value >= rule.minimum


class DetectionEngine:
    def __init__(self, rules: tuple[Rule, ...], max_keys: int = 10_000) -> None:
        self._rules, self._max_keys = rules, max_keys
        self._states: OrderedDict[tuple[str, str, str], _State] = OrderedDict()

    def process(self, event: Event) -> list[Alert]:
        source = source_key(event.source_ip)
        now = event.timestamp.timestamp()
        alerts = []
        for rule in self._rules:
            if _matches(rule, event) and self._observe(rule, source, event, now):
                alerts.append(
                    Alert(
                        timestamp=event.timestamp,
                        rule_id=rule.id,
                        severity=rule.severity,
                        description=rule.description,
                        source=source,
                        event_id=event.event_id,
                    )
                )
        return alerts

    def _observe(self, rule: Rule, source: str, event: Event, now: float) -> bool:
        group = str(_value(event, rule.group_by)) if rule.group_by else ""
        key = (rule.id, source, group)
        state = self._states.get(key)
        if state is None:
            if len(self._states) >= self._max_keys:
                self._states.popitem(last=False)  # evict the least recently used
            state = self._states[key] = _State()
        self._states.move_to_end(key)

        if rule.distinct:
            value = str(_value(event, rule.distinct))
            state.values[value] = now
            state.values.move_to_end(value)
            while state.values and (
                len(state.values) > rule.threshold
                or now - next(iter(state.values.values())) > rule.window_seconds
            ):
                state.values.popitem(last=False)
            count = len(state.values)
        else:
            state.times.append(now)
            while state.times and (
                len(state.times) > rule.threshold or now - state.times[0] > rule.window_seconds
            ):
                state.times.popleft()
            count = len(state.times)

        cooling = state.last_alert is not None and now - state.last_alert < rule.window_seconds
        if count < rule.threshold or cooling:
            return False
        state.last_alert = now
        return True
