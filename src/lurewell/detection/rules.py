"""Rule definitions loaded from TOML."""

import tomllib
from enum import StrEnum
from importlib import resources
from pathlib import Path
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..core.events import EventType


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Rule(BaseModel):
    """Fire when ``threshold`` matching events arrive from a source within the window."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(pattern=r"^[a-z0-9-]{1,64}$")
    description: str = Field(max_length=200)
    severity: Severity
    event: EventType
    threshold: int = Field(ge=1, le=10_000)
    window_seconds: float = Field(gt=0, le=86_400)
    distinct: str | None = None  # count different values of this field
    group_by: str | None = None  # count separately for each value of this field
    field: str | None = None  # field tested by ``contains`` or ``minimum``
    contains: tuple[str, ...] = ()
    minimum: float | None = None

    @model_validator(mode="after")
    def _check_filter(self) -> Self:
        if (self.field is None) != (not self.contains and self.minimum is None):
            raise ValueError("field must be used together with contains or minimum")
        return self


class RuleSet(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    rules: tuple[Rule, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique_ids(self) -> Self:
        if len({rule.id for rule in self.rules}) != len(self.rules):
            raise ValueError("rule ids must be unique")
        return self


def load_rules(path: Path | None = None) -> tuple[Rule, ...]:
    """Load rules from ``path``, or the packaged defaults."""
    source = path or resources.files(__package__).joinpath("rules.toml")
    return RuleSet.model_validate(tomllib.loads(source.read_text(encoding="utf-8"))).rules
