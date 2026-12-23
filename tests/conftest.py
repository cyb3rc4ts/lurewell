from pathlib import Path

import pytest

from lurewell.core.config import Settings
from lurewell.core.events import Event


class MemorySink:
    def __init__(self) -> None:
        self.events: list[Event] = []

    def emit(self, event: Event) -> None:
        self.events.append(event)

    def dump(self) -> str:
        return "".join(e.model_dump_json() for e in self.events)


@pytest.fixture
def sink() -> MemorySink:
    return MemorySink()


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        ssh_port=0,
        http_port=0,
        data_dir=tmp_path,
        session_timeout=2,
        ssh_max_auth_attempts=3,
        fingerprint_key="k" * 32,
    )
