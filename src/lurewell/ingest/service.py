"""``lurewell-ingest``: read the spool, run detection, write alerts."""

import argparse
import logging
import signal
import threading
import time
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.exc import SQLAlchemyError

from ..core.events import Event
from ..db import repository
from ..db.database import SessionFactory, make_sessions
from ..detection.engine import Alert, DetectionEngine
from ..detection.rules import load_rules
from .reader import SpoolReader

log = logging.getLogger("lurewell.ingest")


class IngestSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="HP_", frozen=True)

    data_dir: Path = Path("var")
    rules_file: Path | None = None
    ingest_interval: float = Field(2.0, gt=0, le=3600)
    archive_max_files: int = Field(100, ge=1)
    alerts_max_bytes: int = Field(10_000_000, ge=1_000)
    database_url: SecretStr | None = None
    retention_days: int = Field(30, ge=1, le=3650)


class AlertWriter:
    """Append alerts as JSON Lines, keeping one previous file."""

    def __init__(self, path: Path, max_bytes: int) -> None:
        self._path, self._max_bytes = path, max_bytes

    def write(self, alerts: list[Alert]) -> None:
        if not alerts:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        if self._path.exists() and self._path.stat().st_size >= self._max_bytes:
            self._path.replace(self._path.with_suffix(".1.jsonl"))
        with self._path.open("a", encoding="utf-8", newline="\n") as handle:
            for alert in alerts:
                handle.write(alert.model_dump_json() + "\n")
                log.warning(
                    "alert rule=%s severity=%s source=%s",
                    alert.rule_id,
                    alert.severity,
                    alert.source,
                )


def open_database(settings: IngestSettings) -> SessionFactory | None:
    url = settings.database_url
    return make_sessions(url.get_secret_value()) if url else None


def build_reader(settings: IngestSettings, sessions: SessionFactory | None = None) -> SpoolReader:
    engine = DetectionEngine(load_rules(settings.rules_file))
    writer = AlertWriter(settings.data_dir / "alerts" / "alerts.jsonl", settings.alerts_max_bytes)

    def handle(events: list[Event]) -> None:
        alerts = [alert for event in events for alert in engine.process(event)]
        if sessions:
            with sessions.begin() as db:
                disabled = set(repository.get_setting(db, "disabled_rules", []))
                alerts = [a for a in alerts if a.rule_id not in disabled]
                repository.add_events(db, events)
                repository.add_alerts(db, alerts)
        writer.write(alerts)

    return SpoolReader(
        settings.data_dir / "spool",
        settings.data_dir / "archive",
        settings.data_dir / "state" / "offsets.json",
        handle,
        settings.archive_max_files,
    )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Process the Lurewell sensor spool.")
    parser.add_argument("--once", action="store_true", help="process pending events and exit")
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO, format="time=%(asctime)s level=%(levelname)s %(message)s"
    )
    settings = IngestSettings()
    sessions = open_database(settings)
    reader = build_reader(settings, sessions)
    stop = threading.Event()
    if not args.once:
        for signum in (signal.SIGINT, signal.SIGTERM):
            signal.signal(signum, lambda *_: stop.set())
    next_purge = 0.0
    while True:
        try:
            count = reader.run_once()
            if sessions and time.monotonic() >= next_purge:
                with sessions.begin() as db:
                    days = repository.get_setting(db, "retention_days", settings.retention_days)
                    repository.purge(db, days)
                next_purge = time.monotonic() + 3600
            if count:
                log.info("ingested events=%d rejected_total=%d", count, reader.rejected)
        except SQLAlchemyError as error:
            if args.once:
                raise
            # Offsets were not advanced. Start detection afresh and replay the batch.
            log.error("database_unavailable error=%s", type(error).__name__)
            reader = build_reader(settings, sessions)
        if args.once or stop.wait(settings.ingest_interval):
            return
