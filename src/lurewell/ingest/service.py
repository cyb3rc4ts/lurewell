"""``lurewell-ingest``: read the spool, run detection, write alerts."""

import argparse
import logging
import signal
import threading
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from ..core.events import Event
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


def build_reader(settings: IngestSettings) -> SpoolReader:
    engine = DetectionEngine(load_rules(settings.rules_file))
    writer = AlertWriter(settings.data_dir / "alerts" / "alerts.jsonl", settings.alerts_max_bytes)

    def handle(events: list[Event]) -> None:
        writer.write([alert for event in events for alert in engine.process(event)])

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
    reader = build_reader(settings)
    stop = threading.Event()
    if not args.once:
        for signum in (signal.SIGINT, signal.SIGTERM):
            signal.signal(signum, lambda *_: stop.set())
    while True:
        count = reader.run_once()
        if count:
            log.info("ingested events=%d rejected_total=%d", count, reader.rejected)
        if args.once or stop.wait(settings.ingest_interval):
            return
