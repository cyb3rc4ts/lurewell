"""Size-capped JSON Lines spool: the sensor's only output."""

import asyncio
import logging
import os
import time
from pathlib import Path

from .events import Event

log = logging.getLogger(__name__)


class SpoolSink:
    """Queue events and append them to disk off the event loop.

    When the queue or the disk allowance is full, new events are dropped and counted.
    Existing evidence is never overwritten.
    """

    def __init__(
        self, directory: Path, max_file_bytes: int, max_files: int, queue_size: int = 10_000
    ) -> None:
        self.directory = directory
        self.active = directory / "events.jsonl"
        self._max_bytes, self._max_files = max_file_bytes, max_files
        self._queue: asyncio.Queue[str] = asyncio.Queue(queue_size)
        self._task: asyncio.Task[None] | None = None
        self.dropped = 0
        self._last_stamp = 0

    def start(self) -> None:
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o750)
        self._task = asyncio.create_task(self._run())

    def emit(self, event: Event) -> None:
        try:
            self._queue.put_nowait(event.model_dump_json() + "\n")
        except asyncio.QueueFull:
            self.dropped += 1

    async def close(self) -> None:
        """Flush queued events and stop the writer."""
        if self._task:
            await self._queue.join()
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        if self.dropped:
            log.warning("dropped_events count=%d", self.dropped)

    async def _run(self) -> None:
        while True:
            line = await self._queue.get()
            try:
                await asyncio.to_thread(self._write, line.encode())
            except Exception:  # the writer must survive, or close() would hang
                self.dropped += 1
                log.exception("spool_write_failed")
            finally:
                self._queue.task_done()

    def _rotate(self) -> None:
        self._last_stamp = max(time.time_ns(), self._last_stamp + 1)
        try:
            self.active.rename(self.directory / f"events-{self._last_stamp:020d}.jsonl")
        except OSError:  # e.g. open in another process on Windows: retry on a later write
            log.warning("spool_rotation_deferred")

    def _write(self, data: bytes) -> None:
        size = self.active.stat().st_size if self.active.exists() else 0
        if size and size + len(data) > self._max_bytes:
            rotated = list(self.directory.glob("events-*.jsonl"))
            if len(rotated) >= self._max_files - 1:
                self.dropped += 1
                return
            self._rotate()
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(self.active, flags, 0o640), "ab") as handle:
            handle.write(data)
