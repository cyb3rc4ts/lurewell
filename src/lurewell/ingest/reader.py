"""Incrementally consume spool files and archive the finished ones.

Files are identified by a hash of their first line, so an offset survives the sensor
renaming the active file. Delivery is at least once: after a crash, a batch may repeat.
"""

import hashlib
import json
import logging
import os
import stat
from collections.abc import Callable
from pathlib import Path

from ..core.events import Event
from .normaliser import MAX_LINE, parse_line

log = logging.getLogger(__name__)
CHUNK = 4_000_000
MAX_OFFSETS = 1_000


class SpoolReader:
    def __init__(
        self,
        spool: Path,
        archive: Path,
        state_file: Path,
        handler: Callable[[list[Event]], None],
        archive_max_files: int,
    ) -> None:
        self._spool, self._archive, self._state_file = spool, archive, state_file
        self._handler, self._keep = handler, archive_max_files
        self.rejected = 0
        self._offsets: dict[str, int] = {}
        if state_file.exists():
            self._offsets = json.loads(state_file.read_text(encoding="utf-8"))

    def run_once(self) -> int:
        """Process everything currently complete. Return the number of accepted events."""
        sealed = sorted(self._spool.glob("events-*.jsonl"))
        total = 0
        for path in [*sealed, self._spool / "events.jsonl"]:
            try:
                accepted, finished = self._consume(path, path in sealed)
                total += accepted
                if finished:
                    self._move_to_archive(path)
            except FileNotFoundError:
                continue  # rotated while we were looking; picked up next pass
        return total

    def _consume(self, path: Path, sealed: bool) -> tuple[int, bool]:
        # A hostile sensor could plant a link or a FIFO: read regular files only.
        if not stat.S_ISREG(path.lstat().st_mode):
            log.warning("skipped_non_regular_file name=%s", path.name)
            return 0, False
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        flags |= getattr(os, "O_BINARY", 0)
        accepted = 0
        with os.fdopen(os.open(path, flags), "rb") as handle:
            first = handle.readline(MAX_LINE + 1)
            if not first.endswith(b"\n") and len(first) <= MAX_LINE:
                return 0, sealed  # empty, or first line still being written
            key = hashlib.sha256(first).hexdigest()
            offset = self._offsets.get(key, 0)
            while True:
                handle.seek(offset)
                chunk = handle.read(CHUNK)
                end = chunk.rfind(b"\n") + 1
                if not end:
                    if len(chunk) < CHUNK:
                        break
                    end = len(chunk)  # oversized garbage: skip it
                events = []
                for line in chunk[:end].splitlines():
                    event = parse_line(line)
                    if event is None:
                        self.rejected += 1
                    else:
                        events.append(event)
                self._handler(events)
                accepted += len(events)
                offset += end
                self._save(key, offset)
        return accepted, sealed

    def _save(self, key: str, offset: int) -> None:
        self._offsets.pop(key, None)
        self._offsets[key] = offset
        while len(self._offsets) > MAX_OFFSETS:
            del self._offsets[next(iter(self._offsets))]
        self._state_file.parent.mkdir(parents=True, exist_ok=True)
        temporary = self._state_file.with_suffix(".tmp")
        temporary.write_text(json.dumps(self._offsets), encoding="utf-8")
        temporary.replace(self._state_file)

    def _move_to_archive(self, path: Path) -> None:
        self._archive.mkdir(parents=True, exist_ok=True)
        try:
            path.replace(self._archive / path.name)
        except PermissionError:  # Windows: still open elsewhere, retry next pass
            return
        archived = sorted(self._archive.glob("events-*.jsonl"))
        for old in archived[: max(0, len(archived) - self._keep)]:
            old.unlink(missing_ok=True)
