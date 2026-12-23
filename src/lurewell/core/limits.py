"""Connection admission control with bounded memory use."""

import ipaddress
import time
from collections import Counter, deque
from collections.abc import Callable


def source_key(ip: str) -> str:
    """Group IPv6 sources by /64, the block a single host usually controls."""
    try:
        address = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return ip
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network((address, 64), strict=False))
    return str(address)


class ConnectionLimiter:
    """Global concurrency, per-source concurrency and per-source rate limits."""

    MAX_TRACKED = 10_000

    def __init__(
        self,
        total: int,
        per_ip: int,
        per_minute: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._total, self._per_ip, self._per_minute = total, per_ip, per_minute
        self._clock = clock
        self._active: Counter[str] = Counter()
        self._recent: dict[str, deque[float]] = {}
        self._reported: dict[str, float] = {}

    def acquire(self, ip: str) -> bool:
        """Reserve a slot. Every ``True`` must be matched by :meth:`release`."""
        ip = source_key(ip)
        now = self._clock()
        if len(self._recent) >= self.MAX_TRACKED and ip not in self._recent:
            self._prune(now)
            if len(self._recent) >= self.MAX_TRACKED:
                return False  # fail closed
        window = self._recent.setdefault(ip, deque())
        while window and now - window[0] >= 60:
            window.popleft()
        if (
            sum(self._active.values()) >= self._total
            or self._active[ip] >= self._per_ip
            or len(window) >= self._per_minute
        ):
            return False
        window.append(now)
        self._active[ip] += 1
        return True

    def should_report(self, ip: str) -> bool:
        """Allow one rejection event per source per minute, so floods cannot fill the spool."""
        ip, now = source_key(ip), self._clock()
        if len(self._reported) >= self.MAX_TRACKED:
            self._reported = {k: t for k, t in self._reported.items() if now - t < 60}
        if now - self._reported.get(ip, -60.0) < 60 or len(self._reported) >= self.MAX_TRACKED:
            return False
        self._reported[ip] = now
        return True

    def release(self, ip: str) -> None:
        ip = source_key(ip)
        self._active[ip] -= 1
        if self._active[ip] <= 0:
            del self._active[ip]

    def _prune(self, now: float) -> None:
        stale = [ip for ip, w in self._recent.items() if not w or now - w[-1] >= 60]
        for ip in stale:
            del self._recent[ip]
