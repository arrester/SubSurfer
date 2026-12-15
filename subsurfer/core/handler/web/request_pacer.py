"""Request pacing shared by the workers in one web scan."""

import asyncio
import random
from contextlib import asynccontextmanager
from typing import Optional


_BASE_INTERVAL = 0.1
_MAX_BACKOFF_LEVEL = 3
_SIGNAL_WINDOW = 10.0
_RECOVERY_QUIET_PERIOD = 5.0
_RECOVERY_RESPONSES = 8


class HostUnavailable(Exception):
    """The host has asked the scanner to stop sending requests."""


class RequestPacer:
    def __init__(self, concurrency: int):
        self._concurrency = concurrency
        self._start_lock = asyncio.Lock()
        self._completed = asyncio.Event()
        self._in_flight = 0
        self._last_start = float('-inf')
        self._last_signal = float('-inf')
        self._last_recovery = float('-inf')
        self._clean_responses = 0
        self._backoff_level = 0
        self._jitter = 0.0
        self._blocked_hosts = set()

    def is_blocked(self, host: str) -> bool:
        return host.lower().rstrip('.') in self._blocked_hosts

    def record_signal(self, host: Optional[str] = None, *, immediate: bool = False) -> None:
        now = asyncio.get_running_loop().time()
        if host is not None:
            self._blocked_hosts.add(host.lower().rstrip('.'))
        if immediate or now - self._last_signal <= _SIGNAL_WINDOW:
            self._backoff_level = min(_MAX_BACKOFF_LEVEL, self._backoff_level + 1)
        self._last_signal = now
        self._clean_responses = 0

    def record_response(self) -> None:
        if not self._backoff_level:
            return
        now = asyncio.get_running_loop().time()
        self._clean_responses += 1
        last_change = max(self._last_signal, self._last_recovery)
        if self._clean_responses >= _RECOVERY_RESPONSES and now - last_change >= _RECOVERY_QUIET_PERIOD:
            self._backoff_level -= 1
            self._last_recovery = now
            self._clean_responses = 0

    @asynccontextmanager
    async def request(self, host: str):
        loop = asyncio.get_running_loop()
        async with self._start_lock:
            while not self.is_blocked(host):
                scale = 2 ** self._backoff_level
                limit = (self._concurrency + scale - 1) // scale
                if self._in_flight >= limit:
                    self._completed.clear()
                    await self._completed.wait()
                    continue

                now = loop.time()
                delay = self._last_start + _BASE_INTERVAL * scale + self._jitter - now
                if delay > 0:
                    await asyncio.sleep(delay)
                    continue

                # Base the next gap on this actual start, even after an idle period.
                self._last_start = now
                self._jitter = random.uniform(0, _BASE_INTERVAL / 10)
                self._in_flight += 1
                break
            else:
                raise HostUnavailable(host)

        try:
            yield
        finally:
            self._in_flight -= 1
            self._completed.set()
