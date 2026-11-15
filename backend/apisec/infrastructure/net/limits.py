from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

from apisec.domain.errors import BudgetExceeded, ScanCancelled


@dataclass(frozen=True)
class Limits:
    """Every bound on outbound activity for one scan. Defaults are deliberately conservative."""

    global_concurrency: int = 10
    per_host_concurrency: int = 4
    global_rps: float = 20.0
    per_host_rps: float = 5.0
    total_requests: int = 5000
    crawl_depth: int = 3
    max_response_bytes: int = 2 * 1024 * 1024
    connect_timeout: float = 5.0
    read_timeout: float = 15.0
    total_timeout: float = 30.0
    max_retries: int = 2
    backoff_base: float = 0.5
    backoff_max: float = 10.0
    max_retry_after: float = 30.0
    max_redirects: int = 5
    # stop conditions
    max_consecutive_errors_per_host: int = 10
    max_rate_limited_per_host: int = 5
    # method policy
    allow_state_changing: bool = False
    allow_post_reads: bool = False  # e.g. GraphQL queries over POST
    scan_timeout_seconds: int = 3600

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Limits:
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)


class CancelToken:
    """Cooperative cancellation plus an external kill switch (database/Redis flag)."""

    def __init__(self, external: Callable[[], bool] | None = None, poll_interval: float = 1.0) -> None:
        self._flag = False
        self._external = external
        self._poll = poll_interval
        self._last = 0.0
        self.reason = ""

    def cancel(self, reason: str = "cancelled") -> None:
        self._flag = True
        self.reason = self.reason or reason

    @property
    def cancelled(self) -> bool:
        if self._flag:
            return True
        if self._external is not None:
            now = time.monotonic()
            if now - self._last >= self._poll:
                self._last = now
                if self._external():
                    self.cancel("kill switch")
        return self._flag

    def raise_if_cancelled(self) -> None:
        if self.cancelled:
            raise ScanCancelled(self.reason or "cancelled")


class TokenBucket:
    def __init__(self, rate: float, burst: float | None = None) -> None:
        self.rate = max(rate, 0.001)
        self.capacity = burst if burst is not None else max(1.0, rate)
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self, cancel: CancelToken | None = None) -> None:
        async with self._lock:
            while True:
                now = time.monotonic()
                self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
                self.updated = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                if cancel is not None:
                    cancel.raise_if_cancelled()
                await asyncio.sleep(min((1 - self.tokens) / self.rate, 0.25))


@dataclass
class Budget:
    """Total request budget shared by the broker, the egress proxy and Go workers."""

    limit: int
    used: int = 0
    blocked: int = 0
    by_purpose: dict[str, int] = field(default_factory=dict)

    @property
    def remaining(self) -> int:
        return max(self.limit - self.used, 0)

    def consume(self, n: int = 1, purpose: str = "") -> None:
        if self.used + n > self.limit:
            raise BudgetExceeded("scan request budget exhausted", limit=self.limit, used=self.used)
        self.used += n
        if purpose:
            self.by_purpose[purpose] = self.by_purpose.get(purpose, 0) + n

    def reserve(self, n: int, purpose: str = "") -> int:
        """Hand out up to n requests (for workers that spend budget out of process)."""
        granted = min(n, self.remaining)
        if granted:
            self.consume(granted, purpose)
        return granted

    def refund(self, n: int, purpose: str = "") -> None:
        n = min(n, self.used)
        self.used -= n
        if purpose and purpose in self.by_purpose:
            self.by_purpose[purpose] = max(self.by_purpose[purpose] - n, 0)
