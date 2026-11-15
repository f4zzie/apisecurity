"""Job queue and cross-process kill switch. Redis in deployments, in-memory for single-process use."""

from __future__ import annotations

import json
import queue as stdqueue
import threading
from typing import Any, Protocol

from apisec.config.settings import get_settings

QUEUE_KEY = "apisec:jobs"
PROCESSING_KEY = "apisec:jobs:processing"
CANCEL_PREFIX = "apisec:cancel:"


class JobQueue(Protocol):
    def enqueue(self, job: dict[str, Any]) -> None: ...
    def dequeue(self, timeout: float = 1.0) -> dict[str, Any] | None: ...
    def ack(self, job: dict[str, Any]) -> None: ...
    def depth(self) -> int: ...
    def signal_cancel(self, scan_id: str) -> None: ...
    def is_cancelled(self, scan_id: str) -> bool: ...
    def healthy(self) -> bool: ...


class MemoryQueue:
    def __init__(self) -> None:
        self._q: stdqueue.Queue[dict[str, Any]] = stdqueue.Queue()
        self._cancel: set[str] = set()
        self._lock = threading.Lock()

    def enqueue(self, job: dict[str, Any]) -> None:
        self._q.put(json.loads(json.dumps(job)))

    def dequeue(self, timeout: float = 1.0) -> dict[str, Any] | None:
        try:
            return self._q.get(timeout=timeout) if timeout > 0 else self._q.get_nowait()
        except stdqueue.Empty:
            return None

    def ack(self, job: dict[str, Any]) -> None:
        return None

    def depth(self) -> int:
        return self._q.qsize()

    def signal_cancel(self, scan_id: str) -> None:
        with self._lock:
            self._cancel.add(scan_id)

    def is_cancelled(self, scan_id: str) -> bool:
        return scan_id in self._cancel

    def healthy(self) -> bool:
        return True


class RedisQueue:
    """Reliable queue: jobs move to a processing list until acked, so a crashed worker loses nothing."""

    def __init__(self, url: str | None = None, client: Any = None) -> None:
        if client is None:
            import redis

            client = redis.Redis.from_url(url or get_settings().redis_url, decode_responses=True)
        self._r = client

    def enqueue(self, job: dict[str, Any]) -> None:
        self._r.lpush(QUEUE_KEY, json.dumps(job, sort_keys=True))

    def dequeue(self, timeout: float = 1.0) -> dict[str, Any] | None:
        raw = self._r.blmove(QUEUE_KEY, PROCESSING_KEY, max(timeout, 0.05), "RIGHT", "LEFT")
        return json.loads(raw) if raw else None

    def ack(self, job: dict[str, Any]) -> None:
        self._r.lrem(PROCESSING_KEY, 1, json.dumps(job, sort_keys=True))

    def requeue_orphans(self) -> int:
        """Move jobs left in the processing list (worker died) back to the queue."""
        n = 0
        while self._r.lmove(PROCESSING_KEY, QUEUE_KEY, "RIGHT", "LEFT"):
            n += 1
        return n

    def depth(self) -> int:
        return int(self._r.llen(QUEUE_KEY))

    def signal_cancel(self, scan_id: str) -> None:
        self._r.set(CANCEL_PREFIX + scan_id, "1", ex=86400)

    def is_cancelled(self, scan_id: str) -> bool:
        return bool(self._r.exists(CANCEL_PREFIX + scan_id))

    def healthy(self) -> bool:
        try:
            return bool(self._r.ping())
        except Exception:  # noqa: BLE001 - health probe reports, never raises
            return False


_queue: JobQueue | None = None


def get_queue() -> JobQueue:
    global _queue
    if _queue is None:
        _queue = RedisQueue() if get_settings().redis_url else MemoryQueue()
    return _queue


def set_queue(q: JobQueue | None) -> None:
    global _queue
    _queue = q
