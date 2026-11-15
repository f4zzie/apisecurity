"""Structured logs, Prometheus metrics and trace-context propagation.

Log records carry scan_id/trace_id from context variables and pass through the redactor, so
credentials can never be written by accident. Trace ids follow W3C traceparent so the API, the
orchestrator and the Go workers share one trace.
"""

from __future__ import annotations

import contextvars
import json
import logging
import secrets
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest

from apisec.domain.redaction import Redactor

scan_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("scan_id", default="")
trace_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("trace_id", default="")
span_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("span_id", default="")

_redactor = Redactor(pii=())
_RESERVED = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + f".{int(record.msecs):03d}Z",
            "level": record.levelname,
            "logger": record.name,
            "msg": _redactor.text(record.getMessage()),
        }
        for name, var in (("scan_id", scan_id_var), ("trace_id", trace_id_var), ("span_id", span_id_var)):
            if var.get():
                out[name] = var.get()
        for k, v in record.__dict__.items():
            if k not in _RESERVED and not k.startswith("_"):
                out[k] = _redactor.data(v) if isinstance(v, (dict, list, str)) else v
        if record.exc_info:
            out["exc"] = _redactor.text(self.formatException(record.exc_info))[-4000:]
        return json.dumps(out, default=str)


def configure_logging(level: str = "INFO", json_logs: bool = True) -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter() if json_logs else logging.Formatter("%(levelname)s %(name)s %(message)s"))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    for noisy in ("httpx", "httpcore", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def new_trace_id() -> str:
    return secrets.token_hex(16)


def traceparent() -> str:
    return f"00-{trace_id_var.get() or new_trace_id()}-{span_id_var.get() or secrets.token_hex(8)}-01"


def adopt_traceparent(header: str | None) -> str:
    parts = (header or "").split("-")
    trace = parts[1] if len(parts) == 4 and len(parts[1]) == 32 else new_trace_id()
    trace_id_var.set(trace)
    return trace


@contextmanager
def span(name: str, **attrs: Any) -> Iterator[None]:
    """A lightweight span: timed, logged with trace/span ids, and recorded as a metric."""
    parent = span_id_var.get()
    token = span_id_var.set(secrets.token_hex(8))
    start = time.monotonic()
    status = "ok"
    try:
        yield
    except BaseException:
        status = "error"
        raise
    finally:
        dur = time.monotonic() - start
        SPAN_SECONDS.labels(name=name, status=status).observe(dur)
        logging.getLogger("apisec.trace").debug(
            "span", extra={"span": name, "parent_span_id": parent, "duration_ms": round(dur * 1000, 1),
                           "status": status, **attrs},
        )  # fmt: skip
        span_id_var.reset(token)


REGISTRY = CollectorRegistry()
REQUESTS = Counter("apisec_outbound_requests_total", "Outbound requests", ["purpose", "outcome"], registry=REGISTRY)
BLOCKED = Counter("apisec_scope_blocked_total", "Requests refused by scope policy", ["reason"], registry=REGISTRY)
ADAPTER_SECONDS = Histogram("apisec_adapter_duration_seconds", "Adapter runtime", ["adapter", "status"],
                            registry=REGISTRY, buckets=(0.1, 0.5, 1, 5, 15, 60, 300, 900))  # fmt: skip
ADAPTER_FAILURES = Counter("apisec_adapter_failures_total", "Adapter failures", ["adapter", "status"], registry=REGISTRY)
QUEUE_DEPTH = Gauge("apisec_queue_depth", "Jobs waiting", registry=REGISTRY)
BUDGET_USED = Gauge("apisec_scan_budget_used", "Request budget consumed by the running scan", ["scan_id"], registry=REGISTRY)
TESTS = Counter("apisec_test_executions_total", "Security test executions", ["test", "outcome"], registry=REGISTRY)
SCANS = Counter("apisec_scans_total", "Scans by final status", ["profile", "status"], registry=REGISTRY)
SPAN_SECONDS = Histogram("apisec_span_duration_seconds", "Span duration", ["name", "status"], registry=REGISTRY)
AI_TOKENS = Counter("apisec_ai_tokens_total", "AI tokens", ["provider", "direction"], registry=REGISTRY)


def render_metrics() -> bytes:
    return generate_latest(REGISTRY)
