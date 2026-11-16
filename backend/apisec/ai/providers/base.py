"""Provider contract. A provider turns (system, user, JSON Schema) into text plus token counts.

Providers know nothing about tasks, projects or the database. They never receive tools, so a
model cannot act: it can only return text, which the caller validates before using.
"""

from __future__ import annotations

import ipaddress
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from apisec.domain.errors import ProviderError, ValidationFailed

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_LOCAL_NAMES = {"localhost", "host.docker.internal"}


@dataclass(frozen=True)
class ProviderSpec:
    key: str
    kind: str
    model: str
    base_url: str = ""
    api_key: str = field(default="", repr=False)
    timeout: float = 60.0
    options: dict[str, Any] = field(default_factory=dict)
    proxy: str = ""  # outbound proxy URL for remote providers in container deployments


@dataclass(frozen=True)
class Completion:
    text: str
    model: str
    # None: the provider did not report usage. Never guessed.
    input_tokens: int | None = None
    output_tokens: int | None = None
    # Cost the provider itself reported for this call (e.g. OpenRouter usage accounting), in USD.
    provider_cost_usd: float | None = None


def provider_error(message: str, *, retryable: bool = False, status: int | None = None) -> ProviderError:
    return ProviderError(message, retryable=retryable, status=status)


def is_local_url(url: str) -> bool:
    """True for a model server on this host or a private network (reached directly, never via the outbound proxy)."""
    host = (urlsplit(url).hostname or "").lower()
    if host in _LOCAL_NAMES or ("." not in host and ":" not in host):  # single-label names: compose/k8s service names
        return bool(host)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private


def check_base_url(url: str, *, allow_http: bool = False) -> str:
    """Operator-supplied provider URL: https, or http only to a local model server.

    Link-local addresses (cloud metadata) are never accepted.
    """
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        raise ValidationFailed("provider base_url is not a valid URL") from None
    if parts.scheme not in ("http", "https") or not host or parts.username or parts.password or parts.query or parts.fragment:
        raise ValidationFailed("provider base_url must be a plain http(s) URL without credentials or query")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    # Single-label names are container/cluster service names (e.g. http://ollama:11434).
    local = host in _LOCAL_NAMES or (ip is None and "." not in host)
    if ip is not None:
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            raise ValidationFailed("provider base_url points at a refused address range")
        local = ip.is_loopback or ip.is_private
    if parts.scheme == "http" and not (local or allow_http):
        raise ValidationFailed("provider base_url must use https unless it is a local model server")
    return url.rstrip("/")


class Provider(ABC):
    kind = ""
    default_base_url = ""
    requires_key = True

    def __init__(self, spec: ProviderSpec, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.spec = spec
        self.transport = transport

    @abstractmethod
    async def complete(self, *, system: str, user: str, schema: dict[str, Any], max_tokens: int) -> Completion:
        """Return the model's text for one request. Raises ProviderError."""

    @abstractmethod
    async def health(self) -> dict[str, Any]:
        """Cheap reachability/credential check. Raises ProviderError."""

    # -- shared HTTP plumbing for the non-SDK providers -----------------------------------------
    def _client(self) -> httpx.AsyncClient:
        headers = {"Authorization": f"Bearer {self.spec.api_key}"} if self.spec.api_key else {}
        return httpx.AsyncClient(base_url=self.spec.base_url, timeout=self.spec.timeout, follow_redirects=False,
                                 trust_env=False, transport=self.transport, headers=headers,
                                 proxy=self.spec.proxy or None if self.transport is None else None)  # fmt: skip

    async def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            async with self._client() as client:
                resp = await client.request(method, path, json=body)
        except httpx.TimeoutException:
            raise provider_error(f"{self.spec.key}: request timed out", retryable=True) from None
        except httpx.HTTPError as exc:
            raise provider_error(f"{self.spec.key}: connection failed ({type(exc).__name__})", retryable=True) from None
        if resp.status_code >= 400:
            # The body may echo the prompt; report the status only.
            raise provider_error(f"{self.spec.key}: HTTP {resp.status_code}", retryable=resp.status_code in (408, 429) or resp.status_code >= 500,
                                 status=resp.status_code)  # fmt: skip
        if len(resp.content) > MAX_RESPONSE_BYTES:
            raise provider_error(f"{self.spec.key}: response too large")
        try:
            data = resp.json()
        except ValueError:
            raise provider_error(f"{self.spec.key}: response is not JSON") from None
        if not isinstance(data, dict):
            raise provider_error(f"{self.spec.key}: unexpected response shape")
        return data
