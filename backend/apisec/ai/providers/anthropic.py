"""Claude through the official Anthropic SDK (optional extra: `uv sync --extra ai`)."""

from __future__ import annotations

import json
from dataclasses import replace
from functools import partial
from typing import Any

from apisec.ai.providers.base import (
    Completion,
    ModelInfo,
    Provider,
    cap_response,
    check_connections,
    listing_health,
    provider_error,
    proxy_failed,
    strip_fence,
)
from apisec.domain.errors import ApisecError

DEFAULT_MODEL = "claude-opus-5-5"
API_URL = "https://api.anthropic.com"


class AnthropicProvider(Provider):
    kind = "anthropic"
    title = "Anthropic Claude"
    key_env_hint = "ANTHROPIC_API_KEY"
    default_base_url = ""  # the SDK's default endpoint
    requires_key = True
    endpoint_suffixes = ("/v1/messages", "/v1")  # the SDK adds /v1/messages
    default_thinking = "adaptive"

    def _auth(self, anthropic: Any) -> dict[str, Any]:
        return {"api_key": self.spec.api_key}

    def _sdk(self) -> Any:
        try:
            import anthropic
        except ImportError:
            raise provider_error("the anthropic package is not installed (uv sync --extra ai)") from None
        return anthropic

    def _open(self, anthropic: Any) -> Any:
        import httpx2  # the SDK's HTTP library

        # An explicit client: never inherit proxy settings or credentials from the environment.
        transport: Any = self.transport  # tests
        if transport is None and not self.spec.proxy:
            transport = check_connections(httpx2.AsyncHTTPTransport(trust_env=False), self.spec.key)
        http_client = httpx2.AsyncClient(trust_env=False, transport=transport, proxy=None if transport else self.spec.proxy, follow_redirects=False,
                                         event_hooks={"response": [partial(cap_response, key=self.spec.key)]})  # fmt: skip
        # Retries and fallback are owned by the task router, so the SDK does not retry on its own.
        # The address is always explicit: the SDK would otherwise take it from ANTHROPIC_BASE_URL.
        auth = self._auth(anthropic)
        client = anthropic.AsyncAnthropic(**auth, base_url=self.spec.base_url or API_URL,
                                          timeout=self.spec.timeout, max_retries=0, http_client=http_client)  # fmt: skip
        client._custom_headers = auth.get("default_headers", {})  # drops what it read from ANTHROPIC_CUSTOM_HEADERS
        return client

    def _translate(self, anthropic: Any, exc: Exception) -> Exception:
        key = self.spec.key
        if isinstance(exc.__cause__, ApisecError):  # refused before connecting
            return exc.__cause__
        if isinstance(exc, anthropic.APITimeoutError):
            return provider_error(f"{key}: request timed out", retryable=True)
        if type(exc.__cause__).__name__ == "ProxyError":
            return proxy_failed(key, str(exc.__cause__))
        if isinstance(exc, anthropic.APIConnectionError):
            return provider_error(f"{key}: connection failed", retryable=True)
        if isinstance(exc, anthropic.APIStatusError):
            status = int(exc.status_code)
            return provider_error(f"{key}: HTTP {status}", retryable=status in (408, 429) or status >= 500, status=status)
        return provider_error(f"{key}: {type(exc).__name__}")

    async def complete(self, *, system: str, user: str, schema: dict[str, Any], max_tokens: int) -> Completion:
        anthropic = self._sdk()
        params: dict[str, Any] = {
            "model": self.spec.model or DEFAULT_MODEL,
            "max_tokens": max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        if (self.spec.options.get("structured_output") or self.structured_output) == "json_schema":
            params["output_config"] = {"format": {"type": "json_schema", "schema": schema}}
        else:
            params["system"] = f"{system}\n\nReply in json. The JSON object must match this JSON Schema exactly:\n{json.dumps(schema)}"
        if self.spec.options.get("thinking", self.default_thinking) == "adaptive":
            params["thinking"] = {"type": "adaptive"}
        async with self._open(anthropic) as client:
            try:
                resp = await client.messages.create(**params)
            except anthropic.AnthropicError as exc:
                raise self._translate(anthropic, exc) from None
        if resp.stop_reason == "refusal":
            raise provider_error(f"{self.spec.key}: the model declined the request")
        if resp.stop_reason == "max_tokens":
            raise provider_error(f"{self.spec.key}: output was cut off at max_tokens")
        text = "".join(block.text for block in resp.content if block.type == "text")
        return Completion(text=text, model=resp.model, input_tokens=resp.usage.input_tokens, output_tokens=resp.usage.output_tokens)

    async def health(self) -> dict[str, Any]:
        anthropic = self._sdk()
        model = self.spec.model or DEFAULT_MODEL
        async with self._open(anthropic) as client:
            try:
                info = await client.models.retrieve(model)
            except anthropic.AnthropicError as exc:
                raise self._translate(anthropic, exc) from None
        return {"ok": True, "model": info.id}

    @staticmethod
    def _info(row: Any) -> ModelInfo:
        structured = getattr(getattr(row, "capabilities", None), "structured_outputs", None)
        return ModelInfo(id=row.id, context_window=getattr(row, "max_input_tokens", None), max_output_tokens=getattr(row, "max_tokens", None),
                         structured_output=getattr(structured, "supported", None))  # fmt: skip

    async def models(self) -> list[ModelInfo]:
        anthropic = self._sdk()
        async with self._open(anthropic) as client:
            try:
                page = await client.models.list(limit=100)
            except anthropic.AnthropicError as exc:
                raise self._translate(anthropic, exc) from None
        return [self._info(row) for row in page.data]

    async def model_info(self) -> ModelInfo | None:
        anthropic = self._sdk()
        async with self._open(anthropic) as client:
            try:
                return self._info(await client.models.retrieve(self.spec.model or DEFAULT_MODEL))
            except anthropic.AnthropicError as exc:
                raise self._translate(anthropic, exc) from None


class AnthropicCompatibleProvider(AnthropicProvider):
    """A third-party service or gateway implementing POST /v1/messages under a base URL.

    Such services rarely implement Anthropic's newer request fields, so the defaults ask for JSON in
    the prompt and leave thinking off; both can be turned on where a service supports them.
    """

    kind = "anthropic_compatible"
    title = "Anthropic-compatible (any base URL)"
    key_env_hint = ""
    structured_output = "prompt"
    default_thinking = "off"

    def _auth(self, anthropic: Any) -> dict[str, Any]:
        key, name = self.spec.api_key, self.spec.options.get("auth_header", "x-api-key")
        # Exactly one credential header, the one configured: a gateway may reject or log an unexpected one.
        headers: dict[str, Any] = {**self.spec.headers, "Authorization": anthropic.Omit(), "X-Api-Key": anthropic.Omit()}
        if key and name == "authorization":
            headers["Authorization"] = f"Bearer {key}"
        elif key:
            headers["X-Api-Key" if name == "x-api-key" else name] = key
        return {"api_key": key or "unused", "default_headers": headers}

    async def complete(self, *, system: str, user: str, schema: dict[str, Any], max_tokens: int) -> Completion:
        c = await super().complete(system=system, user=user, schema=schema, max_tokens=max_tokens)
        return replace(c, text=strip_fence(c.text))

    async def health(self) -> dict[str, Any]:
        return await listing_health(self)

    async def model_info(self) -> ModelInfo | None:
        return next((i for i in await self.models() if i.id == self.spec.model), None)
