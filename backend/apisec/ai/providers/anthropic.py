"""Claude through the official Anthropic SDK (optional extra: `uv sync --extra ai`)."""

from __future__ import annotations

from typing import Any

from apisec.ai.providers.base import Completion, Provider, provider_error

DEFAULT_MODEL = "claude-opus-5-5"


class AnthropicProvider(Provider):
    kind = "anthropic"
    default_base_url = ""  # the SDK's default endpoint
    requires_key = True

    def _sdk(self) -> Any:
        try:
            import anthropic
        except ImportError:
            raise provider_error("the anthropic package is not installed (uv sync --extra ai)") from None
        return anthropic

    def _open(self, anthropic: Any) -> Any:
        import httpx2  # the SDK's HTTP library

        # An explicit client: never inherit proxy settings or credentials from the environment.
        if self.transport is not None:  # tests
            http_client = httpx2.AsyncClient(transport=self.transport, trust_env=False)  # type: ignore[arg-type]
        else:
            http_client = httpx2.AsyncClient(trust_env=False, proxy=self.spec.proxy or None, follow_redirects=False)
        # Retries and fallback are owned by the task router, so the SDK does not retry on its own.
        return anthropic.AsyncAnthropic(api_key=self.spec.api_key, base_url=self.spec.base_url or None,
                                        timeout=self.spec.timeout, max_retries=0, http_client=http_client)  # fmt: skip

    def _translate(self, anthropic: Any, exc: Exception) -> Exception:
        key = self.spec.key
        if isinstance(exc, anthropic.APITimeoutError):
            return provider_error(f"{key}: request timed out", retryable=True)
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
            "output_config": {"format": {"type": "json_schema", "schema": schema}},
        }
        if self.spec.options.get("thinking", "adaptive") == "adaptive":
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
