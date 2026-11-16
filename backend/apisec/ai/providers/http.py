"""Providers reached over plain HTTP: OpenAI-compatible servers (also OpenRouter, LM Studio) and Ollama."""

from __future__ import annotations

from typing import Any

from apisec.ai.providers.base import Completion, Provider, provider_error
from apisec.domain.coerce import as_dict, as_list


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _cost(value: Any) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0 else None


class OpenAICompatibleProvider(Provider):
    """Any server implementing POST /chat/completions with JSON-schema response_format."""

    kind = "openai_compatible"
    requires_key = True
    reports_cost = False  # only trust a cost field from a service documented to send one

    async def complete(self, *, system: str, user: str, schema: dict[str, Any], max_tokens: int) -> Completion:
        body: dict[str, Any] = {
            "model": self.spec.model,
            "max_tokens": max_tokens,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "response_format": {"type": "json_schema", "json_schema": {"name": "apisec_output", "strict": True, "schema": schema}},
        }
        if self.reports_cost:
            body["usage"] = {"include": True}  # OpenRouter usage accounting
        data = await self._request("POST", "/chat/completions", body)
        try:
            choice = data["choices"][0]
            text = choice["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise provider_error(f"{self.spec.key}: response has no message content") from None
        if not isinstance(text, str):
            raise provider_error(f"{self.spec.key}: response has no message content")
        if choice.get("finish_reason") == "length":
            raise provider_error(f"{self.spec.key}: output was cut off at max_tokens")
        usage = as_dict(data.get("usage"))
        return Completion(text=text, model=str(data.get("model") or self.spec.model),
                          input_tokens=_int(usage.get("prompt_tokens")), output_tokens=_int(usage.get("completion_tokens")),
                          provider_cost_usd=_cost(usage.get("cost")) if self.reports_cost else None)  # fmt: skip

    async def health(self) -> dict[str, Any]:
        data = await self._request("GET", "/models")
        models = [str(row.get("id")) for row in as_list(data.get("data")) if isinstance(row, dict)]
        return {"ok": True, "model": self.spec.model, "model_listed": self.spec.model in models if models else None}


class OpenRouterProvider(OpenAICompatibleProvider):
    kind = "openrouter"
    default_base_url = "https://openrouter.ai/api/v1"
    reports_cost = True  # OpenRouter returns usage.cost (credits, USD) with each completion


class LMStudioProvider(OpenAICompatibleProvider):
    kind = "lmstudio"
    default_base_url = "http://127.0.0.1:1234/v1"
    requires_key = False


class OllamaProvider(Provider):
    kind = "ollama"
    default_base_url = "http://127.0.0.1:11434"
    requires_key = False

    async def complete(self, *, system: str, user: str, schema: dict[str, Any], max_tokens: int) -> Completion:
        body = {
            "model": self.spec.model,
            "stream": False,
            "format": schema,
            "options": {"num_predict": max_tokens},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        data = await self._request("POST", "/api/chat", body)
        message = data.get("message")
        text = message.get("content") if isinstance(message, dict) else None
        if not isinstance(text, str):
            raise provider_error(f"{self.spec.key}: response has no message content")
        if data.get("done_reason") == "length":
            raise provider_error(f"{self.spec.key}: output was cut off at max_tokens")
        return Completion(text=text, model=str(data.get("model") or self.spec.model),
                          input_tokens=_int(data.get("prompt_eval_count")), output_tokens=_int(data.get("eval_count")))  # fmt: skip

    async def health(self) -> dict[str, Any]:
        data = await self._request("GET", "/api/tags")
        rows = as_list(data.get("models"))
        names = [str(row.get("name")) for row in rows if isinstance(row, dict)]
        return {
            "ok": True,
            "model": self.spec.model,
            "model_listed": any(n == self.spec.model or n.split(":")[0] == self.spec.model for n in names),
        }
