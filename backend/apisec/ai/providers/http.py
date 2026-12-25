"""Providers reached over plain HTTP: OpenAI-compatible services and servers, and Ollama."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from apisec.ai.providers.base import Completion, Embeddings, ModelInfo, Provider, listing_health, provider_error, strip_fence
from apisec.domain.coerce import as_dict, as_list
from apisec.domain.errors import ProviderError


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _positive(value: Any) -> int | None:
    return _int(value) or None


def _cost(value: Any) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0 else None


def _vector(value: Any, key: str) -> list[float]:
    row = as_list(value)
    if not row or not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in row):
        raise provider_error(f"{key}: response has no usable embedding")
    return [float(x) for x in row]


class OpenAICompatibleProvider(Provider):
    """Any service, gateway or server implementing POST /chat/completions under a base URL."""

    kind = "openai_compatible"
    title = "OpenAI-compatible (any base URL)"
    endpoint_suffixes = ("/chat/completions",)
    key_env_hint = "OPENAI_API_KEY"
    requires_key = True
    embeddings = True
    reports_cost = False  # only trust a cost field from a service documented to send one

    def _structured(self, system: str, schema: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
        """How to ask this server for the schema. Without server-side enforcement the schema goes in the prompt."""
        mode = self.spec.options.get("structured_output") or self.structured_output
        if mode == "json_schema":
            return system, {"type": "json_schema", "json_schema": {"name": "apisec_output", "strict": True, "schema": schema}}
        system = f"{system}\n\nReply in json. The JSON object must match this JSON Schema exactly:\n{json.dumps(schema)}"
        return system, {"type": "json_object"} if mode == "json_object" else None

    async def complete(self, *, system: str, user: str, schema: dict[str, Any], max_tokens: int) -> Completion:
        system, response_format = self._structured(system, schema)
        # OpenAI's own endpoint replaced max_tokens; compatible servers still expect the original name.
        openai = urlsplit(self.spec.base_url).hostname == "api.openai.com"
        limit = self.spec.options.get("max_tokens_field") or ("max_completion_tokens" if openai else "max_tokens")
        body: dict[str, Any] = {
            "model": self.spec.model,
            limit: max_tokens,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        if response_format is not None:
            body["response_format"] = response_format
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
        if response_format is None or response_format["type"] != "json_schema":
            text = strip_fence(text)
        usage = as_dict(data.get("usage"))
        return Completion(text=text, model=str(data.get("model") or self.spec.model),
                          input_tokens=_int(usage.get("prompt_tokens")), output_tokens=_int(usage.get("completion_tokens")),
                          provider_cost_usd=_cost(usage.get("cost")) if self.reports_cost else None)  # fmt: skip

    async def health(self) -> dict[str, Any]:
        return await listing_health(self)

    def _model_id(self, row: dict[str, Any]) -> str:
        return str(row.get("id") or "")

    def _model_info(self, row: dict[str, Any]) -> ModelInfo:
        """Context sizes are not part of the OpenAI listing; these are the extensions servers are known to add."""
        window = next((v for k in ("context_length", "max_context_length", "max_model_len") if (v := _positive(row.get(k)))), None)
        params = row.get("supported_parameters")
        structured = "structured_outputs" in params if isinstance(params, list) else None
        return ModelInfo(id=self._model_id(row), context_window=window, structured_output=structured,
                         max_output_tokens=_positive(as_dict(row.get("top_provider")).get("max_completion_tokens")))  # fmt: skip

    async def models(self) -> list[ModelInfo]:
        data = await self._request("GET", "/models")
        return [i for row in as_list(data.get("data")) if isinstance(row, dict) and (i := self._model_info(row)).id]

    async def embed(self, texts: list[str], model: str) -> Embeddings:
        data = await self._request("POST", "/embeddings", {"model": model, "input": texts})
        rows = [as_dict(r) for r in as_list(data.get("data"))]
        if all(isinstance(r.get("index"), int) for r in rows):
            rows.sort(key=lambda r: r["index"])
        vectors = [_vector(r.get("embedding"), self.spec.key) for r in rows]
        if len(vectors) != len(texts):
            raise provider_error(f"{self.spec.key}: expected {len(texts)} embeddings, got {len(vectors)}")
        return Embeddings(vectors, str(data.get("model") or model), _int(as_dict(data.get("usage")).get("prompt_tokens")))


class OpenRouterProvider(OpenAICompatibleProvider):
    kind = "openrouter"
    title = "OpenRouter"
    key_env_hint = "OPENROUTER_API_KEY"
    default_base_url = "https://openrouter.ai/api/v1"
    embeddings = False
    reports_cost = True  # OpenRouter returns usage.cost (credits, USD) with each completion


class LMStudioProvider(OpenAICompatibleProvider):
    kind = "lmstudio"
    title = "LM Studio"
    key_env_hint = ""
    default_base_url = "http://127.0.0.1:1234/v1"
    requires_key = False


class VLLMProvider(OpenAICompatibleProvider):
    """A self-hosted vLLM server. No default address: its usual port, 8000, is also APIsec's."""

    kind = "vllm"
    title = "vLLM"
    key_env_hint = ""
    requires_key = False


class GeminiProvider(OpenAICompatibleProvider):
    """Google Gemini through its OpenAI-compatible endpoint."""

    kind = "gemini"
    title = "Google Gemini"
    key_env_hint = "GEMINI_API_KEY"
    default_base_url = "https://generativelanguage.googleapis.com/v1beta/openai"

    def _model_id(self, row: dict[str, Any]) -> str:
        return str(row.get("id") or "").removeprefix("models/")


class MistralProvider(OpenAICompatibleProvider):
    kind = "mistral"
    title = "Mistral"
    key_env_hint = "MISTRAL_API_KEY"
    default_base_url = "https://api.mistral.ai/v1"


class DeepSeekProvider(OpenAICompatibleProvider):
    """DeepSeek documents JSON mode only, so the schema is sent as instructions and checked on return."""

    kind = "deepseek"
    title = "DeepSeek"
    key_env_hint = "DEEPSEEK_API_KEY"
    default_base_url = "https://api.deepseek.com"
    structured_output = "json_object"
    embeddings = False


class OllamaProvider(Provider):
    kind = "ollama"
    title = "Ollama"
    default_base_url = "http://127.0.0.1:11434"
    requires_key = False
    embeddings = True

    async def complete(self, *, system: str, user: str, schema: dict[str, Any], max_tokens: int) -> Completion:
        options: dict[str, Any] = {"num_predict": max_tokens}
        if window := _positive(self.spec.options.get("context_window")):
            options["num_ctx"] = window  # otherwise Ollama applies its own, often small, default and truncates silently
        body = {
            "model": self.spec.model,
            "stream": False,
            "format": schema,
            "options": options,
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

    async def _names(self) -> list[str]:
        data = await self._request("GET", "/api/tags")
        return [str(row.get("name")) for row in as_list(data.get("models")) if isinstance(row, dict) and row.get("name")]

    async def health(self) -> dict[str, Any]:
        names = await self._names()
        return {
            "ok": True,
            "model": self.spec.model,
            "model_listed": any(n == self.spec.model or n.split(":")[0] == self.spec.model for n in names),
        }

    async def models(self) -> list[ModelInfo]:
        return [ModelInfo(id=n) for n in await self._names()]

    async def model_info(self) -> ModelInfo | None:
        try:
            data = await self._request("POST", "/api/show", {"model": self.spec.model})
        except ProviderError as exc:
            if exc.details.get("status") == 404:
                return None
            raise
        info = as_dict(data.get("model_info"))  # e.g. {"llama.context_length": 131072}
        window = next((v for k, x in info.items() if k.endswith(".context_length") and (v := _positive(x))), None)
        return ModelInfo(id=self.spec.model, context_window=window)

    async def embed(self, texts: list[str], model: str) -> Embeddings:
        data = await self._request("POST", "/api/embed", {"model": model, "input": texts})
        vectors = [_vector(v, self.spec.key) for v in as_list(data.get("embeddings"))]
        if len(vectors) != len(texts):
            raise provider_error(f"{self.spec.key}: expected {len(texts)} embeddings, got {len(vectors)}")
        return Embeddings(vectors, str(data.get("model") or model), _int(data.get("prompt_eval_count")))
