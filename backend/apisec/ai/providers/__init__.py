"""Provider registry: the model back-ends APIsec can call."""

from __future__ import annotations

from apisec.ai.providers.anthropic import AnthropicCompatibleProvider, AnthropicProvider
from apisec.ai.providers.base import Completion, Embeddings, ModelInfo, Provider, ProviderSpec, check_base_url
from apisec.ai.providers.http import (
    DeepSeekProvider,
    GeminiProvider,
    LMStudioProvider,
    MistralProvider,
    OllamaProvider,
    OpenAICompatibleProvider,
    OpenRouterProvider,
    VLLMProvider,
)

PROVIDER_KINDS: dict[str, type[Provider]] = {
    cls.kind: cls
    for cls in (
        AnthropicProvider, OpenAICompatibleProvider, OpenRouterProvider, GeminiProvider, MistralProvider, DeepSeekProvider,
        OllamaProvider, LMStudioProvider, VLLMProvider, AnthropicCompatibleProvider,
    )
}  # fmt: skip

__all__ = ["PROVIDER_KINDS", "Completion", "Embeddings", "ModelInfo", "Provider", "ProviderSpec", "check_base_url"]
