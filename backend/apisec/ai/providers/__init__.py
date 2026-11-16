"""Provider registry: the model back-ends APIsec can call."""

from __future__ import annotations

from apisec.ai.providers.anthropic import AnthropicProvider
from apisec.ai.providers.base import Completion, Provider, ProviderSpec, check_base_url
from apisec.ai.providers.http import LMStudioProvider, OllamaProvider, OpenAICompatibleProvider, OpenRouterProvider

PROVIDER_KINDS: dict[str, type[Provider]] = {
    cls.kind: cls for cls in (AnthropicProvider, OpenAICompatibleProvider, OpenRouterProvider, OllamaProvider, LMStudioProvider)
}

__all__ = ["PROVIDER_KINDS", "Completion", "Provider", "ProviderSpec", "check_base_url"]
