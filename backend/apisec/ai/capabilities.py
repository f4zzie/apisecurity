"""Model capability registry.

Every value carries where it came from, strongest first:

  operator  - set in the provider's options
  provider  - reported by the provider's own API during a connection test
  api       - a property of the provider kind's documented API, not of the individual model
  unknown   - nobody said; callers must not assume a value
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from apisec.ai.providers import PROVIDER_KINDS, ModelInfo
from apisec.domain.events import utcnow
from apisec.infrastructure.db import models as m

CHARS_PER_TOKEN = 3  # deliberately low for JSON and paths, so the estimate errs towards "too large"


def discovered(s: Session) -> dict[tuple[str, str], m.AIModelCapability]:
    return {(r.provider, r.model): r for r in s.scalars(select(m.AIModelCapability))}


def store(s: Session, provider: str, model: str, info: ModelInfo) -> None:
    row = s.scalar(select(m.AIModelCapability).where(m.AIModelCapability.provider == provider, m.AIModelCapability.model == model))
    if row is None:
        row = m.AIModelCapability(provider=provider, model=model)
        s.add(row)
    row.context_window, row.max_output_tokens, row.structured_output = info.context_window, info.max_output_tokens, info.structured_output
    row.checked_at = utcnow()


def resolve(row: m.AIProvider, found: m.AIModelCapability | None) -> dict[str, dict[str, Any]]:
    """Capabilities of the provider's configured model, each as {value, source}."""
    cls = PROVIDER_KINDS.get(row.kind)

    def number(name: str) -> dict[str, Any]:
        if row.config.get(name):
            return {"value": int(row.config[name]), "source": "operator"}
        value = getattr(found, name, None)
        return {"value": value, "source": "provider"} if value else {"value": None, "source": "unknown"}

    if row.config.get("structured_output"):
        structured = {"value": row.config["structured_output"], "source": "operator"}
    elif found is not None and found.structured_output is False:
        structured = {"value": "unsupported", "source": "provider"}
    else:
        reported = found is not None and found.structured_output is True
        structured = {"value": cls.structured_output if cls else None, "source": "provider" if reported else "api"}
    return {
        "context_window": number("context_window"),
        "max_output_tokens": number("max_output_tokens"),
        "structured_output": structured,
        "streaming": {"value": cls.streaming if cls else None, "source": "api"},
        "embeddings": {"value": cls.embeddings if cls else None, "source": "api"},
    }


def estimate_tokens(chars: int) -> int:
    return chars // CHARS_PER_TOKEN + 1


def refusal(caps: dict[str, dict[str, Any]], prompt_chars: int, max_tokens: int) -> str:
    """Why this model cannot take the request, or an empty string. An unknown window never refuses."""
    if caps["structured_output"]["value"] == "unsupported":
        return "the provider reports that this model does not support structured output"
    window = caps["context_window"]["value"]
    needed = estimate_tokens(prompt_chars) + max_tokens
    if window and needed > window:
        return f"needs about {needed} tokens, more than the model's {window}-token context window"
    return ""
