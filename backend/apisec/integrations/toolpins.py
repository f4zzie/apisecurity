"""Pinned versions of external tools, read from configs/tools.lock.json (the single source)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

LOCK_PATH = Path(__file__).resolve().parents[3] / "configs" / "tools.lock.json"


@lru_cache
def tool_pins() -> dict[str, dict[str, Any]]:
    try:
        return dict(json.loads(LOCK_PATH.read_text())["tools"])
    except (OSError, ValueError, KeyError):
        return {}


def pin(name: str) -> dict[str, Any]:
    return tool_pins().get(name, {})
