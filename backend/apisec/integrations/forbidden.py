"""Tools APIsec must never install, invoke, wrap or fall back to. Enforced at every choke point."""

from __future__ import annotations

import os
import re

from apisec.domain.errors import ForbiddenTool

FORBIDDEN_TOOLS = frozenset({"amass", "nuclei"})
_PATTERN = re.compile(r"(^|[^a-z0-9])(" + "|".join(sorted(FORBIDDEN_TOOLS)) + r")([^a-z0-9]|$)", re.I)


def is_forbidden(name: str) -> bool:
    base = os.path.basename(name).lower()
    base = re.sub(r"\.(exe|sh|py|bin)$", "", base)
    return base in FORBIDDEN_TOOLS or bool(_PATTERN.search(base))


def assert_tool_allowed(name: str) -> None:
    if is_forbidden(name):
        raise ForbiddenTool(f"{os.path.basename(name)!r} is excluded from APIsec by policy and will not be used")


def assert_argv_allowed(argv: list[str]) -> None:
    """Refuse a command line that is, or delegates to, a forbidden tool."""
    for i, arg in enumerate(argv):
        # argv[0] is the program; later elements are checked when they look like program paths.
        if i == 0 or os.path.basename(arg).lower() in FORBIDDEN_TOOLS:
            assert_tool_allowed(arg)
