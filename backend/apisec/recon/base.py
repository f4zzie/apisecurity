"""Adapter contract. Adapters turn a source into DiscoveryEvents; they never persist anything."""

from __future__ import annotations

import asyncio
import re
import tempfile
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from apisec.domain.enums import Classification
from apisec.domain.events import DiscoveryEvent
from apisec.domain.scope import ScopePolicy
from apisec.infrastructure.net.limits import Budget, CancelToken, Limits
from apisec.integrations.forbidden import assert_tool_allowed
from apisec.recon.process import ProcessLimits, ProcessResult, capture, find_binary, run_tool

if TYPE_CHECKING:
    from apisec.infrastructure.net.broker import AuthMaterial, RequestBroker

STAGES = (
    "passive_discovery", "active_discovery", "browser_discovery", "js_analysis", "spec_import",
    "proxy_import", "validation", "security_testing", "source_analysis", "infrastructure",
)  # fmt: skip


@dataclass(frozen=True)
class Capabilities:
    stage: str
    category: str = "recon"  # recon | testing | source | infrastructure
    # who receives traffic: none (offline), third_party (public datasets), target
    network: str = "none"
    # how scope is enforced when network == target:
    #   broker    - in-process through RequestBroker
    #   proxy     - tool is pointed at the scope proxy by flag
    #   proxy_env - tool honours HTTP(S)_PROXY, which we set to the scope proxy
    #   preflight - only the inputs are validated; requires adapters.allow_preflight_only
    scope_enforcement: str = "not_applicable"
    produces: tuple[str, ...] = ("url",)
    consumes: str = "targets"  # targets | domains | urls | js_files | endpoints | files
    default_classification: Classification = Classification.OBSERVED
    requires_explicit_enable: bool = False
    requires_network_authorization: bool = False

    @property
    def active(self) -> bool:
        return self.network == "target"


@dataclass
class Availability:
    available: bool
    version: str = ""
    path: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class JsDocument:
    url: str
    path: Path
    sha256: str


@dataclass
class AdapterContext:
    scan_id: str
    policy: ScopePolicy
    limits: Limits
    budget: Budget
    cancel: CancelToken
    workdir: Path
    targets: list[str] = field(default_factory=list)  # in-scope base URLs
    domains: list[str] = field(default_factory=list)  # in-scope registrable/wildcard bases
    urls: list[str] = field(default_factory=list)  # known in-scope URLs so far
    js_documents: list[JsDocument] = field(default_factory=list)
    files: list[Path] = field(default_factory=list)  # operator-supplied files
    options: dict[str, Any] = field(default_factory=dict)
    broker: RequestBroker | None = None
    proxy_url: str | None = None
    auth: dict[str, AuthMaterial] = field(default_factory=dict)
    wordlist_dir: Path = Path("configs/wordlists")
    notes: list[str] = field(default_factory=list)

    def in_scope(self, url: str) -> bool:
        return self.policy.evaluate_url(url).allowed


class Adapter(ABC):
    name: str = ""
    title: str = ""
    homepage: str = ""
    capabilities: Capabilities
    timeout: float = 600.0

    def __init_subclass__(cls, **kw: Any) -> None:
        super().__init_subclass__(**kw)
        if cls.name:
            assert_tool_allowed(cls.name)

    @abstractmethod
    async def availability(self) -> Availability: ...

    @abstractmethod
    def run(self, ctx: AdapterContext) -> AsyncIterator[DiscoveryEvent]: ...

    def manifest(self) -> dict[str, Any]:
        c = self.capabilities
        return {
            "name": self.name,
            "title": self.title or self.name,
            "kind": "external" if isinstance(self, ExternalToolAdapter) else "native",
            "homepage": self.homepage,
            "binary": getattr(self, "binary", None),
            "pinned_version": getattr(self, "pinned_version", None),
            "install": getattr(self, "install", None),
            "timeout_seconds": self.timeout,
            "capabilities": {**asdict(c), "default_classification": c.default_classification.value, "active": c.active},
        }


class NativeAdapter(Adapter):
    version = "builtin"

    async def availability(self) -> Availability:
        return Availability(True, self.version, "builtin")


_VERSION = re.compile(r"v?(\d+\.\d+(?:\.\d+)?(?:[-.\w]*)?)")


class ExternalToolAdapter(Adapter):
    """Base for adapters around an external executable."""

    binary: str = ""
    alt_binaries: tuple[str, ...] = ()
    version_args: tuple[str, ...] = ("--version",)
    identity: str = ""  # substring that must appear in version/help output (guards name collisions)
    pinned_version: str = ""
    install: dict[str, str] = {}
    process_limits = ProcessLimits()

    def __init_subclass__(cls, **kw: Any) -> None:
        super().__init_subclass__(**kw)
        for b in (cls.binary, *cls.alt_binaries):
            if b:
                assert_tool_allowed(b)

    def __init__(self) -> None:
        self.last_result: ProcessResult | None = None
        self._avail: Availability | None = None

    async def availability(self) -> Availability:
        if self._avail is not None:
            return self._avail
        path = None
        for b in (self.binary, *self.alt_binaries):
            path = find_binary(b)
            if path:
                break
        if not path:
            self._avail = Availability(False, reason=f"{self.binary} not found on PATH")
            return self._avail
        code, out = await capture([path, *self.version_args])
        if code is None:
            self._avail = Availability(False, path=path, reason=f"could not run {self.binary}: {out[:200]}")
        elif self.identity and self.identity.lower() not in out.lower():
            self._avail = Availability(
                False, path=path, reason=f"a different program named {self.binary!r} is on PATH (expected {self.title})"
            )
        else:
            m = _VERSION.search(out)
            self._avail = Availability(True, m.group(1) if m else "unknown", path)
        return self._avail

    # ---- to implement ----------------------------------------------------------------
    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        """Yield (argv, stdin) pairs. argv[0] must be `binary`."""
        raise NotImplementedError

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        raise NotImplementedError

    def collect(self, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        """Parse files a tool wrote into ctx.workdir after it exits (optional)."""
        return ()

    # ---- execution -------------------------------------------------------------------
    async def run(self, ctx: AdapterContext) -> AsyncIterator[DiscoveryEvent]:
        avail = await self.availability()
        if not avail.available:
            from apisec.domain.errors import AdapterUnavailable

            raise AdapterUnavailable(avail.reason, adapter=self.name)
        limits = ProcessLimits(**{**asdict(self.process_limits), "timeout": min(self.timeout, self.process_limits.timeout)})
        proxy = ctx.proxy_url if self.capabilities.scope_enforcement in ("proxy", "proxy_env") else None
        for argv, stdin in self.invocations(ctx, avail.path):
            ctx.cancel.raise_if_cancelled()
            result = ProcessResult(argv=argv)
            self.last_result = result
            async for line in run_tool(
                argv, workdir=ctx.workdir, limits=limits, cancel=ctx.cancel, proxy_url=proxy,
                stdin_data=stdin, result=result, ro_paths=[ctx.wordlist_dir.resolve()],
            ):  # fmt: skip
                if not line.strip():
                    continue
                for ev in self._safe_parse(line, ctx):
                    yield ev
            for ev in self.collect(ctx):
                yield ev
            if result.timed_out:
                raise TimeoutError(f"{self.name} exceeded {limits.timeout:.0f}s")
            if result.cancelled:
                ctx.cancel.raise_if_cancelled()
            await asyncio.sleep(0)

    def _safe_parse(self, line: str, ctx: AdapterContext) -> list[DiscoveryEvent]:
        try:
            return list(self.parse_line(line, ctx))
        except (ValueError, KeyError, TypeError, AttributeError):
            ctx.notes.append(f"{self.name}: unparseable output line skipped")
            return []


def temp_workdir(prefix: str) -> Path:
    return Path(tempfile.mkdtemp(prefix=f"apisec-{prefix}-"))
