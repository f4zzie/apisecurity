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
from apisec.integrations.toolpins import pin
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
    proxy_url: str | None = None  # what an external tool should use (may exist only inside its sandbox)
    host_proxy_url: str | None = None  # the proxy as reachable from this process (headless browser)
    proxy_socket: Path | None = None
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
            "pinned_version": pin(self.name).get("version"),
            "install": {k: v for k, v in pin(self.name).items() if k in ("method", "package")} or None,
            "timeout_seconds": self.timeout,
            "capabilities": {**asdict(c), "default_classification": c.default_classification.value, "active": c.active},
        }


class NativeAdapter(Adapter):
    version = "builtin"

    async def availability(self) -> Availability:
        return Availability(True, self.version, "builtin")


# A version must be announced as one ("version 1.2.3", "v1.2.3"); bare dotted numbers in help
# text are usually IP addresses or Python versions.
_VERSION = re.compile(r"(?i)(?:\bversion\b[^\d\n]{0,12}|\bv)(\d+\.\d+(?:\.\d+)?(?:-[\w.]+)?)")


class ExternalToolAdapter(Adapter):
    """Base for adapters around an external executable."""

    binary: str = ""
    alt_binaries: tuple[str, ...] = ()
    version_args: tuple[str, ...] = ("--version",)
    identity: str = ""  # substring that must appear in version/help output (guards name collisions)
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
        """Find the tool, confirm it is the program we expect, and report its version.

        Candidates are tried in order so that an unrelated program with the same name earlier
        on PATH does not hide the real one. A binary installed by scripts/install_tools.py
        reports the locked version; anything else reports what the tool says about itself.
        """
        if self._avail is not None:
            return self._avail
        from apisec.config.settings import get_settings
        from apisec.integrations.toolpins import pin

        lock = pin(self.name)
        local = get_settings().tool_local_dir
        candidates = list(dict.fromkeys(b for b in (lock.get("binary"), self.binary, *self.alt_binaries) if b))
        reason = f"{self.binary} not found on PATH"
        for cand in candidates:
            path = find_binary(cand)
            if not path:
                continue
            code, out = await capture([path, *self.version_args])
            if code is None:
                reason = f"could not run {cand}: {out[:200]}"
                continue
            if self.identity and self.identity.lower() not in out.lower():
                reason = f"a different program named {cand!r} is on PATH (expected {self.title})"
                continue
            m = _VERSION.search(out) or re.search(rf"(?i)\b{re.escape(Path(cand).name)}\s+v?(\d+\.\d+(?:\.\d+)?)", out)
            version, source = (m.group(1) if m else "unknown"), "self-reported"
            if local and Path(local).name in Path(path).parts and ".tools" in Path(path).parts and lock.get("version"):
                version, source = str(lock["version"]).lstrip("v"), "lockfile"
            self._avail = Availability(True, version, path, f"version {source}")
            return self._avail
        self._avail = Availability(False, reason=reason)
        return self._avail

    # ---- to implement ----------------------------------------------------------------
    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        """Yield (argv, stdin) pairs. argv[0] must be `binary`."""
        raise NotImplementedError

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        raise NotImplementedError

    def extra_ro_paths(self, ctx: AdapterContext) -> list[Path]:
        """Host paths the tool must be able to read inside the sandbox (inputs outside the workdir)."""
        return [d.path.parent for d in ctx.js_documents[:1]] + [Path(str(p)).resolve() for p in ctx.options.get("paths") or []]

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
        enforcement = self.capabilities.scope_enforcement
        proxy = ctx.proxy_url if enforcement in ("proxy", "proxy_env") else None
        net = "none" if self.capabilities.network == "none" else "proxy" if proxy else "host"
        for argv, stdin in self.invocations(ctx, avail.path):
            ctx.cancel.raise_if_cancelled()
            result = ProcessResult(argv=argv)
            self.last_result = result
            async for line in run_tool(
                argv, workdir=ctx.workdir, limits=limits, cancel=ctx.cancel, proxy_url=proxy,
                stdin_data=stdin, result=result, ro_paths=[ctx.wordlist_dir.resolve(), *self.extra_ro_paths(ctx)],
                net=net, proxy_socket=ctx.proxy_socket,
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
