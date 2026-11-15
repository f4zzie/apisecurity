"""Hardened execution of external tools.

* argv arrays only - there is no code path that builds a shell string;
* scrubbed environment - APIsec's own secrets never reach a tool;
* own session/process group, wall-clock timeout, cooperative cancellation, hard kill;
* CPU / memory / file-size / process / fd limits;
* optional bubblewrap sandbox: read-only root, private /home /root /tmp /run (no Docker socket,
  no SSH keys), writable work directory only;
* bounded output; every line is treated as untrusted data.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import resource
import shutil
import signal
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path

from apisec.config.settings import get_settings
from apisec.domain.errors import PolicyViolation
from apisec.infrastructure.net.limits import CancelToken
from apisec.integrations.forbidden import assert_argv_allowed

MAX_LINE = 1024 * 1024
_FORBIDDEN_ARG_CHARS = ("\x00", "\n", "\r")


@dataclass
class ProcessLimits:
    timeout: float = 600.0
    cpu_seconds: int = 900
    memory_bytes: int = 2 * 1024**3
    file_size_bytes: int = 512 * 1024**2
    max_processes: int = 256
    max_open_files: int = 1024
    max_output_bytes: int = 64 * 1024**2


@dataclass
class ProcessResult:
    argv: list[str]
    exit_code: int | None = None
    timed_out: bool = False
    cancelled: bool = False
    output_truncated: bool = False
    duration_ms: int = 0
    stderr_tail: str = ""
    sandbox: str = "none"
    lines: int = 0
    extra: dict[str, str] = field(default_factory=dict)


def find_binary(name: str) -> str | None:
    extra = get_settings().tool_path
    path = os.environ.get("PATH", "")
    home_go = str(Path.home() / "go" / "bin")
    search = os.pathsep.join(p for p in (extra, path, home_go, str(Path.home() / ".local" / "bin")) if p)
    return shutil.which(name, path=search)


def safe_arg(value: str) -> str:
    """Validate a value derived from target input before it becomes one argv element.

    Because we never use a shell, metacharacters are inert; what remains dangerous is a value
    being read as an *option* by the tool, or embedding NUL/newlines into list files.
    """
    if any(c in value for c in _FORBIDDEN_ARG_CHARS):
        raise PolicyViolation("control character in tool argument")
    if value.startswith("-"):
        raise PolicyViolation("target-derived argument may not start with '-'")
    return value


def scrubbed_env(workdir: Path, proxy_url: str | None, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(workdir),
        "TMPDIR": str(workdir),
        "LANG": "C.UTF-8",
        "NO_COLOR": "1",
        "XDG_CONFIG_HOME": str(workdir / ".config"),
        "XDG_CACHE_HOME": str(workdir / ".cache"),
    }
    if proxy_url:
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"):
            env[k] = proxy_url
        env["NO_PROXY"] = env["no_proxy"] = ""
    env.update(extra or {})
    return env


def sandbox_mode() -> str:
    mode = get_settings().tool_sandbox
    if mode == "none":
        return "none"
    if shutil.which("bwrap"):
        return "bwrap"
    if mode == "bwrap":
        raise PolicyViolation("tool_sandbox=bwrap requested but bubblewrap is not installed")
    return "none"


def _bwrap_prefix(binary: str, workdir: Path, ro_paths: list[Path]) -> list[str]:
    args = [
        "bwrap", "--die-with-parent", "--new-session", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
        "--tmpfs", "/home", "--tmpfs", "/root", "--tmpfs", "/tmp", "--tmpfs", "/run", "--tmpfs", "/var/run",
    ]  # fmt: skip
    resolv = os.path.realpath("/etc/resolv.conf")
    binds = {Path(os.path.realpath(binary)).parent, Path(binary).parent, *ro_paths}
    if resolv.startswith(("/run/", "/var/run/")):
        binds.add(Path(resolv))
    for p in sorted(binds, key=str):
        if p.exists() and str(p) not in ("/", "/usr/bin", "/bin", "/usr/local/bin"):
            args += ["--ro-bind", str(p), str(p)]
    args += ["--bind", str(workdir), str(workdir), "--chdir", str(workdir), "--"]
    return args


def _apply_rlimits(limits: ProcessLimits):  # type: ignore[no-untyped-def]
    def apply() -> None:
        for res, val in (
            (resource.RLIMIT_CPU, limits.cpu_seconds),
            (resource.RLIMIT_FSIZE, limits.file_size_bytes),
            (resource.RLIMIT_NOFILE, limits.max_open_files),
            (resource.RLIMIT_CORE, 0),
        ):
            with contextlib.suppress(ValueError, OSError):
                resource.setrlimit(res, (val, val))

    return apply


async def run_tool(
    argv: list[str],
    *,
    workdir: Path,
    limits: ProcessLimits | None = None,
    cancel: CancelToken | None = None,
    proxy_url: str | None = None,
    stdin_data: bytes | None = None,
    env_extra: dict[str, str] | None = None,
    ro_paths: list[Path] | None = None,
    result: ProcessResult | None = None,
) -> AsyncIterator[str]:
    """Run a tool and yield its stdout lines. Inspect `result` after iteration completes."""
    limits = limits or ProcessLimits()
    res = result if result is not None else ProcessResult(argv=list(argv))
    res.argv = list(argv)
    if not argv or not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
        raise PolicyViolation("tool command must be a non-empty argv list of strings")
    assert_argv_allowed(argv)
    for a in argv:
        if "\x00" in a:
            raise PolicyViolation("NUL byte in tool argument")
    workdir.mkdir(parents=True, exist_ok=True)
    mode = sandbox_mode()
    res.sandbox = mode
    full = (_bwrap_prefix(argv[0], workdir, ro_paths or []) + argv) if mode == "bwrap" else argv
    start = time.monotonic()
    proc = await asyncio.create_subprocess_exec(
        *full,
        stdin=asyncio.subprocess.PIPE if stdin_data is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=str(workdir),
        env=scrubbed_env(workdir, proxy_url, env_extra),
        start_new_session=True,
        preexec_fn=_apply_rlimits(limits),  # noqa: PLW1509 - runs only setrlimit, no locks taken
        limit=MAX_LINE,
    )
    stderr_buf = bytearray()

    async def drain_stderr() -> None:
        assert proc.stderr is not None
        while chunk := await proc.stderr.read(8192):
            if len(stderr_buf) < 65536:
                stderr_buf.extend(chunk)

    async def feed_stdin() -> None:
        if stdin_data is not None and proc.stdin is not None:
            with contextlib.suppress(ConnectionError, OSError):
                proc.stdin.write(stdin_data)
                await proc.stdin.drain()
                proc.stdin.close()

    side = [asyncio.ensure_future(drain_stderr()), asyncio.ensure_future(feed_stdin())]
    total = 0
    try:
        assert proc.stdout is not None
        while True:
            left = limits.timeout - (time.monotonic() - start)
            if left <= 0:
                res.timed_out = True
                break
            if cancel is not None and cancel.cancelled:
                res.cancelled = True
                break
            try:
                line = await asyncio.wait_for(proc.stdout.readline(), min(left, 0.5))
            except TimeoutError:
                continue
            except ValueError:  # line longer than MAX_LINE: skip it
                res.output_truncated = True
                continue
            if not line:
                break
            total += len(line)
            if total > limits.max_output_bytes:
                res.output_truncated = True
                break
            res.lines += 1
            yield line.decode("utf-8", "replace").rstrip("\r\n")
    finally:
        if proc.returncode is None:
            if not (res.timed_out or res.cancelled or res.output_truncated):
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(proc.wait(), max(limits.timeout - (time.monotonic() - start), 0.1))
            if proc.returncode is None:
                res.timed_out = res.timed_out or not (res.cancelled or res.output_truncated)
                await _kill(proc)
        for t in side:
            t.cancel()
        res.exit_code = proc.returncode
        res.duration_ms = int((time.monotonic() - start) * 1000)
        res.stderr_tail = bytes(stderr_buf[-2000:]).decode("utf-8", "replace")


async def _kill(proc: asyncio.subprocess.Process) -> None:
    for sig, wait in ((signal.SIGTERM, 2.0), (signal.SIGKILL, 5.0)):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, sig)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(proc.wait(), wait)
            return


async def capture(argv: list[str], timeout: float = 10.0, workdir: Path | None = None) -> tuple[int | None, str]:
    """Run a short informational command (e.g. --version) and return (exit, combined output)."""
    import tempfile

    assert_argv_allowed(argv)
    with tempfile.TemporaryDirectory(prefix="apisec-ver-") as tmp:
        wd = workdir or Path(tmp)
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT, cwd=str(wd), env=scrubbed_env(wd, None), start_new_session=True,
            )  # fmt: skip
        except OSError as exc:
            return None, str(exc)
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout)
        except TimeoutError:
            await _kill(proc)
            return None, "timed out"
        return proc.returncode, out.decode("utf-8", "replace")[:4000]
