"""Hardened execution of external tools.

* argv arrays only - there is no code path that builds a shell string;
* scrubbed environment - APIsec's own secrets never reach a tool;
* own session/process group, wall-clock timeout, cooperative cancellation, hard kill;
* CPU / memory / file-size / process / fd limits;
* optional bubblewrap sandbox: read-only root, private /home /root /tmp /run (no Docker socket,
  no SSH keys), writable work directory only;
* network isolation: tools that need no network get an empty network namespace; tools that
  talk to a target get an empty namespace whose single exit is a relay to the scope proxy, so
  they cannot send a packet the proxy has not approved;
* memory / task / CPU ceilings through a systemd scope (cgroup v2) where available;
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
ISOLATED_PROXY_ADDR = "127.0.0.1:18080"  # only exists inside a tool's private network namespace
ISOLATED_PROXY_URL = f"http://{ISOLATED_PROXY_ADDR}"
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
    local = get_settings().tool_local_dir  # scripts/install_tools.py installs here
    if local and not os.path.isabs(local):
        local = str(Path(__file__).resolve().parents[3] / local)
    search = os.pathsep.join(p for p in (extra, local, path, home_go, str(Path.home() / ".local" / "bin")) if p)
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


_bwrap_works: bool | None = None


def _bwrap_usable() -> bool:
    """bubblewrap must actually work here: inside many containers user namespaces are denied."""
    global _bwrap_works
    if _bwrap_works is None:
        import subprocess

        exe = shutil.which("bwrap")
        if not exe:
            _bwrap_works = False
        else:
            try:
                probe = subprocess.run([exe, "--unshare-net", "--ro-bind", "/", "/", "--", "true"],  # noqa: S603
                                       capture_output=True, timeout=10, check=False)  # fmt: skip
                _bwrap_works = probe.returncode == 0
            except (OSError, subprocess.SubprocessError):
                _bwrap_works = False
    return _bwrap_works


def sandbox_mode() -> str:
    mode = get_settings().tool_sandbox
    if mode == "none":
        return "none"
    if _bwrap_usable():
        return "bwrap"
    if mode == "bwrap":
        raise PolicyViolation("tool_sandbox=bwrap requested but bubblewrap is not installed or cannot create namespaces here")
    return "none"


def runtime_paths(binary: str) -> list[Path]:
    """Read-only paths a tool needs to start: its install tree and, for scripts, the interpreter.

    The sandbox hides /home, so a tool installed under the project (.tools) or run by a Python
    from a user-level install would otherwise fail to exec. Only the tool's own runtime is
    exposed - never the rest of the home directory.
    """
    out: list[Path] = []
    real = Path(os.path.realpath(binary))
    for p in (Path(binary), real):
        for parent in p.parents:
            if parent.name == ".tools":
                out.append(parent)
                venv_py = parent / "venv" / "bin" / "python"
                if venv_py.exists():
                    out.append(Path(os.path.realpath(venv_py)).parent.parent)  # interpreter prefix
                break
    try:
        with open(real, "rb") as fh:
            head = fh.read(256)
    except OSError:
        return out
    if head.startswith(b"#!"):
        interp = head[2:].split(b"\n", 1)[0].strip().split(b" ")[0].decode("utf-8", "replace")
        if interp.startswith("/") and os.path.exists(interp):
            ip = Path(interp)
            out += [ip.parent.parent if ip.parent.name == "bin" else ip.parent]
            rp = Path(os.path.realpath(interp))
            out += [rp.parent.parent if rp.parent.name == "bin" else rp.parent]
    # Managed interpreters are often reached through a version-alias symlink that sits next to
    # the real install (cpython-3.12 -> cpython-3.12.15); expose the directory holding both.
    home = str(Path.home())
    out += [p.parent for p in list(out) if str(p).startswith(home) and "python" in p.parent.name.lower()]
    return [p for p in dict.fromkeys(out) if str(p) not in ("/", "/usr", "/bin", home)]


def _supervisor() -> str | None:
    from apisec.recon.native.goworker import goworker_path

    return goworker_path()


def isolation_available() -> bool:
    """True when tool traffic can be confined to the scope proxy (bubblewrap + Go supervisor)."""
    return get_settings().tool_egress != "host" and sandbox_mode() == "bwrap" and _supervisor() is not None


_cgroup_ok: bool | None = None


def cgroup_prefix(limits: ProcessLimits) -> list[str]:
    global _cgroup_ok
    if get_settings().tool_cgroup == "off" or not shutil.which("systemd-run"):
        return []
    if _cgroup_ok is None:
        import subprocess

        try:
            # --expand-environment=no is mandatory: without it systemd-run rewrites "$..." inside
            # arguments, which would let target-derived text alter a command line.
            probe = subprocess.run(["systemd-run", "--user", "--scope", "--quiet", "--expand-environment=no", "--", "true"],  # noqa: S603, S607
                                   capture_output=True, timeout=10, check=False)  # fmt: skip
            _cgroup_ok = probe.returncode == 0
        except (OSError, subprocess.SubprocessError):
            _cgroup_ok = False
    if not _cgroup_ok:
        return []
    return ["systemd-run", "--user", "--scope", "--quiet", "--collect", "--expand-environment=no", "-p", f"MemoryMax={limits.memory_bytes}",
            "-p", "MemorySwapMax=0", "-p", f"TasksMax={limits.max_processes}", "-p", "CPUQuota=200%", "--"]  # fmt: skip


def _bwrap_prefix(binary: str, workdir: Path, ro_paths: list[Path], unshare_net: bool = False,
                  rw_paths: list[Path] | None = None) -> list[str]:  # fmt: skip
    args = [
        "bwrap", "--die-with-parent", "--new-session", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        *(["--unshare-net"] if unshare_net else []),
        "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
    ]  # fmt: skip
    # Private, empty copies of the places credentials and control sockets live.
    for hidden in ("/home", "/root", "/tmp", "/run", "/var/run", "/var/tmp"):
        if os.path.isdir(hidden) and not os.path.islink(hidden):
            args += ["--tmpfs", hidden]
    resolv = os.path.realpath("/etc/resolv.conf")
    binds = {Path(os.path.realpath(binary)).parent, Path(binary).parent, *(p.resolve() for p in ro_paths)}
    binds = {b for b in binds if b.is_absolute()}
    if resolv.startswith(("/run/", "/var/run/")):
        binds.add(Path(resolv))
    for p in sorted(binds, key=str):
        if p.exists() and str(p) not in ("/", "/usr/bin", "/bin", "/usr/local/bin"):
            args += ["--ro-bind", str(p), str(p)]
    args += ["--bind", str(workdir), str(workdir)]
    for p in rw_paths or []:
        args += ["--bind", str(p), str(p)]
    args += ["--chdir", str(workdir), "--"]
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
    net: str = "host",
    proxy_socket: Path | None = None,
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
    workdir = workdir.resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    if os.sep not in argv[0]:
        resolved = find_binary(argv[0])
        if resolved is None:
            raise FileNotFoundError(f"{argv[0]} not found on PATH")
        argv = [resolved, *argv[1:]]
    mode = sandbox_mode()
    res.sandbox = mode
    # net: "none" (offline tool), "proxy" (may reach targets only via the scope proxy), "host".
    ro, rw, unshare, egress = [*(ro_paths or []), *runtime_paths(argv[0])], [], False, "host"
    inner = argv
    if net == "none" and mode == "bwrap":
        unshare, egress = True, "none"
    elif net == "proxy":
        supervisor = _supervisor()
        if mode == "bwrap" and supervisor and proxy_socket is not None and get_settings().tool_egress != "host":
            inner = [supervisor, "exec", "--timeout", f"{int(limits.timeout) + 10}s", "--max-output",
                     str(limits.max_output_bytes), "--cpu-seconds", str(limits.cpu_seconds),
                     "--relay-listen", ISOLATED_PROXY_ADDR, "--relay-unix", str(proxy_socket), "--", *argv]  # fmt: skip
            ro += [Path(supervisor).parent, Path(os.path.realpath(argv[0])).parent, Path(argv[0]).parent]
            rw.append(proxy_socket)
            unshare, egress = True, "proxy-only"
        elif get_settings().tool_egress == "isolated":
            raise PolicyViolation("tool_egress=isolated but network isolation is unavailable (needs bubblewrap and apisec-goworker)")
    if net in ("none", "proxy") and egress == "host" and get_settings().tool_egress == "isolated":
        raise PolicyViolation("tool_egress=isolated but the sandbox is unavailable")
    res.extra["egress"] = egress
    full = (_bwrap_prefix(inner[0], workdir, ro, unshare, rw) + inner) if mode == "bwrap" else inner
    tool_env = scrubbed_env(workdir, proxy_url, env_extra)
    launch_env = tool_env
    cg = cgroup_prefix(limits)
    res.extra["cgroup"] = "systemd-scope" if cg else "none"
    if cg:
        # systemd-run needs the user bus; the tool must not inherit it. `env -i` resets the
        # environment to the scrubbed set before the sandbox and the tool start.
        launch_env = {**tool_env, **{k: os.environ[k] for k in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS") if k in os.environ}}
        full = [*cg, "env", "-i", *[f"{k}={v}" for k, v in tool_env.items()], *full]
    start = time.monotonic()
    proc = await asyncio.create_subprocess_exec(
        *full,
        stdin=asyncio.subprocess.PIPE if stdin_data is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=str(workdir),
        env=launch_env,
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
    eof = False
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
                eof = True
                break
            total += len(line)
            if total > limits.max_output_bytes:
                res.output_truncated = True
                break
            res.lines += 1
            yield line.decode("utf-8", "replace").rstrip("\r\n")
    finally:
        if proc.returncode is None:
            # Only a tool that closed its output on its own gets time to exit. If we are leaving
            # for any other reason (timeout, cancellation, the consumer stopped), kill it now.
            if eof and not (res.timed_out or res.cancelled or res.output_truncated):
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(proc.wait(), max(limits.timeout - (time.monotonic() - start), 0.1))
            if proc.returncode is None:
                res.timed_out = res.timed_out or (eof and not (res.cancelled or res.output_truncated))
                res.cancelled = res.cancelled or not (eof or res.timed_out or res.output_truncated)
                await asyncio.shield(_kill(proc))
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
