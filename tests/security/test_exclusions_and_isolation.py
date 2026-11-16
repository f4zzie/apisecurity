"""Policy that must hold across the whole repository and toolchain."""

import asyncio
import re
from pathlib import Path

import pytest

from apisec.domain.errors import ForbiddenTool, PolicyViolation, ValidationFailed
from apisec.infrastructure.net.limits import CancelToken
from apisec.infrastructure.object_store import FilesystemStore
from apisec.integrations.forbidden import assert_argv_allowed, is_forbidden
from apisec.integrations.registry import AdapterRegistry, get_registry
from apisec.recon.base import Capabilities, ExternalToolAdapter
from apisec.recon.process import ProcessLimits, ProcessResult, run_tool, safe_arg, scrubbed_env

ROOT = Path(__file__).parents[2]
WORD = re.compile(r"\b(amass|nuclei)\b", re.I)
# Files allowed to *name* the excluded tools: the guard itself, its tests, and documentation of the exclusion.
ALLOWED = {
    "backend/apisec/integrations/forbidden.py",
    "workers/go/internal/procexec/procexec.go",
    "workers/go/internal/procexec/procexec_test.go",
    "README.md",
}


def tracked_files():
    skip = {".git", ".venv", ".tools", "node_modules", "dist", "__pycache__", "bin", "var", ".pytest_cache", ".ruff_cache", ".mypy_cache"}
    for p in ROOT.rglob("*"):
        if p.is_file() and not skip & set(p.relative_to(ROOT).parts) and p.suffix not in (".pyc", ".lock", ".sum"):
            yield p


def test_excluded_tools_absent_from_code_manifests_and_configs():
    offenders = []
    for p in tracked_files():
        rel = str(p.relative_to(ROOT))
        if rel in ALLOWED or rel.startswith(("tests/", "docs/", "dashboard/src/test/")) or rel.endswith("_REPORT.md"):
            continue
        try:
            text = p.read_text("utf-8")
        except UnicodeDecodeError:
            continue
        if WORD.search(text):
            offenders.append(rel)
    assert offenders == []
    for manifest in ("pyproject.toml", "uv.lock", "workers/go/go.mod", "workers/go/go.sum"):
        assert not WORD.search((ROOT / manifest).read_text()), manifest


def test_registry_and_runner_refuse_excluded_tools(tmp_path):
    reg = get_registry()
    assert not {"amass", "nuclei"} & set(reg.names())
    for m in reg.manifests():
        assert not is_forbidden(m["name"]) and not is_forbidden(m.get("binary") or "x")
        assert not WORD.search(str(m.get("install")))
    with pytest.raises(ForbiddenTool):

        class Bad(ExternalToolAdapter):  # noqa: F841
            name = "nuclei"
            binary = "nuclei"
            capabilities = Capabilities(stage="active_discovery")

    with pytest.raises(ForbiddenTool):

        class Sneaky(ExternalToolAdapter):  # noqa: F841
            name = "template-scanner"
            binary = "/opt/tools/nuclei"
            capabilities = Capabilities(stage="active_discovery")

    for argv in (["amass", "enum"], ["/usr/local/bin/Nuclei", "-u", "x"], ["env", "nuclei"], ["timeout", "5", "amass"]):
        with pytest.raises(ForbiddenTool):
            assert_argv_allowed(argv)

        async def go(argv=argv):
            async for _ in run_tool(argv, workdir=tmp_path):
                pass

        with pytest.raises(ForbiddenTool):
            asyncio.run(go())
    assert AdapterRegistry().names() == []


def collect(argv, tmp_path, **kw):
    res = ProcessResult(argv=[])

    async def go():
        return [line async for line in run_tool(argv, workdir=tmp_path, result=res, **kw)]

    return asyncio.run(go()), res


def test_no_shell_and_argument_injection(tmp_path):
    marker = tmp_path / "pwned"
    lines, res = collect(["echo", f"$(touch {marker}); `touch {marker}` && touch {marker} | x > {marker}"], tmp_path)
    assert res.exit_code == 0 and not marker.exists() and "$(touch" in lines[0]
    for bad in ("-oProxyCommand=evil", "--config=/etc/shadow", "a\nb", "a\x00b"):
        with pytest.raises(PolicyViolation):
            safe_arg(bad)
    with pytest.raises(PolicyViolation):
        collect("echo hi", tmp_path)  # a command string is refused outright


def test_environment_is_scrubbed_and_secrets_do_not_reach_tools(tmp_path, monkeypatch):
    monkeypatch.setenv("APISEC_SECRET_KEY", "super-secret-key")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
    monkeypatch.setenv("USER_A_TOKEN", "token-user-a")
    lines, _ = collect(["env"], tmp_path, proxy_url="http://127.0.0.1:9999")
    env = dict(line.split("=", 1) for line in lines if "=" in line)
    assert not {"APISEC_SECRET_KEY", "AWS_SECRET_ACCESS_KEY", "USER_A_TOKEN"} & set(env)
    assert env["HTTP_PROXY"] == env["HTTPS_PROXY"] == "http://127.0.0.1:9999" and env["HOME"] == str(tmp_path)
    assert "super-secret-key" not in repr(scrubbed_env(tmp_path, None))


def test_timeout_cancellation_and_output_cap(tmp_path):
    _, res = collect(["sleep", "30"], tmp_path, limits=ProcessLimits(timeout=0.5))
    assert res.timed_out and res.duration_ms < 8000
    tok = CancelToken()
    tok.cancel()
    _, res = collect(["sleep", "30"], tmp_path, cancel=tok)
    assert res.cancelled and res.duration_ms < 8000
    lines, res = collect(["yes"], tmp_path, limits=ProcessLimits(timeout=10, max_output_bytes=10_000))
    assert res.output_truncated and len(lines) <= 5001


def test_sandbox_hides_home_and_control_sockets(tmp_path):
    import shutil

    from apisec.recon.process import sandbox_mode

    if sandbox_mode() != "bwrap" or not shutil.which("ls"):
        pytest.skip("bubblewrap not available")
    lines, res = collect(["ls", "-A", str(Path.home())], tmp_path)
    assert res.sandbox == "bwrap" and lines == []  # no SSH keys, cloud credentials or shell history
    lines, _ = collect(["ls", "-A", "/run"], tmp_path)
    assert "docker.sock" not in lines
    (tmp_path / "ok").write_text("x")
    assert collect(["ls", str(tmp_path)], tmp_path)[0] == ["ok"]  # only the work directory is writable/visible


@pytest.mark.parametrize("key", ["../../etc/passwd", "/etc/passwd", "a/../../b", "a//b", "evidence/", "", "a\x00b", "..", "a/./../../x"])
def test_object_store_path_traversal(tmp_path, key):
    store = FilesystemStore(tmp_path / "objects")
    with pytest.raises(ValidationFailed):
        store.put(key, b"x")
    with pytest.raises(ValidationFailed):
        store.get(key)
    assert not (tmp_path / "b").exists() and not (tmp_path / "x").exists()


def test_object_store_roundtrip_and_secure_delete(tmp_path):
    store = FilesystemStore(tmp_path / "objects")
    store.put("evidence/p/s/1.json", b"secret evidence")
    path = tmp_path / "objects/evidence/p/s/1.json"
    assert store.get("evidence/p/s/1.json") == b"secret evidence" and oct(path.stat().st_mode)[-3:] == "600"
    store.delete("evidence/p/s/1.json")
    assert not path.exists() and not store.exists("evidence/p/s/1.json")


def _isolation():
    from apisec.recon.process import isolation_available

    return isolation_available()


def test_offline_tools_have_no_network_at_all(tmp_path, lab):
    """A tool declared network=none (JS analysers, source scanners) cannot open any connection."""
    import shutil

    if not _isolation() or not shutil.which("curl"):
        pytest.skip("network isolation or curl unavailable")
    lines, res = collect(
        ["curl", "-s", "-m", "3", "-o", "/dev/null", "-w", "%{http_code}", lab.url + "/api/v1/health"], tmp_path, net="none"
    )
    assert res.extra["egress"] == "none" and res.exit_code != 0 and lines in ([], ["000"])
    assert lab.state["requests"] == 0


def test_isolated_tool_can_only_reach_targets_through_the_scope_proxy(tmp_path, lab, lab_policy):
    """Even a tool that ignores its proxy setting cannot reach the target or anything else."""
    import shutil

    from apisec.infrastructure.net.limits import Limits
    from apisec.infrastructure.net.proxy import ScopeProxy
    from apisec.recon.process import ISOLATED_PROXY_URL

    if not _isolation() or not shutil.which("curl"):
        pytest.skip("network isolation or curl unavailable")
    code = ["-s", "-m", "4", "-o", "/dev/null", "-w", "%{http_code}"]

    async def go():
        sock = tmp_path / "proxy.sock"
        async with ScopeProxy(lab_policy, Limits(global_rps=300)) as _:
            pass
        proxy = await ScopeProxy(lab_policy, Limits(global_rps=300)).start(str(sock))
        try:
            out = {}
            for name, args in {
                "via_proxy": ["curl", *code, "-x", ISOLATED_PROXY_URL, lab.url + "/api/v1/health"],
                "direct_ignoring_proxy": ["curl", *code, "--noproxy", "*", lab.url + "/api/v1/health"],
                "out_of_scope_via_proxy": ["curl", *code, "-x", ISOLATED_PROXY_URL, "http://169.254.169.254/latest/"],
                "internet_direct": ["curl", *code, "--noproxy", "*", "http://1.1.1.1/"],
            }.items():
                res = ProcessResult(argv=[])
                lines = [line async for line in run_tool(args, workdir=tmp_path / name, result=res, net="proxy", proxy_socket=sock)]
                out[name] = (lines[0] if lines else "", res.extra["egress"])
            return out, proxy.allowed_count, len(proxy.blocked)
        finally:
            await proxy.stop()

    out, allowed, blocked = asyncio.run(go())
    assert out["via_proxy"] == ("200", "proxy-only")
    assert out["direct_ignoring_proxy"][0] == "000"  # the lab is on host loopback: unreachable from the namespace
    assert out["out_of_scope_via_proxy"][0] == "403"
    assert out["internet_direct"][0] == "000"  # no route to anywhere
    assert (allowed, blocked) == (1, 1) and lab.state["requests"] == 1


def test_isolation_required_mode_fails_closed(tmp_path, monkeypatch):
    from apisec.config import settings as settings_mod

    monkeypatch.setenv("APISEC_TOOL_EGRESS", "isolated")
    monkeypatch.setenv("APISEC_TOOL_SANDBOX", "none")
    settings_mod.reset_settings_cache()
    try:
        with pytest.raises(PolicyViolation, match="isolat"):
            collect(["echo", "x"], tmp_path, net="proxy", proxy_socket=tmp_path / "s")
        with pytest.raises(PolicyViolation):
            collect(["echo", "x"], tmp_path, net="none")
    finally:
        settings_mod.reset_settings_cache()


def test_cgroup_memory_limit_is_applied(tmp_path):
    from apisec.recon.process import cgroup_prefix

    if not cgroup_prefix(ProcessLimits()):
        pytest.skip("systemd user scopes unavailable")
    hog = "x = bytearray(600 * 1024 * 1024); print('survived')"
    lines, res = collect(["python3", "-c", hog], tmp_path, limits=ProcessLimits(timeout=30, memory_bytes=128 * 1024 * 1024))
    assert res.extra["cgroup"] == "systemd-scope" and lines == [] and res.exit_code != 0


def test_abandoned_tool_is_killed_immediately(tmp_path):
    """If the consumer stops reading (adapter timeout, scan cancelled), the child must not linger."""
    import time

    async def go():
        res = ProcessResult(argv=[])
        gen = run_tool(["sh", "-c", "echo started; sleep 300"], workdir=tmp_path, result=res, limits=ProcessLimits(timeout=600))
        start = time.monotonic()
        try:
            async with asyncio.timeout(1.0):
                async for _ in gen:
                    pass
        except TimeoutError:
            pass
        await gen.aclose()
        return time.monotonic() - start, res

    elapsed, res = asyncio.run(go())
    assert elapsed < 10 and res.exit_code is not None and res.cancelled
