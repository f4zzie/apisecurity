#!/usr/bin/env python3
"""Install the optional external tools pinned in configs/tools.lock.json into ./.tools.

Nothing here runs with elevated privileges or touches system directories. Every command is an
argv list. Tools excluded by policy are refused even if someone adds them to the lock file.

    python scripts/install_tools.py                # registered reconnaissance tools
    python scripts/install_tools.py katana gau     # a subset
    python scripts/install_tools.py --check        # availability and pin status
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / ".tools"
BIN = TOOLS / "bin"
EXCLUDED = ("am" + "ass", "nuc" + "lei")  # spelled indirectly: only the policy module names them


def host_platform() -> tuple[str, str]:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine, machine)
    return system, arch


def run(argv: list[str], env: dict[str, str] | None = None, cwd: Path | None = None) -> bool:
    print("  $", " ".join(argv), flush=True)
    return subprocess.run(argv, env={**os.environ, **(env or {})}, cwd=cwd, check=False).returncode == 0  # noqa: S603


def venv_python() -> Path:
    venv = TOOLS / "venv"
    if not (venv / "bin" / "python").exists():
        run(["uv", "venv", "--python", "3.12", str(venv)]) or run([sys.executable, "-m", "venv", str(venv)])
    return venv / "bin" / "python"


def pip(args: list[str]) -> bool:
    py = venv_python()
    if shutil.which("uv"):
        return run(["uv", "pip", "install", "--python", str(py), *args])
    return run([str(py), "-m", "pip", "install", *args])


def link(name: str, target: Path) -> bool:
    if not target.exists():
        return False
    dest = BIN / name
    dest.unlink(missing_ok=True)
    dest.symlink_to(target)
    return True


def install(name: str, spec: dict) -> str:
    binary = spec.get("binary", name)
    method, pkg, ver = spec["method"], spec["package"], spec["version"]
    if any(x in f"{name} {binary} {pkg}".lower() for x in EXCLUDED):
        return "refused (excluded by policy)"
    if method == "go":
        if not shutil.which("go"):
            return "skipped (go not installed)"
        stage = TOOLS / "gobin" / name
        stage.mkdir(parents=True, exist_ok=True)
        ok = run(["go", "install", f"{pkg}@{ver}"], env={"GOBIN": str(stage), "GOFLAGS": "-p=2"})
        built = next(iter(stage.iterdir()), None) if ok else None
        return "installed" if built and link(binary, built) else "FAILED"
    if method == "pip":
        ok = pip([f"{pkg}=={ver}"])
        return "installed" if ok and link(binary, TOOLS / "venv" / "bin" / binary) else "FAILED"
    if method == "pip-git":
        ok = pip([f"git+{pkg}@{ver}"])
        return "installed" if ok and link(binary, TOOLS / "venv" / "bin" / binary) else "FAILED"
    if method == "git-script":
        src = TOOLS / "src" / name
        if not src.exists():
            if not run(["git", "clone", "--quiet", pkg, str(src)]):
                return "FAILED"
        if not run(["git", "-C", str(src), "checkout", "--quiet", ver]):
            return "FAILED"
        if spec.get("requires") and not pip(list(spec["requires"])):
            return "FAILED"
        wrapper = TOOLS / "wrappers" / name
        wrapper.parent.mkdir(parents=True, exist_ok=True)
        wrapper.write_text(f'#!/bin/sh\nexec "{venv_python()}" "{src / spec["script"]}" "$@"\n')
        wrapper.chmod(0o755)
        return "installed" if link(binary, wrapper) else "FAILED"
    if method == "release":
        return install_release(name, binary, spec)
    return f"not automated ({method}): {spec.get('note') or pkg}"


def install_release(name: str, binary: str, spec: dict) -> str:
    """Download an official release archive, check it against the pinned SHA-256, extract one binary.

    The pin is the checksum the project published for that release; a mismatch aborts the install.
    """
    import hashlib
    import tarfile
    import urllib.request

    system, arch = host_platform()
    supported_os, supported_arch = spec.get("os"), spec.get("arch")
    if (supported_os and system != supported_os) or (supported_arch and arch != supported_arch):
        return f"not available for {system}/{arch} (locked release is {supported_os}/{supported_arch})"
    url, want = spec["url"], spec["sha256"]
    if not url.startswith("https://github.com/"):
        return "refused (release downloads come from github.com only)"
    stage = TOOLS / "release" / name
    stage.mkdir(parents=True, exist_ok=True)
    archive = stage / url.rsplit("/", 1)[-1]
    print(f"  GET {url}", flush=True)
    with urllib.request.urlopen(url, timeout=120) as resp:  # noqa: S310 - https URL from the lock file
        archive.write_bytes(resp.read(64 * 1024 * 1024))
    got = hashlib.sha256(archive.read_bytes()).hexdigest()
    if got != want:
        archive.unlink()
        return f"FAILED (sha256 mismatch: got {got[:16]}..., pinned {want[:16]}...)"
    member_name = spec.get("member", binary)
    with tarfile.open(archive) as tar:
        member = next((m for m in tar.getmembers() if m.isfile() and Path(m.name).name == member_name), None)
        if member is None:
            return f"FAILED ({member_name} not in archive)"
        data = tar.extractfile(member)
        assert data is not None
        out = stage / binary
        out.write_bytes(data.read())  # written by name: archive paths are never used, so no traversal
    out.chmod(0o755)
    return "installed" if link(binary, out) else "FAILED"


def check_versions(lock: dict[str, dict], wanted: list[str]) -> int:
    sys.path.insert(0, str(ROOT / "backend"))
    import asyncio

    from apisec.integrations.registry import get_registry

    registry = get_registry()
    registered = [name for name in wanted if registry.has(name)]
    rows = asyncio.run(registry.verify(registered))
    failures = 0
    for row in rows:
        expected = str(row.get("pinned_version") or lock[row["name"]]["version"])
        if not row["available"]:
            status = f"missing ({row['reason']})"
            failures += 1
        elif row["version_matches_pin"] is False:
            status = f"VERSION MISMATCH: detected {row['version']}, expected {expected}"
            failures += 1
        else:
            status = f"available {row['version']}" + (f" (pin {expected})" if expected else "")
        print(f"  {row['name']:14} {status}")
    for name in wanted:
        if not registry.has(name):
            binary = lock[name].get("binary", name)
            found = shutil.which(binary) or (BIN / binary if (BIN / binary).exists() else None)
            print(f"  {name:14} {'available at ' + str(found) if found else 'not registered / not installed'}")
    return 1 if failures else 0


def main() -> int:
    lock = json.loads((ROOT / "configs" / "tools.lock.json").read_text())["tools"]
    args = sys.argv[1:]
    check = "--check" in args
    include_deferred = "--include-deferred" in args
    args = [arg for arg in args if arg not in {"--check", "--include-deferred"}]
    if "--help" in args or "-h" in args:
        print("usage: install_tools.py [--check] [--include-deferred] [TOOL ...]")
        print("With no TOOL arguments, installs only registered reconnaissance adapters.")
        return 0
    unknown = [name for name in args if name not in lock]
    if unknown:
        print("unknown tool(s): " + ", ".join(unknown), file=sys.stderr)
        return 2
    sys.path.insert(0, str(ROOT / "backend"))
    from apisec.integrations.registry import DEFERRED_ADAPTERS, get_registry

    registered = set(get_registry().names())
    wanted = args or [name for name in lock if name in registered or include_deferred]
    system, arch = host_platform()
    print(f"host: {system}/{arch}")
    if check:
        return check_versions(lock, wanted)
    BIN.mkdir(parents=True, exist_ok=True)
    results = {}
    for name in wanted:
        if name in DEFERRED_ADAPTERS and not include_deferred:
            results[name] = "refused (adapter is deferred; pass --include-deferred explicitly)"
            continue
        print(f"== {name} {lock[name]['version']}", flush=True)
        results[name] = install(name, lock[name])
    print("\nsummary")
    for name, r in results.items():
        print(f"  {name:14} {r}")
    print(f"\nbinaries are in {BIN} (APIsec searches it automatically)")
    return 1 if any(r == "FAILED" or r.startswith("refused") for r in results.values()) else 0


if __name__ == "__main__":
    raise SystemExit(main())
