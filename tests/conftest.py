from __future__ import annotations

import importlib.util
import socket
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


def _load_lab():
    spec = importlib.util.spec_from_file_location("minilab_app", ROOT / "tests/vulnerable-labs/minilab/app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Lab:
    def __init__(self) -> None:
        import uvicorn

        self.module = _load_lab()
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        config = uvicorn.Config(self.module.create_app(), host="127.0.0.1", port=self.port, log_level="error")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self) -> Lab:
        self.thread.start()
        for _ in range(200):
            if self.server.started:
                return self
            time.sleep(0.02)
        raise RuntimeError("lab did not start")

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5)

    @property
    def state(self) -> dict:
        return self.module.STATE

    def reset(self) -> None:
        self.module.STATE.update({"requests": 0, "paths": [], "flaky": 0})
        self.module.HITS.clear()


@pytest.fixture(scope="session")
def lab_server():
    lab = Lab().start()
    yield lab
    lab.stop()


@pytest.fixture
def lab(lab_server):
    lab_server.reset()
    return lab_server


@pytest.fixture
def lab_policy(lab):
    from apisec.domain.scope import ScopePolicy, make_rule

    return ScopePolicy(
        rules=(make_rule("include", "cidr", "127.0.0.1/32", ports=[lab.port], id="lab"),),
        allow_private_cidrs=("127.0.0.1/32",),
    )
