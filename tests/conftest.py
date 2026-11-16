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


@pytest.fixture
def db(tmp_path, monkeypatch):
    """A fresh SQLite database, filesystem object store and in-memory queue per test."""
    from cryptography.fernet import Fernet

    from apisec.config import settings as settings_mod
    from apisec.infrastructure import object_store, queue
    from apisec.infrastructure.db import session as db_session

    monkeypatch.setenv("APISEC_DATABASE_URL", f"sqlite:///{tmp_path}/apisec.db")
    monkeypatch.setenv("APISEC_DATA_DIR", str(tmp_path / "var"))
    monkeypatch.setenv("APISEC_SECRET_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("APISEC_REDIS_URL", "")
    monkeypatch.setenv("APISEC_OBJECT_STORE", "fs")
    monkeypatch.setenv("APISEC_TOOL_LOCAL_DIR", "")  # hermetic: do not pick up locally installed optional tools
    settings_mod.reset_settings_cache()
    db_session.configure()
    db_session.create_all()
    object_store.set_store(None)
    queue.set_queue(queue.MemoryQueue())
    yield db_session
    db_session.get_engine().dispose()
    object_store.set_store(None)
    queue.set_queue(None)
    settings_mod.reset_settings_cache()


@pytest.fixture
def project(db):
    from apisec.infrastructure.db import models as m

    with db.session_scope() as s:
        p = m.Project(name="Lab", slug="lab", authorization_acknowledged=True)
        s.add(p)
        s.flush()
        return p.id
