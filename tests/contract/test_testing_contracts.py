"""The reserved security-testing contracts are data shapes only, and the platform says so everywhere."""

import json
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from apisec.testing import contracts as c
from apisec.testing.status import SECURITY_TESTING_STATEMENT, security_testing_status

ROOT = Path(__file__).parents[2]


def test_published_schemas_match_the_models_and_are_valid_json_schema():
    for name, schema in c.json_schemas().items():
        on_disk = json.loads((ROOT / "workers/contracts/testing" / f"{name}.schema.json").read_text())
        assert on_disk == json.loads(json.dumps(schema)), f"{name}: run scripts/generate_docs.py"
        jsonschema.Draft202012Validator.check_schema(on_disk)
        assert on_disk["properties"]["contract_version"]["const"] == "1.0"


def test_contract_shapes_validate_and_reject():
    case = c.TestCaseSpec(
        id="example.reserved",
        version="1.0",
        title="Reserved example",
        category="example",
        owasp_api="API8:2023",
        severity_default="low",
        risk_level="passive",
    )
    jsonschema.validate(json.loads(case.model_dump_json()), c.json_schemas()["test-case"])
    for bad in ({"id": "X"}, {"owasp_api": "API11:2023"}, {"severity_default": "urgent"}, {"risk_level": "yolo"}, {"extra": 1}):
        with pytest.raises(ValidationError):
            c.TestCaseSpec(**{**case.model_dump(), **bad})
    with pytest.raises(ValidationError):  # unredacted evidence is unrepresentable
        c.EvidenceRecord(id="e", kind="note", sha256="a" * 64, size=1, redacted=False)
    with pytest.raises(ValidationError):
        c.FindingRecord(fingerprint="short", test_case_id="x", test_version="1.0", title="t", severity="low", confidence="low")
    with pytest.raises(ValidationError):
        c.TestExecutionRecord(scan_id="s", test_case_id="x", test_version="1.0", outcome="vulnerable")


def test_testing_package_contains_no_executable_checks():
    """Guard: the reserved package may hold contracts and status only."""
    pkg = ROOT / "backend/apisec/testing"
    assert sorted(p.name for p in pkg.iterdir() if p.name != "__pycache__") == ["__init__.py", "contracts.py", "status.py"]
    source = "".join(p.read_text() for p in pkg.glob("*.py"))
    for needle in ("RequestBroker", "broker.request", "httpx", "subprocess", "async def ", "def execute", "def run"):
        assert needle not in source, needle
    st = security_testing_status()
    assert st == {**st, "implemented": False, "run": False, "status": "not_implemented", "test_cases_available": 0}
    assert st["statement"] == SECURITY_TESTING_STATEMENT == "Security testing: NOT IMPLEMENTED / NOT RUN."


def test_no_scan_can_schedule_a_testing_or_source_scanning_adapter():
    from apisec.engine.orchestrator import select_adapters
    from apisec.integrations.registry import DEFERRED_ADAPTERS, get_registry

    reg = get_registry()
    assert not set(DEFERRED_ADAPTERS) & set(reg.names())
    assert not [m["name"] for m in reg.manifests() if m["capabilities"]["category"] in ("testing", "source")]
    selected, skipped = select_adapters(
        {"profile": "custom", "adapters": {"enabled": list(DEFERRED_ADAPTERS), "allow_preflight_only": True}}, True
    )
    assert selected == [] and len(skipped) == len(DEFERRED_ADAPTERS)


def test_generated_reference_documents_are_current():
    env = {"PATH": "/usr/bin:/bin", "APISEC_DASHBOARD_DIR": "/nonexistent", "HOME": str(ROOT)}
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts/generate_docs.py"), "--check"], capture_output=True, text=True, env=env, cwd=ROOT
    )
    assert r.returncode == 0, r.stdout + r.stderr
