"""Versioned, inert contracts for a future security-testing module (contract 1.0).

A future module plugs in by (1) publishing TestCaseSpec documents, (2) writing
TestExecutionRecord rows for a scan, and (3) emitting FindingRecord / EvidenceRecord documents.
It reads endpoints through the existing inventory and sends traffic only through the existing
request broker. Nothing in the endpoint inventory or scan orchestration contracts has to change.

These are data shapes. They validate; they do not execute.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

TESTING_CONTRACT_VERSION = "1.0"

Outcome = Literal["not_applicable", "skipped", "inconclusive", "candidate", "confirmed", "passed", "error"]
Severity = Literal["critical", "high", "medium", "low", "informational"]
Confidence = Literal["confirmed", "high", "medium", "low"]
FindingStatus = Literal["open", "triaged", "accepted", "false_positive", "fixed", "regressed", "suppressed"]
RiskLevel = Literal["passive", "safe", "intrusive", "state_changing", "destructive"]


class _Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")
    contract_version: Literal["1.0"] = "1.0"


class TestCaseSpec(_Contract):
    """Declarative description of a test case. Applicability/execution logic is not part of it."""

    __test__ = False
    id: str = Field(pattern=r"^[a-z][a-z0-9_.-]{2,99}$")
    version: str = Field(pattern=r"^\d+\.\d+(\.\d+)?$")
    title: str = Field(max_length=300)
    category: str
    owasp_api: str = Field(pattern=r"^API([1-9]|10):2023$")
    cwe: str = ""
    severity_default: Severity
    risk_level: RiskLevel
    prerequisites: list[str] = []
    required_auth_contexts: int = Field(0, ge=0, le=10)
    requires_object_fixture: bool = False
    evidence_schema: dict[str, Any] = {}
    remediation: str = ""
    references: list[str] = []


class TestExecutionRecord(_Contract):
    __test__ = False
    scan_id: str
    endpoint_id: str | None = None
    test_case_id: str
    test_version: str
    outcome: Outcome
    reason: str = ""
    auth_contexts: list[str] = []
    requests_used: int = Field(0, ge=0)
    duration_ms: int = Field(0, ge=0)
    evidence_ids: list[str] = []
    executed_at: datetime | None = None


class EvidenceRecord(_Contract):
    id: str
    kind: Literal["http_exchange", "diff", "note"]
    label: str = ""
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size: int = Field(ge=0)
    redacted: Literal[True] = True  # unredacted evidence cannot be represented in this contract
    metadata_only: bool = False
    summary: dict[str, Any] = {}


class FindingRecord(_Contract):
    """A security finding. Reconnaissance observations are *not* findings and never use this shape."""

    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    test_case_id: str
    test_version: str
    source: str = "native"
    title: str = Field(max_length=500)
    severity: Severity
    confidence: Confidence
    status: FindingStatus = "open"
    owasp_api: str = ""
    cwe: str = ""
    method: str = ""
    url: str = ""
    parameter: str = ""
    identity_context: str = ""
    description: str = ""
    impact: str = ""
    remediation: str = ""
    reproduction: list[str] = []
    references: list[str] = []
    evidence_ids: list[str] = []
    ai_suggested: bool = False
    first_seen: datetime | None = None
    last_seen: datetime | None = None


CONTRACT_MODELS: dict[str, type[BaseModel]] = {
    "test-case": TestCaseSpec,
    "test-execution": TestExecutionRecord,
    "finding": FindingRecord,
    "evidence": EvidenceRecord,
}


def json_schemas() -> dict[str, dict[str, Any]]:
    out = {}
    for name, model in CONTRACT_MODELS.items():
        schema = model.model_json_schema()
        schema["$id"] = f"https://apisec.local/contracts/testing/{TESTING_CONTRACT_VERSION}/{name}.schema.json"
        out[name] = schema
    return out
