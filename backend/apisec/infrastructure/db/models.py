"""Relational schema for every canonical model. Flexible metadata lives in JSONB columns."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, Boolean, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from apisec.infrastructure.db.base import Base, IdMixin, UTCDateTime, utcnow

UUID = uuid.UUID


def fk(target: str, ondelete: str = "CASCADE", nullable: bool = False, index: bool = True) -> Mapped[Any]:
    return mapped_column(Uuid, ForeignKey(target, ondelete=ondelete), nullable=nullable, index=index)


# ---- identity & access -------------------------------------------------------------------
class User(IdMixin, Base):
    __tablename__ = "users"
    email: Mapped[str] = mapped_column(String(320), unique=True)
    display_name: Mapped[str] = mapped_column(String(200), default="")
    password_hash: Mapped[str] = mapped_column(String(300), default="")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    is_superuser: Mapped[bool] = mapped_column(Boolean, default=False)


class ApiToken(IdMixin, Base):
    __tablename__ = "api_tokens"
    user_id: Mapped[UUID] = fk("users.id")
    name: Mapped[str] = mapped_column(String(200), default="session")
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    user: Mapped[User] = relationship()


class Role(IdMixin, Base):
    """A user's role within one project (project-level RBAC)."""

    __tablename__ = "project_roles"
    __table_args__ = (UniqueConstraint("project_id", "user_id"),)
    project_id: Mapped[UUID] = fk("projects.id")
    user_id: Mapped[UUID] = fk("users.id")
    role: Mapped[str] = mapped_column(String(20))


class Project(IdMixin, Base):
    __tablename__ = "projects"
    name: Mapped[str] = mapped_column(String(200))
    slug: Mapped[str] = mapped_column(String(100), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    authorization_acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)
    authorization_statement: Mapped[str] = mapped_column(Text, default="")
    authorization_acknowledged_by: Mapped[str] = mapped_column(String(320), default="")
    authorization_acknowledged_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    allow_private_cidrs: Mapped[list[str]] = mapped_column(default=list)
    network_scan_authorized: Mapped[bool] = mapped_column(Boolean, default=False)
    ai_opt_out: Mapped[bool] = mapped_column(Boolean, default=False)
    evidence_metadata_only: Mapped[bool] = mapped_column(Boolean, default=False)
    evidence_retention_days: Mapped[int] = mapped_column(Integer, default=90)
    settings: Mapped[dict[str, Any]] = mapped_column(default=dict)


class Target(IdMixin, Base):
    __tablename__ = "targets"
    __table_args__ = (UniqueConstraint("project_id", "base_url"),)
    project_id: Mapped[UUID] = fk("projects.id")
    name: Mapped[str] = mapped_column(String(200))
    base_url: Mapped[str] = mapped_column(String(2048))
    kind: Mapped[str] = mapped_column(String(30), default="api")
    notes: Mapped[str] = mapped_column(Text, default="")


class ScopeRule(IdMixin, Base):
    __tablename__ = "scope_rules"
    __table_args__ = (UniqueConstraint("project_id", "action", "kind", "pattern"),)
    project_id: Mapped[UUID] = fk("projects.id")
    action: Mapped[str] = mapped_column(String(10))
    kind: Mapped[str] = mapped_column(String(20))
    pattern: Mapped[str] = mapped_column(String(2048))
    ports: Mapped[list[Any]] = mapped_column(default=list)
    any_port: Mapped[bool] = mapped_column(Boolean, default=False)
    note: Mapped[str] = mapped_column(Text, default="")


class AuthContext(IdMixin, Base):
    """A named synthetic test identity. Only a reference or ciphertext of the credential is stored."""

    __tablename__ = "auth_contexts"
    __table_args__ = (UniqueConstraint("project_id", "name"),)
    project_id: Mapped[UUID] = fk("projects.id")
    name: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(100), default="user")
    kind: Mapped[str] = mapped_column(String(20), default="bearer")  # bearer | header | cookie | basic
    header_name: Mapped[str] = mapped_column(String(100), default="Authorization")
    secret_ref: Mapped[str] = mapped_column(String(300), default="")  # env:VAR | stored
    encrypted_secret: Mapped[str] = mapped_column(Text, default="")
    owned_objects: Mapped[dict[str, Any]] = mapped_column(default=dict)  # path template -> [object ids]
    privileged: Mapped[bool] = mapped_column(Boolean, default=False)
    description: Mapped[str] = mapped_column(Text, default="")


# ---- inventory ---------------------------------------------------------------------------
class Asset(IdMixin, Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("project_id", "host", "port", "scheme"),)
    project_id: Mapped[UUID] = fk("projects.id")
    host: Mapped[str] = mapped_column(String(255))
    port: Mapped[int] = mapped_column(Integer)
    scheme: Mapped[str] = mapped_column(String(10))
    ips: Mapped[list[str]] = mapped_column(default=list)
    sources: Mapped[list[str]] = mapped_column(default=list)
    in_scope: Mapped[bool] = mapped_column(Boolean, default=True)
    alive: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    meta: Mapped[dict[str, Any]] = mapped_column(default=dict)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class ScanConfig(IdMixin, Base):
    __tablename__ = "scan_configs"
    project_id: Mapped[UUID] = fk("projects.id")
    config: Mapped[dict[str, Any]] = mapped_column(default=dict)
    config_hash: Mapped[str] = mapped_column(String(64), index=True)
    tool_versions: Mapped[dict[str, Any]] = mapped_column(default=dict)


class Scan(IdMixin, Base):
    __tablename__ = "scans"
    project_id: Mapped[UUID] = fk("projects.id")
    config_id: Mapped[UUID] = fk("scan_configs.id", ondelete="RESTRICT")
    profile: Mapped[str] = mapped_column(String(30))
    status: Mapped[str] = mapped_column(String(20), default="planned", index=True)
    stage: Mapped[str] = mapped_column(String(50), default="")
    stages: Mapped[dict[str, Any]] = mapped_column(default=dict)  # stage -> status (resume checkpoint)
    requested_by: Mapped[str] = mapped_column(String(320), default="")
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    trace_id: Mapped[str] = mapped_column(String(32), default="")
    stats: Mapped[dict[str, Any]] = mapped_column(default=dict)
    coverage: Mapped[dict[str, Any]] = mapped_column(default=dict)
    limitations: Mapped[list[str]] = mapped_column(default=list)
    error: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    config: Mapped[ScanConfig] = relationship()


class AdapterExecution(IdMixin, Base):
    __tablename__ = "adapter_executions"
    scan_id: Mapped[UUID] = fk("scans.id")
    adapter: Mapped[str] = mapped_column(String(100))
    stage: Mapped[str] = mapped_column(String(50))
    status: Mapped[str] = mapped_column(String(20))
    tool_version: Mapped[str] = mapped_column(String(100), default="")
    argv: Mapped[list[str]] = mapped_column(default=list)  # redacted
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    events_count: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)


class DiscoveryEvent(IdMixin, Base):
    """Immutable raw observation. Rows are inserted once and never updated."""

    __tablename__ = "discovery_events"
    __table_args__ = (Index("ix_discovery_events_scan_source", "scan_id", "source"),)
    project_id: Mapped[UUID] = fk("projects.id")
    scan_id: Mapped[UUID | None] = fk("scans.id", nullable=True)
    adapter_execution_id: Mapped[UUID | None] = fk("adapter_executions.id", ondelete="SET NULL", nullable=True)
    source: Mapped[str] = mapped_column(String(100))
    kind: Mapped[str] = mapped_column(String(30))
    classification: Mapped[str] = mapped_column(String(30))
    url: Mapped[str | None] = mapped_column(String(8192), nullable=True)
    method: Mapped[str | None] = mapped_column(String(16), nullable=True)
    payload: Mapped[dict[str, Any]] = mapped_column(default=dict)
    content_hash: Mapped[str] = mapped_column(String(64), index=True)
    observed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    source_timestamp: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class Endpoint(IdMixin, Base):
    __tablename__ = "endpoints"
    __table_args__ = (UniqueConstraint("project_id", "identity_key"),)
    project_id: Mapped[UUID] = fk("projects.id")
    asset_id: Mapped[UUID | None] = fk("assets.id", ondelete="SET NULL", nullable=True)
    identity_key: Mapped[str] = mapped_column(String(64))
    method: Mapped[str] = mapped_column(String(16))
    scheme: Mapped[str] = mapped_column(String(10))
    host: Mapped[str] = mapped_column(String(255), index=True)
    port: Mapped[int] = mapped_column(Integer)
    canonical_url: Mapped[str] = mapped_column(String(8192))
    original_url: Mapped[str] = mapped_column(String(8192))
    path_template: Mapped[str] = mapped_column(String(4096))
    template_evidence: Mapped[str] = mapped_column(String(30), default="none")
    example_path: Mapped[str] = mapped_column(String(4096), default="")
    api_type: Mapped[str] = mapped_column(String(20), default="unknown")
    classification: Mapped[str] = mapped_column(String(30), index=True)
    source_classification: Mapped[str] = mapped_column(String(30), default="")
    method_assumed: Mapped[bool] = mapped_column(Boolean, default=False)
    validation_state: Mapped[str] = mapped_column(String(30), default="unvalidated", index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    confidence_factors: Mapped[list[str]] = mapped_column(default=list)
    sources: Mapped[list[str]] = mapped_column(default=list)
    request_content_types: Mapped[list[str]] = mapped_column(default=list)
    response_content_types: Mapped[list[str]] = mapped_column(default=list)
    auth_requirements: Mapped[list[str]] = mapped_column(default=list)
    response_fingerprints: Mapped[dict[str, Any]] = mapped_column(default=dict)
    spec_ref: Mapped[str | None] = mapped_column(String(500), nullable=True)
    deprecated: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    parameters: Mapped[list[Parameter]] = relationship(cascade="all, delete-orphan", lazy="selectin")


class EndpointObservation(IdMixin, Base):
    __tablename__ = "endpoint_observations"
    endpoint_id: Mapped[UUID] = fk("endpoints.id")
    scan_id: Mapped[UUID | None] = fk("scans.id", ondelete="SET NULL", nullable=True)
    discovery_event_id: Mapped[UUID | None] = fk("discovery_events.id", ondelete="SET NULL", nullable=True)
    source: Mapped[str] = mapped_column(String(100))
    classification: Mapped[str] = mapped_column(String(30))
    original_url: Mapped[str] = mapped_column(String(8192), default="")
    query: Mapped[str] = mapped_column(String(8192), default="")
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    observed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    source_timestamp: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class Parameter(IdMixin, Base):
    __tablename__ = "parameters"
    __table_args__ = (UniqueConstraint("endpoint_id", "name", "location"),)
    endpoint_id: Mapped[UUID] = fk("endpoints.id")
    name: Mapped[str] = mapped_column(String(500))  # case preserved
    location: Mapped[str] = mapped_column(String(10))
    required: Mapped[bool] = mapped_column(Boolean, default=False)
    schema_type: Mapped[str | None] = mapped_column(String(50), nullable=True)
    value_classes: Mapped[list[str]] = mapped_column(default=list)
    sources: Mapped[list[str]] = mapped_column(default=list)


class RequestSchema(IdMixin, Base):
    __tablename__ = "request_schemas"
    endpoint_id: Mapped[UUID] = fk("endpoints.id")
    content_type: Mapped[str] = mapped_column(String(200), default="application/json")
    schema: Mapped[dict[str, Any]] = mapped_column(default=dict)
    source: Mapped[str] = mapped_column(String(100), default="")


class ResponseSchema(IdMixin, Base):
    __tablename__ = "response_schemas"
    endpoint_id: Mapped[UUID] = fk("endpoints.id")
    status_code: Mapped[str] = mapped_column(String(10), default="200")
    content_type: Mapped[str] = mapped_column(String(200), default="application/json")
    schema: Mapped[dict[str, Any]] = mapped_column(default=dict)
    source: Mapped[str] = mapped_column(String(100), default="")


# ---- testing & findings ------------------------------------------------------------------
class TestCase(Base):
    __test__ = False
    __tablename__ = "test_cases"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    version: Mapped[str] = mapped_column(String(20))
    title: Mapped[str] = mapped_column(String(300))
    category: Mapped[str] = mapped_column(String(50))
    owasp: Mapped[str] = mapped_column(String(20))
    cwe: Mapped[str] = mapped_column(String(20), default="")
    severity_default: Mapped[str] = mapped_column(String(20))
    risk_level: Mapped[str] = mapped_column(String(20))
    prerequisites: Mapped[dict[str, Any]] = mapped_column(default=dict)
    remediation: Mapped[str] = mapped_column(Text, default="")
    origin: Mapped[str] = mapped_column(String(30), default="builtin")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class TestExecution(IdMixin, Base):
    __test__ = False
    __tablename__ = "test_executions"
    scan_id: Mapped[UUID] = fk("scans.id")
    endpoint_id: Mapped[UUID | None] = fk("endpoints.id", ondelete="SET NULL", nullable=True)
    test_case_id: Mapped[str] = mapped_column(String(100), index=True)
    test_version: Mapped[str] = mapped_column(String(20))
    owasp: Mapped[str] = mapped_column(String(20), default="")
    outcome: Mapped[str] = mapped_column(String(20), index=True)
    reason: Mapped[str] = mapped_column(Text, default="")
    auth_contexts: Mapped[list[str]] = mapped_column(default=list)
    requests_used: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    details: Mapped[dict[str, Any]] = mapped_column(default=dict)
    finding_id: Mapped[UUID | None] = fk("findings.id", ondelete="SET NULL", nullable=True)


class Finding(IdMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("project_id", "fingerprint"),)
    project_id: Mapped[UUID] = fk("projects.id")
    endpoint_id: Mapped[UUID | None] = fk("endpoints.id", ondelete="SET NULL", nullable=True)
    first_scan_id: Mapped[UUID | None] = fk("scans.id", ondelete="SET NULL", nullable=True)
    last_scan_id: Mapped[UUID | None] = fk("scans.id", ondelete="SET NULL", nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    test_case_id: Mapped[str] = mapped_column(String(100), index=True)
    test_version: Mapped[str] = mapped_column(String(20), default="")
    source: Mapped[str] = mapped_column(String(100), default="native")
    title: Mapped[str] = mapped_column(String(500))
    severity: Mapped[str] = mapped_column(String(20), index=True)
    confidence: Mapped[str] = mapped_column(String(20), index=True)
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    owasp: Mapped[str] = mapped_column(String(20), default="")
    cwe: Mapped[str] = mapped_column(String(20), default="")
    method: Mapped[str] = mapped_column(String(16), default="")
    url: Mapped[str] = mapped_column(String(8192), default="")
    parameter: Mapped[str] = mapped_column(String(500), default="")
    identity_context: Mapped[str] = mapped_column(String(300), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    impact: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    reproduction: Mapped[list[str]] = mapped_column(default=list)
    references: Mapped[list[str]] = mapped_column(default=list)
    details: Mapped[dict[str, Any]] = mapped_column(default=dict)
    status_history: Mapped[list[Any]] = mapped_column(default=list)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Evidence(IdMixin, Base):
    __tablename__ = "evidence"
    project_id: Mapped[UUID] = fk("projects.id")
    scan_id: Mapped[UUID | None] = fk("scans.id", ondelete="SET NULL", nullable=True)
    finding_id: Mapped[UUID | None] = fk("findings.id", ondelete="SET NULL", nullable=True)
    test_execution_id: Mapped[UUID | None] = fk("test_executions.id", ondelete="SET NULL", nullable=True)
    kind: Mapped[str] = mapped_column(String(30), default="http_exchange")
    label: Mapped[str] = mapped_column(String(300), default="")
    object_key: Mapped[str] = mapped_column(String(500), default="")
    sha256: Mapped[str] = mapped_column(String(64), default="")
    size: Mapped[int] = mapped_column(BigInteger, default=0)
    redacted: Mapped[bool] = mapped_column(Boolean, default=True)
    encrypted: Mapped[bool] = mapped_column(Boolean, default=False)
    metadata_only: Mapped[bool] = mapped_column(Boolean, default=False)
    summary: Mapped[dict[str, Any]] = mapped_column(default=dict)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class ScanArtifact(IdMixin, Base):
    __tablename__ = "scan_artifacts"
    project_id: Mapped[UUID] = fk("projects.id")
    scan_id: Mapped[UUID | None] = fk("scans.id", nullable=True)
    kind: Mapped[str] = mapped_column(String(50))
    name: Mapped[str] = mapped_column(String(300))
    content_type: Mapped[str] = mapped_column(String(100), default="application/octet-stream")
    object_key: Mapped[str] = mapped_column(String(500))
    sha256: Mapped[str] = mapped_column(String(64), default="")
    size: Mapped[int] = mapped_column(BigInteger, default=0)


class AuditEvent(IdMixin, Base):
    __tablename__ = "audit_events"
    project_id: Mapped[UUID | None] = fk("projects.id", ondelete="SET NULL", nullable=True)
    actor: Mapped[str] = mapped_column(String(320), default="system")
    action: Mapped[str] = mapped_column(String(100), index=True)
    resource_type: Mapped[str] = mapped_column(String(50), default="")
    resource_id: Mapped[str] = mapped_column(String(100), default="")
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)
    remote_addr: Mapped[str] = mapped_column(String(64), default="")


# ---- research intelligence ---------------------------------------------------------------
class IntelligenceSource(IdMixin, Base):
    __tablename__ = "intelligence_sources"
    key: Mapped[str] = mapped_column(String(100), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(50))
    url: Mapped[str] = mapped_column(String(2048), default="")
    license: Mapped[str] = mapped_column(String(200), default="")
    terms_note: Mapped[str] = mapped_column(Text, default="")
    requires_authorization: Mapped[bool] = mapped_column(Boolean, default=False)
    authorization_acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    config: Mapped[dict[str, Any]] = mapped_column(default=dict)
    cursor: Mapped[dict[str, Any]] = mapped_column(default=dict)
    last_sync_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class SourceSyncRun(IdMixin, Base):
    __tablename__ = "source_sync_runs"
    source_id: Mapped[UUID] = fk("intelligence_sources.id")
    status: Mapped[str] = mapped_column(String(20), default="running")
    fetched: Mapped[int] = mapped_column(Integer, default=0)
    created: Mapped[int] = mapped_column(Integer, default=0)
    updated: Mapped[int] = mapped_column(Integer, default=0)
    deduplicated: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(Text, default="")
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class ResearchDocument(IdMixin, Base):
    __tablename__ = "research_documents"
    __table_args__ = (UniqueConstraint("source_id", "external_id"),)
    source_id: Mapped[UUID] = fk("intelligence_sources.id")
    external_id: Mapped[str] = mapped_column(String(300))
    url: Mapped[str] = mapped_column(String(2048), default="")
    title: Mapped[str] = mapped_column(String(1000), default="")
    doc_format: Mapped[str] = mapped_column(String(20), default="json")
    content_hash: Mapped[str] = mapped_column(String(64), index=True)
    summary: Mapped[str] = mapped_column(Text, default="")  # concise derived text, not the full report
    attribution: Mapped[str] = mapped_column(String(500), default="")
    license: Mapped[str] = mapped_column(String(200), default="")
    published_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    source_updated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    meta: Mapped[dict[str, Any]] = mapped_column(default=dict)


class VulnerabilityKnowledge(IdMixin, Base):
    __tablename__ = "vulnerability_knowledge"
    dedup_key: Mapped[str] = mapped_column(String(200), unique=True)
    document_id: Mapped[UUID | None] = fk("research_documents.id", ondelete="SET NULL", nullable=True)
    title: Mapped[str] = mapped_column(String(1000))
    summary: Mapped[str] = mapped_column(Text, default="")
    cve_ids: Mapped[list[str]] = mapped_column(default=list)
    ghsa_ids: Mapped[list[str]] = mapped_column(default=list)
    cwe_ids: Mapped[list[str]] = mapped_column(default=list)
    owasp: Mapped[list[str]] = mapped_column(default=list)
    severity: Mapped[str] = mapped_column(String(20), default="")
    technologies: Mapped[list[str]] = mapped_column(default=list)
    affected_versions: Mapped[list[Any]] = mapped_column(default=list)
    root_cause: Mapped[str] = mapped_column(Text, default="")
    preconditions: Mapped[str] = mapped_column(Text, default="")
    impact: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    safe_verification: Mapped[str] = mapped_column(Text, default="")
    state: Mapped[str] = mapped_column(String(30), default="reported")
    search_text: Mapped[str] = mapped_column(Text, default="")
    published_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True, index=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    references: Mapped[list[ResearchReference]] = relationship(cascade="all, delete-orphan", lazy="selectin")


class AttackPattern(IdMixin, Base):
    __tablename__ = "attack_patterns"
    knowledge_id: Mapped[UUID] = fk("vulnerability_knowledge.id")
    name: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    owasp: Mapped[str] = mapped_column(String(20), default="")
    cwe: Mapped[str] = mapped_column(String(20), default="")
    preconditions: Mapped[list[str]] = mapped_column(default=list)
    indicators: Mapped[list[str]] = mapped_column(default=list)


class ResearchReference(IdMixin, Base):
    __tablename__ = "research_references"
    knowledge_id: Mapped[UUID] = fk("vulnerability_knowledge.id")
    document_id: Mapped[UUID | None] = fk("research_documents.id", ondelete="SET NULL", nullable=True)
    url: Mapped[str] = mapped_column(String(2048))
    kind: Mapped[str] = mapped_column(String(30), default="source")
    title: Mapped[str] = mapped_column(String(1000), default="")
    source_key: Mapped[str] = mapped_column(String(100), default="")


class TestProposal(IdMixin, Base):
    __test__ = False
    __tablename__ = "test_proposals"
    knowledge_id: Mapped[UUID | None] = fk("vulnerability_knowledge.id", ondelete="SET NULL", nullable=True)
    title: Mapped[str] = mapped_column(String(500))
    rationale: Mapped[str] = mapped_column(Text, default="")
    proposal: Mapped[dict[str, Any]] = mapped_column(default=dict)
    status: Mapped[str] = mapped_column(String(30), default="pending_review", index=True)
    proposed_by: Mapped[str] = mapped_column(String(200), default="")
    reviewed_by: Mapped[str] = mapped_column(String(320), default="")
    review_notes: Mapped[str] = mapped_column(Text, default="")
    lab_reproduced_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    history: Mapped[list[Any]] = mapped_column(default=list)


class KnowledgeEmbedding(IdMixin, Base):
    __tablename__ = "knowledge_embeddings"
    __table_args__ = (UniqueConstraint("knowledge_id", "model"),)
    knowledge_id: Mapped[UUID] = fk("vulnerability_knowledge.id")
    model: Mapped[str] = mapped_column(String(100))
    dimensions: Mapped[int] = mapped_column(Integer)
    vector: Mapped[list[Any]] = mapped_column(default=list)
    content_hash: Mapped[str] = mapped_column(String(64), default="")


# ---- AI ----------------------------------------------------------------------------------
class AIProvider(IdMixin, Base):
    __tablename__ = "ai_providers"
    key: Mapped[str] = mapped_column(String(100), unique=True)
    kind: Mapped[str] = mapped_column(String(30))  # see apisec.ai.providers.PROVIDER_KINDS
    base_url: Mapped[str] = mapped_column(String(2048), default="")
    model: Mapped[str] = mapped_column(String(200), default="")
    secret_ref: Mapped[str] = mapped_column(String(300), default="")
    encrypted_secret: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    priority: Mapped[int] = mapped_column(Integer, default=100)
    tasks: Mapped[list[str]] = mapped_column(default=list)  # empty = all tasks
    config: Mapped[dict[str, Any]] = mapped_column(default=dict)


class AIUsageRecord(IdMixin, Base):
    __tablename__ = "ai_usage_records"
    project_id: Mapped[UUID | None] = fk("projects.id", ondelete="SET NULL", nullable=True)
    actor: Mapped[str] = mapped_column(String(320), default="")
    provider: Mapped[str] = mapped_column(String(100))
    model: Mapped[str] = mapped_column(String(200))
    task: Mapped[str] = mapped_column(String(50), index=True)
    status: Mapped[str] = mapped_column(String(20))
    input_tokens: Mapped[int] = mapped_column(Integer, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, default=0)
    # reported: tokens came from the provider | unavailable: the provider sent none (counts are 0, not measured)
    usage_status: Mapped[str] = mapped_column(String(20), default="unavailable", server_default="unavailable")
    # measured: the provider reported the cost | estimated: tokens x operator-configured price
    # unknown: no price configured or no usage reported; cost_usd is then NULL, never 0
    cost_status: Mapped[str] = mapped_column(String(20), default="unknown", server_default="unknown")
    cost_usd: Mapped[float | None] = mapped_column(Float, nullable=True, default=None)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    redaction_applied: Mapped[bool] = mapped_column(Boolean, default=True)
    redaction_counts: Mapped[dict[str, Any]] = mapped_column(default=dict)
    context_refs: Mapped[list[str]] = mapped_column(default=list)
    error: Mapped[str] = mapped_column(Text, default="")


class AIReview(IdMixin, Base):
    __tablename__ = "ai_reviews"
    project_id: Mapped[UUID | None] = fk("projects.id", nullable=True)  # null: installation-wide (research)
    finding_id: Mapped[UUID | None] = fk("findings.id", nullable=True)
    task: Mapped[str] = mapped_column(String(50))
    provider: Mapped[str] = mapped_column(String(100))
    model: Mapped[str] = mapped_column(String(200))
    output: Mapped[dict[str, Any]] = mapped_column(default=dict)
    validated: Mapped[bool] = mapped_column(Boolean, default=False)
    validation_errors: Mapped[list[str]] = mapped_column(default=list)
    status: Mapped[str] = mapped_column(String(20), default="suggestion")  # suggestion | accepted | rejected
    reviewed_by: Mapped[str] = mapped_column(String(320), default="")


class AIProviderCheck(IdMixin, Base):
    """One connectivity test of a provider. Keyed by name so history outlives a deleted provider."""

    __tablename__ = "ai_provider_checks"
    provider: Mapped[str] = mapped_column(String(100), index=True)
    model: Mapped[str] = mapped_column(String(200), default="")
    actor: Mapped[str] = mapped_column(String(320), default="")
    ok: Mapped[bool] = mapped_column(Boolean, default=False)
    model_listed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    error: Mapped[str] = mapped_column(Text, default="")
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)


class AIModelCapability(IdMixin, Base):
    """What a provider's API reported about one of its models. Null: it did not say."""

    __tablename__ = "ai_model_capabilities"
    __table_args__ = (UniqueConstraint("provider", "model"),)
    provider: Mapped[str] = mapped_column(String(100))
    model: Mapped[str] = mapped_column(String(200))
    context_window: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_output_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    structured_output: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    checked_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class AIConversation(IdMixin, Base):
    """An analyst conversation. Belongs to one project and is visible to its creator only."""

    __tablename__ = "ai_conversations"
    project_id: Mapped[UUID] = fk("projects.id")
    created_by: Mapped[str] = mapped_column(String(320), index=True)
    title: Mapped[str] = mapped_column(String(200), default="")
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class AIMessage(IdMixin, Base):
    __tablename__ = "ai_messages"
    __table_args__ = (UniqueConstraint("conversation_id", "position"),)
    conversation_id: Mapped[UUID] = fk("ai_conversations.id")
    position: Mapped[int] = mapped_column(Integer)
    role: Mapped[str] = mapped_column(String(20))  # user | assistant
    status: Mapped[str] = mapped_column(String(20), default="ok")  # ok | failed
    content: Mapped[str] = mapped_column(Text, default="")  # redacted
    output: Mapped[dict[str, Any]] = mapped_column(default=dict)  # validated structured answer
    provider: Mapped[str] = mapped_column(String(100), default="")
    model: Mapped[str] = mapped_column(String(200), default="")
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)  # attempts, cited records, what was sent
