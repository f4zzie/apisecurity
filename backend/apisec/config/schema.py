"""Versioned YAML configuration. Validated before anything runs; never contains literal secrets."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from apisec.domain.errors import ValidationFailed
from apisec.domain.scope import ScopePolicy, make_rule
from apisec.infrastructure.net.limits import Limits
from apisec.recon.importers.safeload import load_yaml

CONFIG_VERSION = 1
_SECRET_REF = re.compile(r"^env:[A-Za-z_][A-Za-z0-9_]*$")
_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AuthorizationCfg(_Strict):
    acknowledged: bool = False
    statement: str = ""
    acknowledged_by: str = ""


class ProjectCfg(_Strict):
    name: str = Field(min_length=1, max_length=200)
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,98}$")
    description: str = ""
    authorization: AuthorizationCfg = AuthorizationCfg()


class TargetCfg(_Strict):
    name: str
    base_url: str


class ScopeRuleCfg(_Strict):
    kind: Literal["domain", "wildcard", "cidr", "url_prefix"]
    pattern: str
    ports: list[int] = []
    any_port: bool = False
    note: str = ""


class ScopeCfg(_Strict):
    include: list[ScopeRuleCfg] = []
    exclude: list[ScopeRuleCfg] = []
    allow_private_cidrs: list[str] = []
    network_scan_authorized: bool = False

    def to_policy(self) -> ScopePolicy:
        rules = [make_rule("include", r.kind, r.pattern, r.ports, r.any_port, f"inc{i}") for i, r in enumerate(self.include)]
        rules += [make_rule("exclude", r.kind, r.pattern, r.ports, r.any_port, f"exc{i}") for i, r in enumerate(self.exclude)]
        return ScopePolicy(rules=tuple(rules), allow_private_cidrs=tuple(self.allow_private_cidrs))


class AdaptersCfg(_Strict):
    enabled: list[str] = []  # custom profile: the full list; other profiles: additions
    disabled: list[str] = []
    options: dict[str, dict[str, Any]] = {}
    allow_preflight_only: bool = False  # tools whose traffic cannot be forced through the scope proxy
    stages: list[str] = []  # custom profile only


class AuthContextCfg(_Strict):
    name: str
    role: str = "user"
    kind: Literal["bearer", "header", "cookie", "basic"] = "bearer"
    header_name: str = "Authorization"
    secret_ref: str
    privileged: bool = False
    owned_objects: dict[str, list[str]] = {}
    description: str = ""

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not _NAME.match(v):
            raise ValueError("auth context names look like user_a, user_b, admin_test")
        return v

    @field_validator("secret_ref")
    @classmethod
    def _ref(cls, v: str) -> str:
        if not _SECRET_REF.match(v):
            raise ValueError("secret_ref must be env:VARIABLE_NAME - credentials never go in config files")
        return v


class ImportCfg(_Strict):
    type: Literal["openapi", "postman", "har", "burp", "caido", "mitmproxy", "graphql", "grpc"]
    path: str
    base_url: str | None = None
    name: str | None = None


class TestsCfg(_Strict):
    __test__ = False
    include: list[str] = []
    exclude: list[str] = []
    allow_state_changing: bool = False
    ssrf_callback: bool = False


class EvidenceCfg(_Strict):
    metadata_only: bool = False
    retention_days: int = Field(90, ge=1, le=3650)
    max_body_bytes: int = Field(65536, ge=0, le=5 * 1024 * 1024)
    pii: list[Literal["email", "credit_card", "us_ssn", "phone"]] = ["email", "credit_card", "us_ssn"]
    extra_redaction_patterns: list[str] = []

    @field_validator("extra_redaction_patterns")
    @classmethod
    def _compile(cls, v: list[str]) -> list[str]:
        for p in v:
            if len(p) > 200:
                raise ValueError("redaction pattern too long")
            re.compile(p)
        return v


class ResearchCfg(_Strict):
    sources: list[str] = []


class AIProviderCfg(_Strict):
    key: str
    kind: Literal[
        "anthropic", "openai_compatible", "anthropic_compatible", "openrouter", "gemini", "mistral", "deepseek", "ollama", "lmstudio", "vllm",
        "opencode_compatible",
    ]  # fmt: skip
    model: str
    base_url: str = ""
    secret_ref: str = ""
    priority: int = 100
    tasks: list[str] = []

    @field_validator("secret_ref")
    @classmethod
    def _ref(cls, v: str) -> str:
        if v and not _SECRET_REF.match(v):
            raise ValueError("secret_ref must be env:VARIABLE_NAME")
        return v


class AICfg(_Strict):
    enabled: bool = False
    providers: list[AIProviderCfg] = []
    monthly_budget_usd: float = 0.0


class ReportsCfg(_Strict):
    formats: list[Literal["html", "json", "sarif", "csv", "pdf"]] = ["html", "json"]
    output_dir: str = "./reports"
    include_evidence: bool = True


class ApisecConfig(_Strict):
    version: int
    project: ProjectCfg
    targets: list[TargetCfg] = []
    scope: ScopeCfg = ScopeCfg()
    profile: Literal["passive", "standard", "comprehensive", "authenticated", "security", "custom"] = "standard"
    budgets: dict[str, Any] = {}
    adapters: AdaptersCfg = AdaptersCfg()
    auth_contexts: list[AuthContextCfg] = []
    imports: list[ImportCfg] = []
    tests: TestsCfg = TestsCfg()
    evidence: EvidenceCfg = EvidenceCfg()
    research: ResearchCfg = ResearchCfg()
    ai: AICfg = AICfg()
    reports: ReportsCfg = ReportsCfg()

    @model_validator(mode="after")
    def _check(self) -> ApisecConfig:
        if self.version != CONFIG_VERSION:
            raise ValueError(f"unsupported config version {self.version}; this release reads version {CONFIG_VERSION}")
        unknown = set(self.budgets) - set(Limits.__dataclass_fields__)
        if unknown:
            raise ValueError(f"unknown budget keys: {sorted(unknown)}")
        try:
            Limits.from_dict(self.budgets)
            policy = self.scope.to_policy()
        except (TypeError, ValidationFailed) as exc:
            raise ValueError(str(exc)) from exc
        for t in self.targets:
            d = policy.evaluate_url(t.base_url)
            if not d.allowed:
                raise ValueError(f"target {t.base_url} is not inside the declared scope ({d.reason} {d.detail})".strip())
        names = [a.name for a in self.auth_contexts]
        if len(names) != len(set(names)):
            raise ValueError("auth context names must be unique")
        from apisec.integrations.forbidden import is_forbidden

        for a in (*self.adapters.enabled, *self.adapters.disabled, *self.adapters.options):
            if is_forbidden(a):
                raise ValueError(f"adapter {a!r} is excluded from APIsec by policy")
        return self


def parse_config(data: bytes | str) -> ApisecConfig:
    raw = load_yaml(data.encode() if isinstance(data, str) else data)
    if not isinstance(raw, dict):
        raise ValidationFailed("configuration must be a YAML mapping")
    try:
        return ApisecConfig.model_validate(raw)
    except ValidationError as exc:
        errors = [{"path": ".".join(str(p) for p in e["loc"]), "error": e["msg"]} for e in exc.errors()]
        raise ValidationFailed("configuration is invalid", errors=errors) from exc


def load_config(path: str | Path) -> ApisecConfig:
    p = Path(path)
    if not p.is_file():
        raise ValidationFailed(f"configuration file {p} not found")
    return parse_config(p.read_bytes())
