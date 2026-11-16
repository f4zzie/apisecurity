from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginIn(_In):
    email: str = Field(max_length=320)
    password: str = Field(max_length=1024)


class PasswordIn(_In):
    current_password: str = Field(max_length=1024)
    new_password: str = Field(min_length=12, max_length=1024)


class PasswordResetIn(_In):
    new_password: str = Field(min_length=12, max_length=1024)


class TokenIn(_In):
    name: str = Field("api", max_length=200)
    days: int = Field(90, ge=1, le=365)


class UserIn(_In):
    email: str = Field(max_length=320)
    password: str = Field(min_length=12, max_length=1024)
    display_name: str = Field("", max_length=200)
    superuser: bool = False


class ProjectIn(_In):
    name: str = Field(min_length=1, max_length=200)
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,98}$")
    description: str = Field("", max_length=5000)


class AuthorizeIn(_In):
    statement: str = Field(min_length=20, max_length=5000)


class MemberIn(_In):
    email: str = Field(max_length=320)
    role: Literal["owner", "admin", "analyst", "viewer"]


class TargetIn(_In):
    name: str = Field("", max_length=200)
    base_url: str = Field(max_length=2048)


class ScopeRuleIn(_In):
    action: Literal["include", "exclude"] = "include"
    kind: Literal["domain", "wildcard", "cidr", "url_prefix"]
    pattern: str = Field(min_length=1, max_length=2048)
    ports: list[int] = Field(default_factory=list, max_length=50)
    any_port: bool = False
    note: str = Field("", max_length=1000)


class PrivateRangeIn(_In):
    cidr: str = Field(max_length=64)


class PreviewIn(_In):
    urls: list[str] = Field(default_factory=list, max_length=200)


class AuthContextIn(_In):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    role: str = Field("user", max_length=100)
    kind: Literal["bearer", "header", "cookie", "basic"] = "bearer"
    header_name: str = Field("Authorization", max_length=100)
    secret_ref: str = Field("", pattern=r"^(env:[A-Za-z_][A-Za-z0-9_]*)?$")
    secret_value: str = Field("", max_length=8192)  # stored encrypted; never returned
    privileged: bool = False
    owned_objects: dict[str, list[str]] = Field(default_factory=dict)


class ScanPlanIn(_In):
    profile: Literal["passive", "standard", "comprehensive", "authenticated", "security", "custom"] = "standard"
    budgets: dict[str, Any] = Field(default_factory=dict)
    enable: list[str] = Field(default_factory=list, max_length=50)
    disable: list[str] = Field(default_factory=list, max_length=50)
    adapter_options: dict[str, dict[str, Any]] = Field(default_factory=dict)
    stages: list[str] = Field(default_factory=list, max_length=20)
    import_ids: list[str] = Field(default_factory=list, max_length=50)
    start: bool = False


class ReportIn(_In):
    format: Literal["json", "csv", "html", "sarif", "pdf"]
