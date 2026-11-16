"""Process settings from environment variables (prefix APISEC_). Never holds target credentials."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APISEC_", env_file=".env", extra="ignore")

    env: str = "development"
    database_url: str = "sqlite:///./var/apisec.db"
    redis_url: str = ""  # empty -> in-process queue (single-host / CLI mode)
    data_dir: Path = Path("./var")

    # object storage: "fs" or "s3"
    object_store: str = "fs"
    s3_endpoint: str = ""
    s3_access_key: str = ""
    s3_secret_key: str = ""
    s3_bucket: str = "apisec-evidence"
    s3_secure: bool = False

    # Fernet key (urlsafe base64, 32 bytes) used to encrypt stored secrets and evidence.
    secret_key: str = ""
    evidence_encryption: bool = True

    api_host: str = "127.0.0.1"
    api_port: int = 8000
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:5173"])
    session_ttl_hours: int = 12
    bootstrap_admin_email: str = ""
    bootstrap_admin_password: str = ""
    embedded_worker: str = "auto"  # auto (on when no Redis) | on | off
    metrics_token: str = ""  # /metrics is disabled until a token is set
    dashboard_dir: str = ""  # built dashboard (defaults to ./dashboard/dist)

    go_worker_path: str = ""  # explicit path to the apisec-worker Go binary
    tool_path: str = ""  # extra PATH entries for external tools
    tool_local_dir: str = ".tools/bin"  # pinned tools from scripts/install_tools.py; empty disables
    tool_sandbox: str = "auto"  # auto | bwrap | none
    # auto: isolate tool networking when possible; isolated: refuse to run a tool otherwise; host: never isolate
    tool_egress: str = "auto"
    tool_cgroup: str = "auto"  # auto | off - systemd scope with memory/task/CPU limits when available
    log_level: str = "INFO"
    log_json: bool = True
    metrics_enabled: bool = True

    max_import_bytes: int = 20 * 1024 * 1024
    evidence_max_body_bytes: int = 64 * 1024
    evidence_retention_days: int = 90

    # Container deployments: the API has no route out. Research and AI calls go through this
    # allow-listed CONNECT proxy (the `outbound` service), e.g. http://outbound:3128. Empty: direct.
    outbound_proxy: str = ""

    ai_timeout_seconds: float = 60.0
    ai_max_context_chars: int = 60_000  # hard cap on redacted context sent to a model per task

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
