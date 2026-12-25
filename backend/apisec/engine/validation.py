"""Endpoint validation: the only thing that can move an endpoint to `validated`.

A response is compared with the host's catch-all behaviour (what it returns for a path that
cannot exist) so that servers answering 200 to everything do not inflate the inventory.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from apisec.domain.enums import SAFE_METHODS, Classification, ValidationState
from apisec.domain.errors import ApisecError, BudgetExceeded, ScanCancelled, ScopeViolation
from apisec.domain.events import utcnow
from apisec.infrastructure.db import models as m
from apisec.infrastructure.net.broker import AuthMaterial, BrokerResponse, HostStopped, RequestBroker

_PLACEHOLDER = re.compile(r"\{([^{}/]+)\}")
_DYNAMIC = re.compile(rb"\d{6,}|[0-9a-f]{16,}|[0-9a-f]{8}-[0-9a-f-]{27}", re.I)


@dataclass(frozen=True)
class Fingerprint:
    status: int
    content_type: str
    length_bucket: int
    body_hash: str

    @classmethod
    def of(cls, resp: BrokerResponse) -> Fingerprint:
        body = _DYNAMIC.sub(b"#", resp.body[:65536])
        return cls(resp.status, resp.content_type, len(body) // 64, hashlib.sha256(body).hexdigest()[:16])

    def similar(self, other: Fingerprint) -> bool:
        if self.status != other.status or self.content_type != other.content_type:
            return False
        return self.body_hash == other.body_hash or (self.length_bucket == other.length_bucket and self.status >= 300)


def concrete_path(ep: m.Endpoint, owned: dict[str, list[str]] | None = None) -> str:
    """A requestable path for an endpoint: the observed example, a fixture id, or a neutral probe value."""
    if ep.example_path:
        return ep.example_path
    fixture = (owned or {}).get(ep.path_template) or []
    types = {p.name: (p.schema_type or "") for p in ep.parameters if p.location == "path"}

    def sub(match: re.Match[str]) -> str:
        if fixture:
            return str(fixture[0])
        name = match.group(1)
        t = types.get(name, "")
        if "uuid" in t or name.lower() in ("uuid", "guid"):
            return "00000000-0000-4000-8000-000000000000"
        return "1" if ("int" in t or "number" in t or name.lower().endswith("id") or name == "id") else "apisec-probe"

    return _PLACEHOLDER.sub(sub, ep.path_template)


def endpoint_url(ep: m.Endpoint, owned: dict[str, list[str]] | None = None, path: str | None = None) -> str:
    default = {"http": 80, "https": 443}.get(ep.scheme)
    host = f"[{ep.host}]" if ":" in ep.host else ep.host
    netloc = host if ep.port == default else f"{host}:{ep.port}"
    return f"{ep.scheme}://{netloc}{path if path is not None else concrete_path(ep, owned)}"


def classify_response(resp: BrokerResponse, catch_all: Fingerprint | None) -> tuple[ValidationState, str]:
    s = resp.status
    if s in (404, 410):
        return ValidationState.NOT_FOUND, f"HTTP {s}"
    if s in (401, 403):
        return ValidationState.AUTH_REQUIRED, f"HTTP {s}"
    if s == 405:
        return ValidationState.METHOD_NOT_ALLOWED, "HTTP 405: path exists, this method is not accepted"
    if s in (502, 503, 504):
        return ValidationState.ERROR, f"HTTP {s} from upstream"
    if catch_all is not None and Fingerprint.of(resp).similar(catch_all):
        return ValidationState.WILDCARD_SUSPECTED, "response is indistinguishable from the host's catch-all response"
    if resp.blocked_redirect:
        return ValidationState.LIVE, f"HTTP {s} redirect to an out-of-scope location (not followed)"
    return ValidationState.LIVE, f"HTTP {s}"


class EndpointValidator:
    def __init__(self, session: Session, broker: RequestBroker, project_id, scan_id,
                 auth: dict[str, AuthMaterial] | None = None, owned: dict[str, dict[str, list[str]]] | None = None) -> None:  # type: ignore[no-untyped-def]  # fmt: skip
        self.s, self.broker, self.project_id, self.scan_id = session, broker, project_id, scan_id
        self.auth = auth or {}
        self.owned = owned or {}
        self._catch_all: dict[str, Fingerprint | None] = {}
        self.counts: dict[str, int] = {}
        self.notes: list[str] = []

    async def _catch_all_for(self, ep: m.Endpoint) -> Fingerprint | None:
        first = ep.path_template.split("/")[1] if ep.path_template.count("/") > 1 else ""
        key = f"{ep.scheme}://{ep.host}:{ep.port}/{first}"
        if key not in self._catch_all:
            prefix = f"/{first}" if first and not first.startswith("{") else ""
            url = endpoint_url(ep, path=f"{prefix}/apisec-{secrets.token_hex(6)}")
            try:
                resp = await self.broker.get(url, purpose="validation:baseline", follow_redirects=False)
                self._catch_all[key] = Fingerprint.of(resp) if resp.status not in (404, 410) else None
            except (BudgetExceeded, ScanCancelled):
                raise
            except ApisecError:
                self._catch_all[key] = None
        return self._catch_all[key]

    async def validate_all(self, revalidate: bool = False) -> dict[str, int]:
        q = select(m.Endpoint).where(m.Endpoint.project_id == self.project_id).order_by(m.Endpoint.host, m.Endpoint.path_template)
        endpoints = list(self.s.scalars(q))
        for ep in endpoints:
            if not revalidate and ep.validation_state != ValidationState.UNVALIDATED.value:
                continue
            try:
                await self.validate(ep)
            except BudgetExceeded:
                self.notes.append("validation stopped: request budget exhausted")
                break
            except HostStopped as exc:
                self.notes.append(str(exc))
                continue
        return self.counts

    async def validate(self, ep: m.Endpoint) -> ValidationState:
        if ep.method not in SAFE_METHODS:
            # Never probe a state-changing operation just to see whether it exists.
            self._set(ep, ValidationState.UNVALIDATED, f"{ep.method} is not probed during validation", None)
            return ValidationState.UNVALIDATED
        owned = next((o for o in self.owned.values() if ep.path_template in o), None)
        url = endpoint_url(ep, owned)
        try:
            catch_all = await self._catch_all_for(ep)
            resp = await self.broker.request(ep.method, url, purpose="validation")
        except ScopeViolation as exc:
            self._set(ep, ValidationState.BLOCKED_BY_SCOPE, exc.details.get("reason", "scope"), None)
            return ValidationState.BLOCKED_BY_SCOPE
        except (BudgetExceeded, ScanCancelled, HostStopped):
            raise
        except ApisecError as exc:
            self._set(ep, ValidationState.ERROR, exc.code, None)
            return ValidationState.ERROR
        state, why = classify_response(resp, catch_all)
        used, answered = None, resp.status
        if state is ValidationState.AUTH_REQUIRED and self.auth:
            ident = next((a for a in self.auth.values() if not getattr(a, "privileged", False)), next(iter(self.auth.values())))
            try:
                authed = await self.broker.request(ep.method, url, auth=ident, purpose="validation:auth")
                if 200 <= authed.status < 300:
                    why = f"{why} without credentials; HTTP {authed.status} as {ident.name}"
                    resp, used = authed, ident.name
            except (BudgetExceeded, ScanCancelled, HostStopped):
                raise
            except ApisecError:
                pass
        self._set(ep, state, why, resp, used, answered)
        return state

    def _set(self, ep: m.Endpoint, state: ValidationState, why: str, resp: BrokerResponse | None,
             identity: str | None = None, answered: int | None = None) -> None:  # fmt: skip
        """`answered` is the status without credentials, the one that can be compared between scans."""
        from apisec.engine.pipeline import rescore_endpoint

        ep.validation_state = state.value
        self.counts[state.value] = self.counts.get(state.value, 0) + 1
        if resp is not None:
            fp = Fingerprint.of(resp)
            ep.response_fingerprints = {
                "status": resp.status, "content_type": resp.content_type, "length": len(resp.body),
                "body_sha256": hashlib.sha256(resp.body).hexdigest(), "normalized_hash": fp.body_hash,
                "checked_at": utcnow().isoformat(), "reason": why, "identity": identity, "elapsed_ms": resp.elapsed_ms,
            }  # fmt: skip
            if resp.content_type:
                ep.response_content_types = sorted({*ep.response_content_types, resp.content_type})
            if state is ValidationState.AUTH_REQUIRED:
                ep.auth_requirements = sorted({*ep.auth_requirements, "observed:required"})
            elif not identity and 200 <= resp.status < 300:  # it was refused once and is not any more: the latest answer counts
                ep.auth_requirements = [a for a in ep.auth_requirements if a != "observed:required"]
            # Every answer is recorded, also "not found": a later scan could not show the change otherwise.
            self.s.add(m.EndpointObservation(
                endpoint_id=ep.id, scan_id=self.scan_id, source="apisec-validator",
                classification=Classification.VALIDATED.value, original_url=resp.url.split("?")[0][:8192],
                status_code=answered or resp.status,
            ))  # fmt: skip
        else:
            ep.response_fingerprints = {**(ep.response_fingerprints or {}), "reason": why, "checked_at": utcnow().isoformat()}
        self.s.flush()
        rescore_endpoint(self.s, ep)
