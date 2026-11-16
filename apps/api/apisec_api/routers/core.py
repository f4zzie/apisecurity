"""Authentication, users, system information."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select

from apisec import CONTRACT_VERSION, __version__
from apisec.application import access
from apisec.application.access import Actor
from apisec.config.profiles import PROFILES
from apisec.config.settings import get_settings
from apisec.infrastructure.db import models as m
from apisec.infrastructure.db.session import must_get
from apisec.infrastructure.object_store import get_store
from apisec.infrastructure.queue import get_queue
from apisec.integrations.forbidden import FORBIDDEN_TOOLS
from apisec.integrations.registry import DEFERRED_ADAPTERS, get_registry
from apisec.testing.status import security_testing_status
from apisec_api.deps import CurrentActor, Db, bearer_token, superuser
from apisec_api.schemas import LoginIn, PasswordIn, PasswordResetIn, TokenIn, UserIn

router = APIRouter()
Super = Annotated[Actor, Depends(superuser)]


@router.get("/health", tags=["system"])
def health(s: Db, response: Response) -> dict[str, Any]:
    """Liveness and dependency health. Unauthenticated; reveals no configuration."""
    checks = {"database": True, "queue": False, "object_store": False}
    try:
        s.execute(select(1))
    except Exception:  # noqa: BLE001 - a health probe reports, never raises
        checks["database"] = False
    checks["queue"] = get_queue().healthy()
    checks["object_store"] = get_store().healthy()
    ok = all(checks.values())
    response.status_code = 200 if ok else 503
    return {"status": "ok" if ok else "degraded", "checks": checks, "version": __version__}


@router.get("/meta", tags=["system"])
def meta(actor: CurrentActor) -> dict[str, Any]:
    """What this installation can and cannot do. The dashboard renders its notices from this."""
    return {
        "version": __version__, "worker_contract_version": CONTRACT_VERSION,
        "mode": "reconnaissance",
        "security_testing": security_testing_status(),
        "profiles": [p.to_dict() for p in PROFILES.values()],
        "report_formats": ["json", "csv", "html", "sarif", "pdf"],
        "import_kinds": ["openapi", "postman", "har", "burp", "caido", "mitmproxy", "graphql", "grpc"],
        "excluded_tools": sorted(FORBIDDEN_TOOLS), "deferred_adapters": list(DEFERRED_ADAPTERS),
        "user": {"email": actor.email, "is_superuser": actor.is_superuser},
    }  # fmt: skip


@router.post("/auth/login", tags=["auth"])
def login(body: LoginIn, s: Db, request: Request) -> dict[str, Any]:
    token, user = access.login(s, body.email, body.password, get_settings().session_ttl_hours,
                               request.client.host if request.client else "")  # fmt: skip
    return {"token": token, "token_type": "bearer", "expires_in_hours": get_settings().session_ttl_hours,
            "user": {"email": user.email, "display_name": user.display_name, "is_superuser": user.is_superuser}}  # fmt: skip


@router.post("/auth/logout", status_code=204, tags=["auth"])
def logout(s: Db, actor: CurrentActor, token: Annotated[str, Depends(bearer_token)]) -> Response:
    access.revoke_token(s, token)
    return Response(status_code=204)


@router.get("/auth/me", tags=["auth"])
def me(s: Db, actor: CurrentActor) -> dict[str, Any]:
    projects = [{"id": str(p.id), "slug": p.slug, "role": (access.project_role(s, actor, p.id) or "").__str__()}
                for p in access.visible_projects(s, actor)]  # fmt: skip
    return {"email": actor.email, "is_superuser": actor.is_superuser, "projects": projects}


@router.post("/auth/password", tags=["auth"])
def change_password(body: PasswordIn, s: Db, actor: CurrentActor, token: Annotated[str, Depends(bearer_token)]) -> dict[str, Any]:
    """Change your own password. All your other sessions and API tokens are revoked; this one stays valid."""
    user = must_get(s, m.User, actor.user_id)
    return {"tokens_revoked": access.change_password(s, user, body.current_password, body.new_password, keep_token=token)}


@router.post("/users/{user_id}/password", tags=["users"])
def reset_password(user_id: str, body: PasswordResetIn, s: Db, actor: Super) -> dict[str, Any]:
    """Administrator reset. Every session and API token of that user is revoked."""
    from apisec_api.deps import parse_uuid

    user = must_get(s, m.User, parse_uuid(user_id, "user"))
    return {"id": str(user.id), "tokens_revoked": access.set_password(s, user, body.new_password, actor=actor.email)}


@router.post("/auth/tokens", status_code=201, tags=["auth"])
def create_token(body: TokenIn, s: Db, actor: CurrentActor) -> dict[str, Any]:
    """Create a long-lived API token (for CI). The value is shown once."""
    user = must_get(s, m.User, actor.user_id)
    return {"token": access.create_api_token(s, user, body.name, body.days), "name": body.name, "days": body.days}


@router.get("/users", tags=["users"])
def list_users(s: Db, actor: Super) -> list[dict[str, Any]]:
    return [{"id": str(u.id), "email": u.email, "display_name": u.display_name, "is_active": u.is_active,
             "is_superuser": u.is_superuser, "created_at": u.created_at} for u in s.scalars(select(m.User).order_by(m.User.email))]  # fmt: skip


@router.post("/users", status_code=201, tags=["users"])
def create_user(body: UserIn, s: Db, actor: Super) -> dict[str, Any]:
    u = access.create_user(s, body.email, body.password, superuser=body.superuser, display_name=body.display_name)
    return {"id": str(u.id), "email": u.email, "is_superuser": u.is_superuser}


@router.post("/users/{user_id}/deactivate", tags=["users"])
def deactivate_user(user_id: str, s: Db, actor: Super) -> dict[str, Any]:
    from apisec.domain.errors import Conflict, NotFound
    from apisec.domain.events import utcnow
    from apisec_api.deps import parse_uuid

    u = s.get(m.User, parse_uuid(user_id, "user"))
    if u is None:
        raise NotFound("user not found")
    if u.id == actor.user_id:
        raise Conflict("you cannot deactivate your own account")
    u.is_active = False
    for t in s.scalars(select(m.ApiToken).where(m.ApiToken.user_id == u.id, m.ApiToken.revoked_at.is_(None))):
        t.revoked_at = utcnow()
    s.add(m.AuditEvent(actor=actor.email, action="user.deactivate", resource_type="user", resource_id=str(u.id)))
    return {"id": str(u.id), "is_active": False}


@router.get("/tools", tags=["tools"])
async def tools(actor: CurrentActor, verify: bool = False) -> dict[str, Any]:
    """Adapter catalogue. `verify=true` also detects what is installed on the worker host."""
    reg = get_registry()
    rows = await reg.verify() if verify else reg.manifests()
    return {"adapters": rows, "excluded_by_policy": sorted(FORBIDDEN_TOOLS), "deferred": list(DEFERRED_ADAPTERS),
            "verified": verify}  # fmt: skip
