"""Users, tokens and project-level role checks. Every interface authorises through here."""

from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from apisec.domain.enums import ROLE_RANK, Role
from apisec.domain.errors import Conflict, NotFound, PermissionDenied, Unauthenticated, ValidationFailed
from apisec.domain.events import utcnow
from apisec.infrastructure import crypto
from apisec.infrastructure.db import models as m

_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[A-Za-z]{2,}$")
_DUMMY_HASH = "scrypt$AAAAAAAAAAAAAAAAAAAAAA==$" + "A" * 43 + "="
_failures: dict[str, list[float]] = {}
MAX_FAILURES, FAILURE_WINDOW = 5, 300.0
MAX_TRACKED = 10_000  # bound on throttle state: unauthenticated callers choose the keys


@dataclass(frozen=True)
class Actor:
    """The authenticated caller. `local-cli` is the operator at the terminal of a single-user install."""

    user_id: uuid.UUID | None
    email: str
    is_superuser: bool = False

    @classmethod
    def local_cli(cls) -> Actor:
        return cls(None, "local-cli", True)


def create_user(s: Session, email: str, password: str, *, superuser: bool = False, display_name: str = "") -> m.User:
    email = email.strip().lower()
    if not _EMAIL.match(email):
        raise ValidationFailed("invalid e-mail address")
    if s.scalar(select(m.User).where(m.User.email == email)):
        raise Conflict("a user with that e-mail already exists")
    user = m.User(email=email, password_hash=crypto.hash_password(password), is_superuser=superuser, display_name=display_name[:200])
    s.add(user)
    s.flush()
    s.add(
        m.AuditEvent(actor="system", action="user.create", resource_type="user", resource_id=str(user.id), detail={"superuser": superuser})
    )
    return user


def _locked(key: str) -> bool:
    now = time.monotonic()
    recent = [t for t in _failures.get(key, []) if now - t < FAILURE_WINDOW]
    if recent:
        _failures[key] = recent
    else:
        _failures.pop(key, None)  # never store state for keys with no recent failures
    return len(recent) >= MAX_FAILURES


def _record_failure(key: str) -> None:
    if key not in _failures and len(_failures) >= MAX_TRACKED:
        now = time.monotonic()
        for k in [k for k, v in _failures.items() if not v or now - v[-1] >= FAILURE_WINDOW]:
            del _failures[k]
        while len(_failures) >= MAX_TRACKED:  # still full: drop the oldest entries
            del _failures[next(iter(_failures))]
    _failures.setdefault(key, []).append(time.monotonic())


def login(s: Session, email: str, password: str, ttl_hours: int = 12, remote_addr: str = "") -> tuple[str, m.User]:
    """Verify credentials and issue a session token. Failures are throttled per account."""
    email = email.strip().lower()
    if _locked(email):
        raise Unauthenticated("too many failed sign-in attempts; try again in a few minutes")
    user = s.scalar(select(m.User).where(m.User.email == email))
    # Always run the KDF so a missing account is not distinguishable by timing.
    ok = crypto.verify_password(password, user.password_hash if user else _DUMMY_HASH)
    if not (user and ok and user.is_active):
        _record_failure(email)
        s.add(m.AuditEvent(actor=email[:320], action="auth.login_failed", remote_addr=remote_addr[:64]))
        s.commit()
        raise Unauthenticated("invalid e-mail or password")
    _failures.pop(email, None)
    token, token_hash = crypto.new_token()
    s.add(m.ApiToken(user_id=user.id, name="session", token_hash=token_hash, expires_at=utcnow() + timedelta(hours=ttl_hours)))
    s.add(m.AuditEvent(actor=user.email, action="auth.login", remote_addr=remote_addr[:64]))
    return token, user


def create_api_token(s: Session, user: m.User, name: str, days: int = 90) -> str:
    token, token_hash = crypto.new_token()
    s.add(m.ApiToken(user_id=user.id, name=name[:200] or "api", token_hash=token_hash, expires_at=utcnow() + timedelta(days=days)))
    s.add(m.AuditEvent(actor=user.email, action="auth.token_create", detail={"name": name[:200]}))
    return token


def authenticate_token(s: Session, token: str) -> Actor:
    if not token or not token.startswith("apisec_") or len(token) > 200:
        raise Unauthenticated("missing or malformed token")
    row = s.scalar(select(m.ApiToken).where(m.ApiToken.token_hash == crypto.hash_token(token)))
    if row is None or row.revoked_at is not None or (row.expires_at and row.expires_at < utcnow()):
        raise Unauthenticated("token is invalid or expired")
    if not row.user.is_active:
        raise Unauthenticated("account is disabled")
    return Actor(row.user.id, row.user.email, row.user.is_superuser)


def change_password(s: Session, user: m.User, current: str, new: str, keep_token: str | None = None) -> int:
    """Self-service change. Every other session and API token of the user is revoked."""
    if not crypto.verify_password(current, user.password_hash):
        s.add(m.AuditEvent(actor=user.email, action="auth.password_change_failed"))
        s.commit()
        raise PermissionDenied("current password is incorrect")
    return set_password(s, user, new, actor=user.email, keep_token=keep_token)


def set_password(s: Session, user: m.User, new: str, *, actor: str, keep_token: str | None = None) -> int:
    """Set a password (self-service or administrator reset) and revoke the user's other credentials."""
    user.password_hash = crypto.hash_password(new)
    keep = crypto.hash_token(keep_token) if keep_token else None
    revoked = 0
    for t in s.scalars(select(m.ApiToken).where(m.ApiToken.user_id == user.id, m.ApiToken.revoked_at.is_(None))):
        if t.token_hash != keep:
            t.revoked_at = utcnow()
            revoked += 1
    s.add(
        m.AuditEvent(
            actor=actor, action="auth.password_set", resource_type="user", resource_id=str(user.id), detail={"tokens_revoked": revoked}
        )
    )
    _failures.pop(user.email, None)
    return revoked


def revoke_token(s: Session, token: str) -> None:
    row = s.scalar(select(m.ApiToken).where(m.ApiToken.token_hash == crypto.hash_token(token)))
    if row is not None:
        row.revoked_at = utcnow()


# ---- project roles -----------------------------------------------------------------------
def project_role(s: Session, actor: Actor, project_id: uuid.UUID) -> Role | None:
    if actor.is_superuser:
        return Role.OWNER
    if actor.user_id is None:
        return None
    value = s.scalar(select(m.Role.role).where(m.Role.project_id == project_id, m.Role.user_id == actor.user_id))
    return Role(value) if value else None


def require(s: Session, actor: Actor, project_id: uuid.UUID, minimum: Role) -> Role:
    """Raise unless the actor holds at least `minimum` on the project.

    A caller with no role gets NotFound, not PermissionDenied: project existence is not disclosed.
    """
    role = project_role(s, actor, project_id)
    if role is None:
        raise NotFound("project not found")
    if ROLE_RANK[role] < ROLE_RANK[minimum]:
        raise PermissionDenied(f"this action needs the {minimum.value} role on the project; you are {role.value}")
    return role


def visible_projects(s: Session, actor: Actor) -> list[m.Project]:
    q = select(m.Project).order_by(m.Project.slug)
    if not actor.is_superuser:
        if actor.user_id is None:
            return []
        q = q.join(m.Role, m.Role.project_id == m.Project.id).where(m.Role.user_id == actor.user_id)
    return list(s.scalars(q))


def set_member(s: Session, actor: Actor, project: m.Project, email: str, role: str) -> m.Role:
    try:
        new_role = Role(role)
    except ValueError as exc:
        raise ValidationFailed(f"unknown role {role!r}") from exc
    my = require(s, actor, project.id, Role.ADMIN)
    if ROLE_RANK[new_role] > ROLE_RANK[my]:
        raise PermissionDenied("you cannot grant a role higher than your own")
    user = s.scalar(select(m.User).where(m.User.email == email.strip().lower()))
    if user is None:
        raise NotFound("no user with that e-mail")
    row = s.scalar(select(m.Role).where(m.Role.project_id == project.id, m.Role.user_id == user.id))
    if row is not None and ROLE_RANK[Role(row.role)] > ROLE_RANK[my]:
        raise PermissionDenied("you cannot change a member who outranks you")
    if row is None:
        row = m.Role(project_id=project.id, user_id=user.id, role=new_role.value)
        s.add(row)
    else:
        if row.role == Role.OWNER.value and new_role is not Role.OWNER and _owner_count(s, project.id) <= 1:
            raise Conflict("a project must keep at least one owner")
        row.role = new_role.value
    s.add(m.AuditEvent(project_id=project.id, actor=actor.email, action="member.set", resource_type="user",
                       resource_id=str(user.id), detail={"role": new_role.value}))  # fmt: skip
    s.flush()
    return row


def remove_member(s: Session, actor: Actor, project: m.Project, user_id: uuid.UUID) -> None:
    my = require(s, actor, project.id, Role.ADMIN)
    row = s.scalar(select(m.Role).where(m.Role.project_id == project.id, m.Role.user_id == user_id))
    if row is None:
        raise NotFound("not a member")
    if ROLE_RANK[Role(row.role)] > ROLE_RANK[my]:
        raise PermissionDenied("you cannot remove a member who outranks you")
    if row.role == Role.OWNER.value and _owner_count(s, project.id) <= 1:
        raise Conflict("a project must keep at least one owner")
    s.delete(row)
    s.add(m.AuditEvent(project_id=project.id, actor=actor.email, action="member.remove", resource_type="user", resource_id=str(user_id)))


def _owner_count(s: Session, project_id: uuid.UUID) -> int:
    return len(s.scalars(select(m.Role.id).where(m.Role.project_id == project_id, m.Role.role == Role.OWNER.value)).all())


def members(s: Session, project: m.Project) -> list[dict[str, str]]:
    rows = s.execute(select(m.Role, m.User).join(m.User, m.User.id == m.Role.user_id).where(m.Role.project_id == project.id)).all()
    return [{"user_id": str(u.id), "email": u.email, "role": r.role} for r, u in rows]


def reset_throttle() -> None:
    _failures.clear()
