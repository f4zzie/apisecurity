"""Request-scoped dependencies: database session, authenticated actor, project access."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Coroutine, Iterator
from typing import Annotated, Any

from fastapi import Depends, Header, Request
from sqlalchemy.orm import Session

from apisec.application import access
from apisec.application import services as svc
from apisec.application.access import Actor
from apisec.domain.enums import Role
from apisec.domain.errors import NotFound, Unauthenticated
from apisec.infrastructure.db import models as m
from apisec.infrastructure.db.session import session_scope


def get_session() -> Iterator[Session]:
    """One transaction per request: committed on success, rolled back on any error."""
    with session_scope() as session:
        yield session


def finish[T](work: Coroutine[Any, Any, T]) -> T:
    """Run a coroutine to its end inside a synchronous route.

    Work that mixes database access with waiting for a slow service runs in such a route, on a worker
    thread. On the server's event loop, one session waiting for a lock would stop every other request,
    including the one that holds the lock.
    """
    return asyncio.run(work)


Db = Annotated[Session, Depends(get_session)]


def bearer_token(authorization: Annotated[str | None, Header()] = None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise Unauthenticated("send an Authorization: Bearer token")
    return authorization[7:].strip()


def current_actor(request: Request, s: Db, token: Annotated[str, Depends(bearer_token)]) -> Actor:
    actor = access.authenticate_token(s, token)
    request.state.actor = actor.email
    return actor


CurrentActor = Annotated[Actor, Depends(current_actor)]


def superuser(actor: CurrentActor) -> Actor:
    from apisec.domain.errors import PermissionDenied

    if not actor.is_superuser:
        raise PermissionDenied("administrator account required")
    return actor


class ProjectAccess:
    """Resolve the project named in the path and require a minimum role on it.

    The project comes from the URL and the caller's role from the database; nothing the client
    sends in a body can change which project a request acts on.
    """

    def __init__(self, minimum: Role) -> None:
        self.minimum = minimum

    def __call__(self, project_id: str, s: Db, actor: CurrentActor) -> m.Project:
        try:
            project = svc.get_project(s, project_id)
        except NotFound:
            raise NotFound("project not found") from None
        access.require(s, actor, project.id, self.minimum)
        return project


Viewer = Annotated[m.Project, Depends(ProjectAccess(Role.VIEWER))]
Analyst = Annotated[m.Project, Depends(ProjectAccess(Role.ANALYST))]
Admin = Annotated[m.Project, Depends(ProjectAccess(Role.ADMIN))]
Owner = Annotated[m.Project, Depends(ProjectAccess(Role.OWNER))]


def scan_in_project(s: Session, project: m.Project, scan_id: str) -> m.Scan:
    scan = svc.get_scan(s, scan_id)
    if scan.project_id != project.id:
        raise NotFound("scan not found")
    return scan


def parse_uuid(value: str, what: str = "resource") -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError:
        raise NotFound(f"{what} not found") from None
