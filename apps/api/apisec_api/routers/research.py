"""Research intelligence: public vulnerability research as attributed reference material."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field

from apisec.application.access import Actor
from apisec.intelligence import service as research
from apisec_api.deps import CurrentActor, Db, superuser

router = APIRouter(prefix="/research", tags=["research"])
Super = Annotated[Actor, Depends(superuser)]


class SourceIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    acknowledge_authorization: bool = False
    config: dict[str, Any] | None = None


class SyncIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    limit: int = Field(50, ge=1, le=100)


@router.get("/sources")
def sources(s: Db, actor: CurrentActor) -> dict[str, Any]:
    return {"sources": [research.source_dict(r) for r in research.ensure_sources(s)],
            "not_implemented": research.NOT_IMPLEMENTED_SOURCES, "recent_syncs": research.sync_runs(s)}  # fmt: skip


@router.put("/sources/{key}")
def configure(key: str, body: SourceIn, s: Db, actor: Super) -> dict[str, Any]:
    row = research.configure_source(
        s, key, actor.email, enabled=body.enabled, acknowledge=body.acknowledge_authorization, config=body.config
    )
    return research.source_dict(row)


@router.post("/sources/{key}/sync")
async def sync(key: str, body: SyncIn, s: Db, actor: Super) -> dict[str, Any]:
    """Fetch from one source now. Administrator only; respects the source's rate limits."""
    return await research.sync_source(s, key, actor.email, body.limit)


@router.get("/knowledge")
def search(s: Db, actor: CurrentActor, q: Annotated[str, Query(max_length=200)] = "", cwe: str = "", owasp: str = "",
           severity: str = "", technology: str = "", limit: Annotated[int, Query(ge=1, le=200)] = 50,
           offset: Annotated[int, Query(ge=0)] = 0) -> dict[str, Any]:  # fmt: skip
    total, rows = research.search(s, q, cwe=cwe, owasp=owasp, severity=severity, technology=technology, limit=limit, offset=offset)
    return {"total": total, "limit": limit, "offset": offset, "items": [research.knowledge_dict(k) for k in rows]}


@router.get("/knowledge/{knowledge_id}")
def knowledge(knowledge_id: str, s: Db, actor: CurrentActor) -> dict[str, Any]:
    return research.knowledge_dict(research.get_knowledge(s, knowledge_id), full=True)
