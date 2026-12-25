"""Research intelligence: public vulnerability research as attributed reference material."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile
from pydantic import BaseModel, ConfigDict, Field

from apisec.ai import service as ai
from apisec.application.access import Actor
from apisec.config.settings import get_settings
from apisec.domain.errors import ValidationFailed
from apisec.intelligence import semantic
from apisec.intelligence import service as research
from apisec_api.deps import CurrentActor, Db, finish, superuser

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
def sync(key: str, body: SyncIn, s: Db, actor: Super) -> dict[str, Any]:
    """Fetch from one source now. Administrator only; respects the source's rate limits."""
    return finish(research.sync_source(s, key, actor.email, body.limit))


@router.get("/knowledge")
def search(s: Db, actor: CurrentActor, q: Annotated[str, Query(max_length=200)] = "", cwe: str = "", owasp: str = "",
           severity: str = "", technology: str = "", limit: Annotated[int, Query(ge=1, le=200)] = 50,
           offset: Annotated[int, Query(ge=0)] = 0) -> dict[str, Any]:  # fmt: skip
    total, rows = research.search(s, q, cwe=cwe, owasp=owasp, severity=severity, technology=technology, limit=limit, offset=offset)
    return {"total": total, "limit": limit, "offset": offset, "items": [research.knowledge_dict(k) for k in rows]}


@router.get("/overview")
def overview(s: Db, actor: CurrentActor) -> dict[str, Any]:
    return {**research.overview(s), "semantic": semantic.status(s)}


@router.get("/syncs")
def syncs(s: Db, actor: CurrentActor, source: str = "", limit: Annotated[int, Query(ge=1, le=200)] = 50) -> list[dict[str, Any]]:
    return research.sync_runs(s, limit, source)


@router.post("/import", status_code=201)
def import_export(s: Db, actor: Super, file: Annotated[UploadFile, File()], acknowledge_authorization: Annotated[bool, Form()] = False,
                        attribution: Annotated[str, Form(max_length=500)] = "") -> dict[str, Any]:  # fmt: skip
    """Ingest a JSON report export. Parsed as data and never run. Report bodies and code are not kept."""
    limit = get_settings().max_import_bytes
    data = file.file.read(limit + 1)
    if len(data) > limit:
        raise ValidationFailed(f"file is larger than the {limit} byte import limit")
    return research.import_export(s, data, actor.email, acknowledged=acknowledge_authorization, attribution=attribution)


@router.post("/semantic/index")
def semantic_index(s: Db, actor: Super, limit: Annotated[int, Query(ge=1, le=1000)] = 200) -> dict[str, Any]:
    """Compute missing embeddings with the configured provider. Sends advisory text to it."""
    return finish(semantic.index(s, actor.email, limit))


@router.get("/semantic/search")
def semantic_search(s: Db, actor: CurrentActor, q: Annotated[str, Query(min_length=1, max_length=500)],
                          limit: Annotated[int, Query(ge=1, le=50)] = 20) -> dict[str, Any]:  # fmt: skip
    """Closest entries by meaning. The query is sent to the configured embedding provider."""
    rows = finish(semantic.search(s, actor.email, q, limit))
    return {"items": [{**research.knowledge_dict(k), "score": score} for k, score in rows]}


@router.get("/knowledge/{knowledge_id}")
def knowledge(knowledge_id: str, s: Db, actor: CurrentActor) -> dict[str, Any]:
    k = research.get_knowledge(s, knowledge_id)
    return {**research.knowledge_dict(k, full=True), "attribution": research.attribution(s, k),
            "model_written": ai.model_written(s, k)}  # fmt: skip
