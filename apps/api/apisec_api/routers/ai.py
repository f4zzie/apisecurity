"""AI providers and tasks. Model output is stored as a suggestion for a person to accept or reject."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, Field

from apisec.ai import service as ai
from apisec.application import services as svc
from apisec.application.access import Actor
from apisec.intelligence import service as research
from apisec_api.deps import Admin, Analyst, CurrentActor, Db, Viewer, superuser

router = APIRouter(tags=["ai"])
Super = Annotated[Actor, Depends(superuser)]
Limit = Annotated[int, Query(ge=1, le=200)]


class ProviderIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str
    model: str = Field("", max_length=200)
    base_url: str = Field("", max_length=2048)
    key_env: str = Field("", max_length=100, description="NAME of the environment variable holding the API key")
    enabled: bool = True
    priority: int = Field(100, ge=0, le=10000)
    tasks: list[str] = Field(default_factory=list, max_length=20)
    config: dict[str, Any] = Field(default_factory=dict)


class DecisionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    accept: bool


class OptOutIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    opt_out: bool


# ---- installation-wide (administrator) ---------------------------------------------------
@router.get("/ai/tasks")
def tasks(actor: CurrentActor) -> list[dict[str, Any]]:
    return ai.task_catalogue()


@router.get("/ai/providers")
def providers(s: Db, actor: Super) -> list[dict[str, Any]]:
    return [ai.provider_dict(r) for r in ai.list_providers(s)]


@router.put("/ai/providers/{key}")
def set_provider(key: str, body: ProviderIn, s: Db, actor: Super) -> dict[str, Any]:
    return ai.provider_dict(ai.set_provider(s, actor.email, key, **body.model_dump()))


@router.delete("/ai/providers/{key}", status_code=204)
def delete_provider(key: str, s: Db, actor: Super) -> Response:
    ai.delete_provider(s, actor.email, key)
    return Response(status_code=204)


@router.post("/ai/providers/{key}/health")
async def provider_health(key: str, s: Db, actor: Super) -> dict[str, Any]:
    return await ai.provider_health(s, actor.email, key)


@router.get("/ai/usage")
def usage(s: Db, actor: Super, limit: Limit = 50) -> dict[str, Any]:
    return ai.usage(s, limit)


@router.post("/research/knowledge/{knowledge_id}/ai-extraction")
async def research_extraction(knowledge_id: str, s: Db, actor: Super) -> dict[str, Any]:
    """Ask a model to summarise one advisory. The result is a suggestion until accepted."""
    return await ai.extract_research(s, research.get_knowledge(s, knowledge_id), actor.email)


@router.get("/ai/reviews")
def research_reviews(s: Db, actor: Super, limit: Limit = 50) -> list[dict[str, Any]]:
    return [ai.review_dict(r) for r in ai.list_reviews(s, None, limit)]


@router.post("/ai/reviews/{review_id}/decision")
def research_decision(review_id: str, body: DecisionIn, s: Db, actor: Super) -> dict[str, Any]:
    return ai.review_dict(ai.decide_review(s, ai.get_review(s, review_id, None), actor.email, body.accept))


# ---- project-scoped ----------------------------------------------------------------------
@router.put("/projects/{project_id}/ai/opt-out")
def opt_out(body: OptOutIn, project: Admin, s: Db, actor: CurrentActor) -> dict[str, Any]:
    project.ai_opt_out = body.opt_out
    svc.audit(s, actor.email, "ai.opt_out", project.id, "project", project.id, opt_out=body.opt_out)
    return {"ai_opt_out": project.ai_opt_out}


@router.post("/projects/{project_id}/ai/endpoint-analysis")
async def endpoint_analysis(project: Analyst, s: Db, actor: CurrentActor) -> dict[str, Any]:
    """Send endpoint inventory metadata (no values, headers or bodies) to the configured model."""
    return await ai.analyze_endpoints(s, project, actor.email)


@router.get("/projects/{project_id}/ai/reviews")
def project_reviews(project: Viewer, s: Db, limit: Limit = 50) -> dict[str, Any]:
    return {"ai_opt_out": project.ai_opt_out, "items": [ai.review_dict(r) for r in ai.list_reviews(s, project, limit)]}


@router.post("/projects/{project_id}/ai/reviews/{review_id}/decision")
def project_decision(review_id: str, body: DecisionIn, project: Analyst, s: Db, actor: CurrentActor) -> dict[str, Any]:
    return ai.review_dict(ai.decide_review(s, ai.get_review(s, review_id, project), actor.email, body.accept))
