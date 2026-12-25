"""AI providers and tasks. Model output is stored as a suggestion for a person to accept or reject."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, Field

from apisec.ai import analyst
from apisec.ai import service as ai
from apisec.application import services as svc
from apisec.application.access import Actor
from apisec.intelligence import service as research
from apisec_api.deps import Admin, Analyst, CurrentActor, Db, Viewer, finish, superuser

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


class DraftIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str
    base_url: str = Field("", max_length=2048)
    key_env: str = Field("", max_length=100, description="NAME of the environment variable holding the API key")
    config: dict[str, Any] = Field(default_factory=dict)


class OrderIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    order: list[str] = Field(max_length=200)


class QuestionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(min_length=1, max_length=2000)
    conversation_id: str | None = Field(None, max_length=64)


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
    return ai.providers_overview(s)


@router.get("/ai/provider-kinds")
def provider_kinds(actor: Super) -> list[dict[str, Any]]:
    return ai.provider_kinds()


@router.get("/ai/routes")
def task_routes(s: Db, actor: Super) -> dict[str, list[str]]:
    """Per task, the enabled providers in the order they would be tried."""
    return ai.routes(s)


@router.put("/ai/provider-order")
def provider_order(body: OrderIn, s: Db, actor: Super) -> list[dict[str, Any]]:
    ai.set_order(s, actor.email, body.order)
    return ai.providers_overview(s)


@router.put("/ai/providers/{key}")
def set_provider(key: str, body: ProviderIn, s: Db, actor: Super) -> dict[str, Any]:
    return ai.provider_dict(ai.set_provider(s, actor.email, key, **body.model_dump()))


@router.delete("/ai/providers/{key}", status_code=204)
def delete_provider(key: str, s: Db, actor: Super) -> Response:
    ai.delete_provider(s, actor.email, key)
    return Response(status_code=204)


@router.post("/ai/providers/{key}/health")
def provider_health(key: str, s: Db, actor: Super) -> dict[str, Any]:
    return finish(ai.provider_health(s, actor.email, key))


@router.post("/ai/providers/{key}/test")
def provider_test(key: str, s: Db, actor: Super) -> dict[str, Any]:
    """Send one small fixed prompt and check the reply. May cost a few tokens."""
    return finish(ai.provider_test(s, actor.email, key))


@router.get("/ai/providers/{key}/models")
def provider_models(key: str, s: Db, actor: Super) -> list[dict[str, Any]]:
    """The provider's own model list, fetched now with the configured credential."""
    svc.audit(s, actor.email, "ai.provider_models", resource_type="ai_provider", resource_id=key)
    s.commit()
    return finish(ai.provider_models(s, key))


@router.post("/ai/provider-models")
def draft_provider_models(body: DraftIn, s: Db, actor: Super) -> list[dict[str, Any]]:
    """List models for connection details that are not saved yet. Nothing is stored but the audit event."""
    svc.audit(
        s,
        actor.email,
        "ai.provider_draft_models",
        resource_type="ai_provider",
        kind=body.kind,
        base_url=body.base_url,
        key_env=body.key_env,
    )
    s.commit()  # the attempt is on record even if the server at that address fails
    return finish(ai.draft_models(**body.model_dump()))


@router.get("/ai/providers/{key}/checks")
def provider_checks(key: str, s: Db, actor: Super, limit: Limit = 20) -> list[dict[str, Any]]:
    return ai.check_history(s, key, limit)


@router.get("/ai/executions")
def executions(s: Db, actor: Super, provider: str = "", task: str = "", status: str = "", limit: Limit = 50,
               offset: Annotated[int, Query(ge=0)] = 0) -> dict[str, Any]:  # fmt: skip
    total, items = ai.executions(s, provider=provider, task=task, status=status, limit=limit, offset=offset)
    return {"total": total, "items": items}


@router.get("/ai/usage")
def usage(s: Db, actor: Super, limit: Limit = 50) -> dict[str, Any]:
    return ai.usage(s, limit)


@router.post("/research/knowledge/{knowledge_id}/ai-extraction")
def research_extraction(knowledge_id: str, s: Db, actor: Super) -> dict[str, Any]:
    """Ask a model to summarise one advisory. The result is a suggestion until accepted."""
    return finish(ai.extract_research(s, research.get_knowledge(s, knowledge_id), actor.email))


@router.get("/ai/reviews")
def research_reviews(s: Db, actor: Super, limit: Limit = 50) -> list[dict[str, Any]]:
    return [ai.review_dict(s, r) for r in ai.list_reviews(s, None, limit)]


@router.post("/ai/reviews/{review_id}/decision")
def research_decision(review_id: str, body: DecisionIn, s: Db, actor: Super) -> dict[str, Any]:
    return ai.review_dict(s, ai.decide_review(s, ai.get_review(s, review_id, None), actor.email, body.accept))


# ---- project-scoped ----------------------------------------------------------------------
@router.put("/projects/{project_id}/ai/opt-out")
def opt_out(body: OptOutIn, project: Admin, s: Db, actor: CurrentActor) -> dict[str, Any]:
    project.ai_opt_out = body.opt_out
    svc.audit(s, actor.email, "ai.opt_out", project.id, "project", project.id, opt_out=body.opt_out)
    return {"ai_opt_out": project.ai_opt_out}


@router.post("/projects/{project_id}/ai/endpoint-analysis")
def endpoint_analysis(project: Analyst, s: Db, actor: CurrentActor) -> dict[str, Any]:
    """Send endpoint inventory metadata (no values, headers or bodies) to the configured model."""
    return finish(ai.analyze_endpoints(s, project, actor.email))


@router.get("/projects/{project_id}/ai/reviews")
def project_reviews(project: Viewer, s: Db, limit: Limit = 50) -> dict[str, Any]:
    return {"ai_opt_out": project.ai_opt_out, "items": [ai.review_dict(s, r) for r in ai.list_reviews(s, project, limit)]}


@router.post("/projects/{project_id}/ai/reviews/{review_id}/decision")
def project_decision(review_id: str, body: DecisionIn, project: Analyst, s: Db, actor: CurrentActor) -> dict[str, Any]:
    return ai.review_dict(s, ai.decide_review(s, ai.get_review(s, review_id, project), actor.email, body.accept))


@router.get("/projects/{project_id}/ai/status")
def project_ai_status(project: Viewer, s: Db) -> dict[str, Any]:
    """Whether AI tasks can run for this project, without revealing how providers are configured."""
    available = {name: bool(keys) for name, keys in ai.routes(s).items()}
    return {"ai_opt_out": project.ai_opt_out, "tasks": available, "ready": not project.ai_opt_out and available.get("analyst_chat", False)}


@router.get("/projects/{project_id}/ai/usage")
def project_usage(project: Admin, s: Db, limit: Limit = 50) -> dict[str, Any]:
    return ai.usage(s, limit, project.id)


@router.post("/projects/{project_id}/ai/analyst")
def analyst_ask(body: QuestionIn, project: Analyst, s: Db, actor: CurrentActor) -> dict[str, Any]:
    """Answer a question from this project's stored records. Read-only: the model has no tools."""
    return finish(analyst.ask(s, project, actor.email, body.question, body.conversation_id))


@router.get("/projects/{project_id}/ai/conversations")
def conversations(project: Analyst, s: Db, actor: CurrentActor, limit: Limit = 50) -> list[dict[str, Any]]:
    """The caller's own conversations in this project."""
    return analyst.list_conversations(s, project, actor.email, limit)


@router.get("/projects/{project_id}/ai/conversations/{conversation_id}")
def conversation(conversation_id: str, project: Analyst, s: Db, actor: CurrentActor) -> dict[str, Any]:
    return analyst.conversation_dict(s, project, analyst.get_conversation(s, project, actor.email, conversation_id))


@router.delete("/projects/{project_id}/ai/conversations/{conversation_id}", status_code=204)
def delete_conversation(conversation_id: str, project: Analyst, s: Db, actor: CurrentActor) -> Response:
    analyst.delete_conversation(s, project, actor.email, conversation_id)
    return Response(status_code=204)
