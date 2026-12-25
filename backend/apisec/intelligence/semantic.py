"""Optional semantic search over stored research.

Needs a provider whose options name an `embedding_model`. Vectors live in `knowledge_embeddings` as
JSON, so the feature works on SQLite and on a PostgreSQL without extensions (compared in process).
When the pgvector extension is installed the same column is cast and PostgreSQL does the ranking.
"""

from __future__ import annotations

import hashlib
import heapq
import json
import math
import time
import uuid
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from apisec.ai import service as ai
from apisec.ai.providers import Completion, Embeddings
from apisec.ai.providers.base import guarded
from apisec.domain.coerce import clean_text
from apisec.domain.errors import ApisecError, ValidationFailed
from apisec.domain.redaction import Redactor
from apisec.infrastructure.db import models as m
from apisec.intelligence.service import private_ids

BATCH = 32
IN_PROCESS_LIMIT = 20_000  # rows compared in Python without pgvector


def _content(k: m.VulnerabilityKnowledge) -> str:
    return " ".join(x for x in (k.title, k.summary, " ".join(k.cwe_ids), " ".join(k.technologies[:20])) if x)[:4000]


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def embedder(s: Session) -> tuple[m.AIProvider, str] | None:
    """The first enabled provider that names an embedding model."""
    for row in ai.list_providers(s):
        if row.enabled and row.config.get("embedding_model"):
            return row, str(row.config["embedding_model"])
    return None


def _tag(row: m.AIProvider, model: str) -> str:
    """Vectors from different providers are not comparable even when the model name is the same."""
    where = _hash(f"{row.kind} {row.base_url}")[:8]  # nor when one name is pointed at another server
    return f"{row.key}/{model}"[:91] + f"@{where}"


def has_pgvector(s: Session) -> bool:
    if s.bind is None or s.bind.dialect.name != "postgresql":
        return False
    return bool(s.scalar(text("SELECT 1 FROM pg_extension WHERE extname = 'vector'")))


def status(s: Session) -> dict[str, Any]:
    found = embedder(s)
    total = int(s.scalar(select(func.count()).select_from(m.VulnerabilityKnowledge)) or 0)
    withheld = len(private_ids(s)) if found and not ai.is_local(found[0]) else 0
    e = m.KnowledgeEmbedding
    indexed = int(s.scalar(select(func.count()).select_from(e).where(e.model == _tag(*found))) or 0) if found else 0
    return {"available": found is not None, "provider": found[0].key if found else "", "model": found[1] if found else "",
            "entries": total - withheld, "withheld": withheld, "indexed": indexed, "ready": bool(found and indexed),
            "engine": "pgvector" if has_pgvector(s) else "in-process",
            "reason": "" if found else "no enabled AI provider has an embedding model configured"}  # fmt: skip


async def _embed(s: Session, actor: str, row: m.AIProvider, model: str, texts: list[str]) -> Embeddings:
    """The only way text leaves for an embedding provider: redacted here, with the counts on record."""
    redactor = Redactor()
    texts = [redactor.text(t) for t in texts]
    s.commit()  # nothing stays locked while the provider answers
    started = time.monotonic()
    result: Embeddings | None = None
    error = ""
    try:
        result = await guarded(row.key, ai.build_provider(row).embed(texts, model))
        size = len(result.vectors[0])
        if any(len(v) != size or not any(v) for v in result.vectors) or not all(math.isfinite(x) for v in result.vectors for x in v):
            result, error = None, f"{row.key}: embeddings are not comparable"
            raise ValidationFailed(error)
        return result
    except ApisecError as exc:
        error = exc.message
        raise
    finally:
        done = Completion("", model, result.input_tokens, 0) if result else None
        ms = int((time.monotonic() - started) * 1000)
        ai.record_call(s, row, "research_embedding", None, actor, "ok" if result else "error", done, ms, dict(redactor.counts), [], error)
        s.commit()  # whatever the caller does next, the attempt belongs in the history


async def index(s: Session, actor: str, limit: int = 200) -> dict[str, Any]:
    """Embed entries that have no vector yet or whose text changed.

    Redacted text goes to the provider. Private report exports are embedded only by a provider on this network.
    """
    found = embedder(s)
    if found is None:
        raise ValidationFailed("no enabled AI provider has an embedding model configured")
    row, model = found
    tag = _tag(row, model)
    e = m.KnowledgeEmbedding
    have = {r.knowledge_id: r.content_hash for r in s.execute(select(e.knowledge_id, e.content_hash).where(e.model == tag))}
    private = set() if ai.is_local(row) else private_ids(s)
    todo: list[tuple[uuid.UUID, str]] = []
    remaining = 0
    for k in s.scalars(select(m.VulnerabilityKnowledge).order_by(m.VulnerabilityKnowledge.published_at.desc().nulls_last())):
        if k.id in private:
            continue
        content = _content(k)
        if have.get(k.id) == _hash(content):
            continue
        if len(todo) < limit:
            todo.append((k.id, content))
        else:
            remaining += 1
    s.add(m.AuditEvent(actor=actor, action="research.index", resource_type="research", resource_id=tag, detail={"entries": len(todo)}))
    for start in range(0, len(todo), BATCH):
        batch = todo[start : start + BATCH]
        vectors = (await _embed(s, actor, row, model, [c for _, c in batch])).vectors
        # Read again now: someone else may have indexed the same entries while the provider answered.
        stored = {x.knowledge_id: x for x in s.scalars(select(e).where(e.model == tag, e.knowledge_id.in_([kid for kid, _ in batch])))}
        for (kid, content), vector in zip(batch, vectors, strict=True):
            entry = stored.get(kid)
            if entry is None:
                entry = m.KnowledgeEmbedding(knowledge_id=kid, model=tag, dimensions=0)
                s.add(entry)
            entry.vector, entry.dimensions, entry.content_hash = _single(vector), len(vector), _hash(content)
        s.commit()  # keep finished batches and do not hold a write transaction across the next request
    return {"embedded": len(todo), "remaining": remaining, **status(s)}


def _single(vector: list[float]) -> list[float]:
    """Seven digits are all that single precision holds, which is what models return and pgvector compares.
    JSON with Python's seventeen takes more than twice as long to read back."""
    return [float(f"{x:.7g}") for x in vector]


def nearest(s: Session, tag: str, vector: list[float], limit: int) -> list[tuple[uuid.UUID, float]]:
    if has_pgvector(s):
        rows = s.execute(
            text("SELECT knowledge_id, 1 - (CAST(CAST(vector AS text) AS vector) <=> CAST(:q AS vector)) AS score FROM knowledge_embeddings "
                 "WHERE model = :tag AND dimensions = :dims ORDER BY score DESC LIMIT :n"),
            {"q": json.dumps(vector), "tag": tag, "dims": len(vector), "n": limit},
        ).all()  # fmt: skip
        return [(r[0], float(r[1])) for r in rows]
    e = m.KnowledgeEmbedding
    q = select(e.knowledge_id, e.vector).where(e.model == tag, e.dimensions == len(vector)).limit(IN_PROCESS_LIMIT)
    # A few hundred at a time: thousands of long vectors as Python lists would take gigabytes.
    found = s.execute(q.execution_options(yield_per=200))
    length = math.sqrt(math.sumprod(vector, vector))
    scored = ((kid, math.sumprod(v, vector) / ((math.sqrt(math.sumprod(v, v)) * length) or 1.0)) for kid, v in found)
    return heapq.nlargest(limit, scored, key=lambda r: r[1])


async def search(s: Session, actor: str, q: str, limit: int = 20) -> list[tuple[m.VulnerabilityKnowledge, float]]:
    """Entries closest in meaning to the query. The query text is redacted, then sent to the provider."""
    found = embedder(s)
    if found is None:
        raise ValidationFailed("no enabled AI provider has an embedding model configured")
    if not q.strip():
        raise ValidationFailed("enter something to search for")
    row, model = found
    vector = (await _embed(s, actor, row, model, [clean_text(q)])).vectors[0]
    out = []
    for kid, score in nearest(s, _tag(row, model), vector, limit):
        k = s.get(m.VulnerabilityKnowledge, kid)
        if k is not None:
            out.append((k, round(score, 4)))
    return out
