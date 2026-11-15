"""Coverage maths. Guessed or unvalidated endpoints are never counted as validated or tested."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from apisec.domain.enums import Classification, TestOutcome, ValidationState


@dataclass
class EndpointFacts:
    id: str
    method: str
    classification: Classification
    validation: ValidationState
    sources: frozenset[str]


@dataclass
class ExecutionFacts:
    endpoint_id: str | None
    test_id: str
    owasp: str
    outcome: TestOutcome
    auth_context: str | None = None


@dataclass
class CoverageInput:
    assets: int = 0
    endpoints: list[EndpointFacts] = field(default_factory=list)
    executions: list[ExecutionFacts] = field(default_factory=list)
    adapter_status: dict[str, str] = field(default_factory=dict)
    configured_auth_contexts: list[str] = field(default_factory=list)
    requests_used: int = 0
    request_budget: int = 0
    limitations: list[str] = field(default_factory=list)


def compute_coverage(inp: CoverageInput) -> dict[str, Any]:
    eps = inp.endpoints
    by_method = Counter(e.method for e in eps)
    by_class = Counter(e.classification.value for e in eps)
    by_validation = Counter(e.validation.value for e in eps)
    contribution: Counter[str] = Counter()
    unique: Counter[str] = Counter()
    for e in eps:
        for s in e.sources:
            contribution[s] += 1
        if len(e.sources) == 1:
            unique[next(iter(e.sources))] += 1
    validated_ids = {e.id for e in eps if e.validation in (ValidationState.LIVE, ValidationState.AUTH_REQUIRED)}
    ran = (TestOutcome.PASSED, TestOutcome.CANDIDATE, TestOutcome.CONFIRMED, TestOutcome.INCONCLUSIVE)
    tested_ids = {x.endpoint_id for x in inp.executions if x.endpoint_id and x.outcome in ran}
    outcomes = Counter(x.outcome.value for x in inp.executions)
    owasp_cov: dict[str, dict[str, int]] = {}
    for x in inp.executions:
        row = owasp_cov.setdefault(x.owasp, {"executed": 0, "not_applicable": 0, "skipped": 0, "findings": 0})
        if x.outcome in ran:
            row["executed"] += 1
        elif x.outcome is TestOutcome.NOT_APPLICABLE:
            row["not_applicable"] += 1
        elif x.outcome is TestOutcome.SKIPPED:
            row["skipped"] += 1
        if x.outcome in (TestOutcome.CANDIDATE, TestOutcome.CONFIRMED):
            row["findings"] += 1
    used_ctx = sorted({x.auth_context for x in inp.executions if x.auth_context and x.outcome in ran})
    failures = {k: v for k, v in inp.adapter_status.items() if v in ("failed", "timeout")}
    unavailable = sorted(k for k, v in inp.adapter_status.items() if v == "unavailable")
    limitations = list(inp.limitations)
    if unavailable:
        limitations.append("Adapters unavailable (tool not installed): " + ", ".join(unavailable))
    if failures:
        limitations.append("Adapters that failed or timed out: " + ", ".join(sorted(failures)))
    unvalidated = len(eps) - len(validated_ids)
    if unvalidated:
        limitations.append(f"{unvalidated} endpoint(s) were never validated against the live target.")
    return {
        "assets_discovered": inp.assets,
        "endpoints_total": len(eps),
        "endpoints_by_method": dict(sorted(by_method.items())),
        "endpoints_by_classification": dict(by_class),
        "endpoints_by_validation_state": dict(by_validation),
        "source_contribution": dict(contribution.most_common()),
        "unique_endpoints_per_source": dict(unique.most_common()),
        "endpoints_validated": len(validated_ids),
        "endpoints_tested": len(tested_ids & {e.id for e in eps}),
        "endpoints_tested_pct_of_validated": (
            round(100 * len(tested_ids & validated_ids) / len(validated_ids), 1) if validated_ids else 0.0
        ),
        "tests": {
            "applicable": sum(outcomes[o.value] for o in ran),
            "passed": outcomes[TestOutcome.PASSED.value],
            "not_applicable": outcomes[TestOutcome.NOT_APPLICABLE.value],
            "skipped": outcomes[TestOutcome.SKIPPED.value],
            "inconclusive": outcomes[TestOutcome.INCONCLUSIVE.value],
            "errors": outcomes[TestOutcome.ERROR.value],
        },
        "findings": {
            "confirmed": outcomes[TestOutcome.CONFIRMED.value],
            "candidates": outcomes[TestOutcome.CANDIDATE.value],
        },
        "auth_contexts": {"configured": sorted(inp.configured_auth_contexts), "exercised": used_ctx},
        "owasp_categories": dict(sorted(owasp_cov.items())),
        "adapter_failures": failures,
        "adapters_unavailable": unavailable,
        "request_budget": {"used": inp.requests_used, "limit": inp.request_budget},
        "limitations": limitations,
    }
