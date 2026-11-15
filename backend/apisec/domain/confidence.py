"""Explainable endpoint confidence. Confidence complements, never replaces, classification."""

from __future__ import annotations

from dataclasses import dataclass

from apisec.domain.enums import CLASSIFICATION_PRECEDENCE, Classification, ValidationState

_BASE = {
    Classification.VALIDATED: 0.95,
    Classification.OBSERVED: 0.85,
    Classification.SPEC_DEFINED: 0.7,
    Classification.JAVASCRIPT_REFERENCE: 0.4,
    Classification.HISTORICAL: 0.3,
    Classification.INFERRED: 0.25,
    Classification.GUESSED: 0.1,
}


@dataclass(frozen=True)
class ConfidenceResult:
    score: float
    factors: list[str]


def strongest(classifications: list[Classification]) -> Classification:
    present = set(classifications)
    for c in CLASSIFICATION_PRECEDENCE:
        if c in present:
            return c
    return Classification.GUESSED


def endpoint_confidence(
    classifications: list[Classification],
    independent_sources: int,
    validation: ValidationState,
) -> ConfidenceResult:
    top = strongest([c for c in classifications if c is not Classification.VALIDATED] or classifications)
    score = _BASE[top]
    factors = [f"strongest evidence: {top.value} (base {score:.2f})"]
    if independent_sources > 1:
        bonus = min(0.05 * (independent_sources - 1), 0.15)
        score += bonus
        factors.append(f"corroborated by {independent_sources} independent sources (+{bonus:.2f})")
    if validation is ValidationState.LIVE:
        score = max(score, 0.95)
        factors.append("validated: target returned a distinguishable response")
    elif validation is ValidationState.AUTH_REQUIRED:
        score = max(score, 0.85)
        factors.append("target demanded authentication for this route")
    elif validation is ValidationState.NOT_FOUND:
        score = min(score, 0.15)
        factors.append("validation returned not-found (capped at 0.15)")
    elif validation is ValidationState.WILDCARD_SUSPECTED:
        score = min(score, 0.3)
        factors.append("response matches the host's catch-all fingerprint (capped at 0.30)")
    else:
        factors.append("not validated against the live target")
    return ConfidenceResult(round(min(score, 1.0), 2), factors)
