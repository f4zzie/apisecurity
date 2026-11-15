from __future__ import annotations

import hashlib

from apisec.domain.enums import FindingStatus
from apisec.domain.errors import Conflict

_S = FindingStatus
ALLOWED_TRANSITIONS: dict[FindingStatus, frozenset[FindingStatus]] = {
    _S.OPEN: frozenset({_S.TRIAGED, _S.ACCEPTED, _S.FALSE_POSITIVE, _S.FIXED, _S.SUPPRESSED}),
    _S.TRIAGED: frozenset({_S.OPEN, _S.ACCEPTED, _S.FALSE_POSITIVE, _S.FIXED, _S.SUPPRESSED}),
    _S.ACCEPTED: frozenset({_S.OPEN, _S.TRIAGED, _S.FIXED}),
    _S.FALSE_POSITIVE: frozenset({_S.OPEN, _S.TRIAGED}),
    _S.FIXED: frozenset({_S.REGRESSED, _S.OPEN}),
    _S.REGRESSED: frozenset({_S.TRIAGED, _S.ACCEPTED, _S.FIXED, _S.FALSE_POSITIVE, _S.SUPPRESSED}),
    _S.SUPPRESSED: frozenset({_S.OPEN, _S.TRIAGED}),
}


def transition(current: FindingStatus, new: FindingStatus) -> FindingStatus:
    if new is current:
        return current
    if new not in ALLOWED_TRANSITIONS[current]:
        raise Conflict(f"finding cannot move from {current.value} to {new.value}")
    return new


def status_on_redetection(current: FindingStatus) -> FindingStatus:
    """A finding seen again by a later scan: fixed findings regress, human verdicts stand."""
    return _S.REGRESSED if current is _S.FIXED else current


def finding_fingerprint(
    project_id: str,
    test_id: str,
    method: str,
    host: str,
    path_template: str,
    parameter: str = "",
    identity_context: str = "",
) -> str:
    """Deterministic identity of a finding across scans. Volatile data must not enter here."""
    material = "\x1f".join(
        [project_id, test_id, method.upper(), host.lower(), path_template, parameter, identity_context]
    )
    return hashlib.sha256(material.encode()).hexdigest()
