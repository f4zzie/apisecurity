from __future__ import annotations

from typing import Any

SECURITY_TESTING_STATEMENT = "Security testing: NOT IMPLEMENTED / NOT RUN."

SECURITY_TESTING_LIMITATION = (
    "Security testing: NOT IMPLEMENTED / NOT RUN. This scan performed reconnaissance only "
    "(discovery, import, normalisation and liveness validation). No vulnerability checks were "
    "executed, so the absence of findings says nothing about the security of the target."
)


def security_testing_status() -> dict[str, Any]:
    """The single place every interface reads the state of security testing from."""
    return {
        "implemented": False,
        "status": "not_implemented",
        "run": False,
        "statement": SECURITY_TESTING_STATEMENT,
        "detail": SECURITY_TESTING_LIMITATION,
        "contract_version": "1.0",
        "test_cases_available": 0,
    }
