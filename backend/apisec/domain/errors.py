from __future__ import annotations

from typing import Any


class ApisecError(Exception):
    """Base structured error. `code` is stable and safe to expose to API/CLI clients."""

    code = "apisec_error"
    http_status = 500

    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(message)
        self.message = message
        self.details = details

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "details": self.details}


class ValidationFailed(ApisecError):
    code = "validation_failed"
    http_status = 422


class NotFound(ApisecError):
    code = "not_found"
    http_status = 404


class Conflict(ApisecError):
    code = "conflict"
    http_status = 409


class PermissionDenied(ApisecError):
    code = "permission_denied"
    http_status = 403


class Unauthenticated(ApisecError):
    code = "unauthenticated"
    http_status = 401


class ScopeViolation(ApisecError):
    """An outbound action was refused by the scope policy."""

    code = "scope_violation"
    http_status = 403


class AuthorizationNotAcknowledged(ApisecError):
    code = "authorization_not_acknowledged"
    http_status = 412


class BudgetExceeded(ApisecError):
    code = "budget_exceeded"
    http_status = 429


class ScanCancelled(ApisecError):
    code = "scan_cancelled"
    http_status = 409


class PolicyViolation(ApisecError):
    """A safety policy (method, forbidden tool, destructive test...) refused the action."""

    code = "policy_violation"
    http_status = 403


class ForbiddenTool(PolicyViolation):
    code = "forbidden_tool"


class UnsafeDocument(ApisecError):
    """An imported document exceeded a bound or used a disabled feature (remote $ref, YAML tags...)."""

    code = "unsafe_document"
    http_status = 422


class AdapterUnavailable(ApisecError):
    code = "adapter_unavailable"
    http_status = 424


class ProviderError(ApisecError):
    code = "ai_provider_error"
    http_status = 502
