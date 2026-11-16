from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


ROLE_RANK = {Role.VIEWER: 1, Role.ANALYST: 2, Role.ADMIN: 3, Role.OWNER: 4}


class ScopeAction(StrEnum):
    INCLUDE = "include"
    EXCLUDE = "exclude"


class ScopeKind(StrEnum):
    DOMAIN = "domain"
    WILDCARD = "wildcard"
    CIDR = "cidr"
    URL_PREFIX = "url_prefix"


class ScanProfile(StrEnum):
    PASSIVE = "passive"
    STANDARD = "standard"
    COMPREHENSIVE = "comprehensive"
    AUTHENTICATED = "authenticated"
    SECURITY = "security"
    CUSTOM = "custom"


class ScanStatus(StrEnum):
    PLANNED = "planned"
    QUEUED = "queued"
    RUNNING = "running"
    CANCELLING = "cancelling"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    FAILED = "failed"

    @property
    def terminal(self) -> bool:
        return self in (ScanStatus.CANCELLED, ScanStatus.COMPLETED, ScanStatus.FAILED)


class StageStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    SKIPPED = "skipped"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AdapterStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    UNAVAILABLE = "unavailable"
    SKIPPED = "skipped"
    FAILED = "failed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"


class Classification(StrEnum):
    """How an endpoint came to be known. Never a statement about liveness except VALIDATED."""

    OBSERVED = "observed"
    SPEC_DEFINED = "spec_defined"
    HISTORICAL = "historical"
    JAVASCRIPT_REFERENCE = "javascript_reference"
    INFERRED = "inferred"
    GUESSED = "guessed"
    VALIDATED = "validated"


# Strongest claim first. Used to pick the endpoint-level classification from its observations.
CLASSIFICATION_PRECEDENCE = [
    Classification.VALIDATED,
    Classification.OBSERVED,
    Classification.SPEC_DEFINED,
    Classification.JAVASCRIPT_REFERENCE,
    Classification.HISTORICAL,
    Classification.INFERRED,
    Classification.GUESSED,
]


class ValidationState(StrEnum):
    UNVALIDATED = "unvalidated"
    LIVE = "live"
    NOT_FOUND = "not_found"
    AUTH_REQUIRED = "auth_required"
    METHOD_NOT_ALLOWED = "method_not_allowed"
    WILDCARD_SUSPECTED = "wildcard_suspected"
    BLOCKED_BY_SCOPE = "blocked_by_scope"
    ERROR = "error"


class ApiType(StrEnum):
    REST = "rest"
    GRAPHQL = "graphql"
    GRPC = "grpc"
    SOAP = "soap"
    WEBSOCKET = "websocket"
    UNKNOWN = "unknown"


class ParamLocation(StrEnum):
    PATH = "path"
    QUERY = "query"
    HEADER = "header"
    COOKIE = "cookie"
    BODY = "body"


class TestOutcome(StrEnum):
    __test__ = False
    NOT_APPLICABLE = "not_applicable"
    SKIPPED = "skipped"
    INCONCLUSIVE = "inconclusive"
    CANDIDATE = "candidate"
    CONFIRMED = "confirmed"
    PASSED = "passed"
    ERROR = "error"


class RiskLevel(StrEnum):
    """Risk of *running* a test, not of the finding."""

    PASSIVE = "passive"  # analyses data already collected
    SAFE = "safe"  # safe-method requests only
    INTRUSIVE = "intrusive"  # extra load or unusual input, still safe methods
    STATE_CHANGING = "state_changing"  # requires opt-in and fixtures
    DESTRUCTIVE = "destructive"  # never executed


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


SEVERITY_RANK = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFORMATIONAL: 1,
}


class Confidence(StrEnum):
    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingStatus(StrEnum):
    OPEN = "open"
    TRIAGED = "triaged"
    ACCEPTED = "accepted"
    FALSE_POSITIVE = "false_positive"
    FIXED = "fixed"
    REGRESSED = "regressed"
    SUPPRESSED = "suppressed"


class KnowledgeState(StrEnum):
    THEORETICAL = "theoretical"
    REPORTED = "reported"
    LAB_REPRODUCED = "lab_reproduced"
    TARGET_CONFIRMED = "target_confirmed"


class ProposalStatus(StrEnum):
    PENDING_REVIEW = "pending_review"
    APPROVED_FOR_LAB = "approved_for_lab"
    LAB_REPRODUCED = "lab_reproduced"
    REJECTED = "rejected"
    PROMOTED = "promoted"


class OwaspApi(StrEnum):
    API1 = "API1:2023"  # Broken Object Level Authorization
    API2 = "API2:2023"  # Broken Authentication
    API3 = "API3:2023"  # Broken Object Property Level Authorization
    API4 = "API4:2023"  # Unrestricted Resource Consumption
    API5 = "API5:2023"  # Broken Function Level Authorization
    API6 = "API6:2023"  # Unrestricted Access to Sensitive Business Flows
    API7 = "API7:2023"  # Server Side Request Forgery
    API8 = "API8:2023"  # Security Misconfiguration
    API9 = "API9:2023"  # Improper Inventory Management
    API10 = "API10:2023"  # Unsafe Consumption of APIs


OWASP_TITLES = {
    OwaspApi.API1: "Broken Object Level Authorization",
    OwaspApi.API2: "Broken Authentication",
    OwaspApi.API3: "Broken Object Property Level Authorization",
    OwaspApi.API4: "Unrestricted Resource Consumption",
    OwaspApi.API5: "Broken Function Level Authorization",
    OwaspApi.API6: "Unrestricted Access to Sensitive Business Flows",
    OwaspApi.API7: "Server Side Request Forgery",
    OwaspApi.API8: "Security Misconfiguration",
    OwaspApi.API9: "Improper Inventory Management",
    OwaspApi.API10: "Unsafe Consumption of APIs",
}

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH"})
DESTRUCTIVE_METHODS = frozenset({"DELETE"})
