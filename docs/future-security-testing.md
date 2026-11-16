# Future security-testing architecture

**Status: not implemented.** This document describes how a testing module can be added later
without changing the endpoint inventory or the scan orchestration contracts. Nothing described
here executes today.

## What exists now

- `backend/apisec/testing/contracts.py` — versioned data shapes (contract `1.0`):
  `TestCaseSpec`, `TestExecutionRecord`, `FindingRecord`, `EvidenceRecord`.
- `workers/contracts/testing/*.schema.json` — the same shapes as JSON Schema.
- Database tables `test_cases`, `test_executions`, `findings`, `evidence`, created by the initial
  migration and empty.
- Pure domain functions for the finding lifecycle and fingerprint (`domain/findings.py`).
- Scan stages `test_planning`, `security_testing`, `triage`, which always report `skipped`.
- `GET /projects/{id}/findings`, which always returns an empty list and the status object.
- `apisec.testing.status.security_testing_status()`, the one place every interface reads from.

A test asserts that the `testing` package contains only contracts and status
(`tests/contract/test_testing_contracts.py`).

## Integration points for a future module

| Need | Existing seam |
| --- | --- |
| Which endpoints to consider | Read `endpoints` (validated ones) through the application layer |
| Sending traffic | `RequestBroker` only. Scope, budgets, method policy and cancellation come with it |
| Identities | `AuthContext` rows resolved to in-memory `AuthMaterial`; ownership fixtures in `owned_objects` |
| Recording a run | One `test_executions` row per (scan, endpoint, test case) with an outcome |
| Recording evidence | `EvidenceRecorder` (redact, bound, encrypt, store) |
| Raising a finding | A `findings` row keyed by the deterministic fingerprint; lifecycle via `domain/findings.py` |
| Scheduling | The reserved stages in `STAGE_ORDER`; resumability is by skipping recorded executions |
| Surfacing | Flip `security_testing_status()`; reports, API and dashboard already branch on it |

## Rules a future module must keep

- Outcomes distinguish `not_applicable`, `skipped`, `inconclusive`, `candidate`, `confirmed`,
  `passed` and `error`. An HTTP status alone is never proof.
- Severity and confidence are separate fields.
- Authorisation-related checks need known object ownership and controlled synthetic identities;
  without them the outcome is `not_applicable` or `inconclusive`.
- State-changing behaviour stays opt-in per scan and cannot be enabled through the API; destructive
  behaviour stays disabled.
- Reconnaissance observations never become findings by themselves.
- Anything proposed by a model or imported from research is a suggestion until a person has
  reviewed it and reproduced it in a lab.
- Third-party testing tools (the unregistered `zap`, `schemathesis`, `restler` adapters) may
  supply candidates with their provenance; they do not own the data model or the lifecycle.

## What has to change when it arrives

1. Register test cases (populate `test_cases` from `TestCaseSpec` documents).
2. Implement the three reserved stages in the orchestrator.
3. Change `security_testing_status()` and the per-scan limitation to reflect what actually ran.
4. Add the findings views to the dashboard and the findings section to reports (SARIF `results`).
5. Re-register the deferred adapters, if wanted, behind explicit enabling.
