# Roadmap: what is built and what is planned

APIsec today is an **API reconnaissance platform**. It finds, merges, validates and reports API endpoints. It does **not** test them for vulnerabilities yet, and it never reports findings. This page is the single list of what is implemented, what is partly there and what is still a plan, so nobody has to infer it from the code.

Every "Implemented" row is covered by the automated suite that runs in CI (`uv run pytest`, `go test`, the dashboard tests and the container build). Integrations that call third-party tools have their own status in the [verification matrix](integrations/verification-matrix.md).

## Status by area

| Area | Status | Notes |
|---|---|---|
| Project, target and scope model, authorisation statement before any scan | Implemented | A scan cannot be planned without an authorisation statement and an explicit scope |
| Scope enforcement in the request broker and egress proxy | Implemented | Metadata addresses (including AWS/GCP 169.254.169.254 and Azure WireServer 168.63.129.16) are always refused |
| Discovery: crawler, JavaScript analysis, Go probe and crawler | Implemented | |
| Importers: OpenAPI 2.0–3.2, Postman, HAR, Burp XML, Caido, mitmproxy, GraphQL, `.proto` | Implemented | Remote `$ref` resolution is disabled on purpose |
| Third-party discovery tools (katana, httpx, subfinder and others) | Partly | Supervised and network-isolated when installed; see the verification matrix for which ones were actually run |
| Endpoint pipeline with immutable provenance and explainable confidence | Implemented | |
| Liveness validation (live, auth required, not found, method not allowed) | Implemented | Validation is not a vulnerability check |
| Scan orchestration: profiles, budgets, checkpoint and resume, cancellation | Implemented | |
| Reports: HTML, JSON, CSV, SARIF, PDF | Implemented | Every report states that security testing was not run. See [samples](samples/README.md) |
| REST API with sessions, API tokens and project roles | Implemented | Roles are enforced server-side |
| Dashboard | Implemented | Projects, inventory, structure, changes, coverage map, scans, scope, analyst, team and audit, research, AI models, integrations, users |
| Endpoint intelligence: authentication classes, resource map, timeline, scan comparison, specification drift, OWASP reference map | Implemented | Derived from stored records; sends nothing. The OWASP map marks every category as not tested |
| Docker Compose deployment (non-root, read-only, capabilities dropped, images pinned by digest) | Implemented | |
| Research library (GitHub advisories, uploaded exports, attribution, optional search by meaning) | Implemented | Nothing fetched is executed. Search by meaning needs an embedding model; pgvector is optional |
| AI providers: ten kinds, third-party gateways by base URL, ordered fallback, usage and cost | Partly | Tested against mocked HTTP and a local stub; no hosted provider has been verified live |
| AI analyst (read-only, cited answers) and two tasks stored as suggestions | Implemented | Projects can opt out. Citations are checked to exist; the wording is not checked |
| Security-testing contracts, tables and reserved scan stages | Reserved | Versioned shapes exist; nothing executes them ([design](future-security-testing.md)) |
| Security-testing engine, test catalogue, findings triage, evidence viewer | **Not implemented** | |
| BOLA (API1:2023) and BFLA (API5:2023) checks | **Not implemented**; preparation below | |
| Research trends and alerts; AI triage and report drafting | Not implemented | |
| Response streaming, circuit breaker for failing AI providers, spend limits | Not implemented | Failed calls fall back to the next provider each time |
| CI/CD integration (scan from a pipeline, fail on drift), webhooks, read-only MCP server | Not implemented | The CLI and REST API can be scripted today |

## Next milestone: authorisation checks (BOLA and BFLA)

This is the first planned testing feature because the inputs it needs already exist: authentication contexts with `owned_objects`, the validated endpoint inventory and the scope-enforcing broker. It is **not built yet**. The plan below is the acceptance bar for building it.

### What the check needs before it can say anything

1. **At least two synthetic identities** (`auth_contexts`) for the same role, and one with a higher role for BFLA. Secrets are `env:` references or stored encrypted.
2. **Known ownership**: for each path template under test, which object IDs each identity owns (`owned_objects`). Without it the outcome is `not_applicable`, never a guess.
3. **A read-only method** (GET or HEAD) unless the scan explicitly opts in to state-changing requests. Destructive methods stay disabled.

### How an outcome is decided

| Situation | Outcome |
|---|---|
| Identity B gets identity A's object with a success status, and the body matches A's object (not B's, not an error page) | `candidate`, then `confirmed` after a repeat with fresh tokens |
| B is refused (401, 403 or a consistent 404) while A succeeds | `passed` |
| No ownership data, or only one identity configured | `not_applicable` |
| Responses vary between repeats, or A's own request fails | `inconclusive` |
| Lower role reaches a function that the higher role alone should reach (BFLA) | `candidate`, confirmed the same way |

An HTTP status alone never proves a finding. Severity and confidence stay separate fields.

### Ground truth in the bundled lab

`tests/vulnerable-labs/minilab` already pairs each flaw with a correctly protected twin, so the checks can be tested for both false negatives and false positives:

| Endpoint | Lab behaviour | Expected outcome |
|---|---|---|
| `GET /api/v1/users/{user_id}` | Any signed-in user reads any user record | BOLA `confirmed` |
| `GET /api/v1/orders/{order_id}` | Owner (or admin) only; others get 404 | `passed` |
| `GET /api/v1/admin/users` | Any signed-in user | BFLA `confirmed` |
| `GET /api/v1/admin/audit` | Admin only; others get 403 | `passed` |

### Definition of done

- The four lab cases above produce exactly the expected outcomes in an end-to-end test.
- Every request goes through the `RequestBroker`, so scope and budgets apply.
- Evidence is redacted and encrypted by the existing `EvidenceRecorder`.
- `security_testing_status()` changes to say which checks ran, and only then do reports, the API and the dashboard stop saying "NOT IMPLEMENTED". The banner changes with the code, not before it.

## Supply-chain hygiene (done in this repository)

- GitHub Actions pinned to commit SHAs; Docker base images and Compose images pinned by digest.
- CI fails on known advisories: `pip-audit` on the locked Python dependencies, `govulncheck` on the Go worker, `npm audit` on the dashboard. One Pillow advisory with no fixed release is ignored with a written reason in the workflow.
- The first `govulncheck` run found reachable advisories in `golang.org/x/net` v0.62.0 (fixed in v0.64.0) and in the Go 1.26.0 standard library `net/http` (fixed in 1.26.12), reached from the probe client, the contract emitter and `scope.NormalizeHost`. The worker now needs Go 1.26.12 and uses `x/net` v0.65.0; the pinned `golang:1.26-alpine` image is 1.26.12.
- Dependabot proposes weekly updates for Actions, Docker, Compose, uv, Go modules and npm.
- Gitleaks over the full history and Semgrep secrets rules block a merge.
