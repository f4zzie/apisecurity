# APIsec Overnight Completion Report

**Handoff date:** 2026-11-16  
**Repository:** `https://github.com/f4zzie/apisecurity`  
**Baseline commit:** `769239e`  
**Validation environment:** Linux x86_64, controlled loopback targets and local test services only

> **Security testing: NOT IMPLEMENTED / NOT RUN.** This work completed and verified the
> reconnaissance platform foundation. It did not implement, enable, or run vulnerability testing.

## 1. Executive outcome

**Foundation status: COMPLETED.** The Python backend, FastAPI API, Typer CLI, Go worker, React
dashboard, persistence adapters, queue, object store, report renderers, documentation, and
single-host Compose deployment are integrated and pass their final verification gates.

**Whole-product status: PARTIALLY COMPLETED.** API reconnaissance is operational. Optional live AI
provider calls, all external-tool combinations, multi-host scaling, and production infrastructure
outside the supplied single-host deployment are not fully verified.

**Security-testing status: NOT COMPLETED by design and by explicit constraint.** Reserved contracts,
tables, and skipped stages exist, but there is no executable test catalogue, vulnerability engine,
finding creation path, or triage workflow. Reconnaissance observations are never presented as
findings.

No hard blocker remains for running the documented reconnaissance foundation locally or with the
validated single-host Compose stack.

## 2. Scope, constraints, and repository preservation

The completion work observed these boundaries:

- Existing tracked and untracked work was preserved throughout implementation. No `git reset`,
  `git clean`, history rewrite, or checkout-based discard was performed.
- Publication was authorized only after the implementation and verification work completed; it is
  recorded in a normal follow-up commit rather than by rewriting the baseline.
- OWASP Amass and Nuclei remain excluded from installation, registration, invocation, wrappers,
  substitutions, configuration, and the Go process supervisor. Guard tests pass.
- Only controlled local targets were used for scan execution and deployment smoke tests.
- No active vulnerability or security testing was implemented or run.
- No provider secret was added to the repository or printed in this report.

The pre-publication working tree remained intentionally dirty for maintainer review. Before the
release commit, `git diff --check` passed and ignored local state (`.env`, databases, installed
tools, virtual environments, build outputs) was kept out of version control.

## 3. Architecture and component integration

**Status: COMPLETED.**

- Python owns domain policy, orchestration, application services, persistence, reporting, and
  transport-neutral use cases.
- FastAPI and Typer call the same application services; route handlers and CLI commands do not own
  business logic.
- The Go worker owns probing, crawling, normalization, and supervised process execution through
  versioned JSONL contracts.
- React provides the authenticated dashboard and consumes the same `/api/v1` surface.
- PostgreSQL/SQLite, Redis/in-process queues, and S3-compatible/filesystem stores are supported.
- The generated FastAPI OpenAPI document contains **56 documented paths**.
- Scan planning is side-effect free; execution is staged, checkpointed, resumable, cancellable, and
  provenance-preserving.
- Reserved `test_planning`, `security_testing`, and `triage` stages always report `skipped`.

The architectural boundary is now explicit: this is a self-hosted **API reconnaissance** platform,
not a vulnerability-testing platform.

## 4. Reconnaissance, scope, and endpoint pipeline

**Status: COMPLETED.**

- Project authorization and at least one explicit include rule are required before a scan can be
  planned.
- One `ScopePolicy` governs native requests, the external-tool proxy, browser traffic, and the Go
  dialer. Exclusions override inclusions.
- DNS answers are checked at connect time, redirects are checked one hop at a time, metadata and
  special-purpose ranges are blocked, and private lab ranges require explicit authorization.
- Safe methods are the default; `POST`, `PUT`, and `PATCH` require explicit non-API opt-in and
  `DELETE` is always refused.
- Request budgets, rate limits, response caps, timeouts, retries, stop conditions, and a shared kill
  switch are enforced.
- OpenAPI, Postman, HAR, Burp XML, Caido, mitmproxy, GraphQL, and `.proto` import paths are present.
  Uploaded content is bounded and parsed as untrusted data; scripts and remote references are not
  executed.
- Immutable discovery events retain source provenance. Endpoint merging preserves observations,
  classification, validation state, confidence explanations, and coverage data.
- Planning, cancellation, restart recovery, persistence, and report generation were exercised in a
  real-process end-to-end run.

## 5. REST API, CLI, authentication, and authorization

**Status: COMPLETED.**

- The REST API is versioned at `/api/v1`; its generated reference is current.
- The CLI covers project setup, authorization, scope, targets, imports, scan planning/execution,
  endpoint inspection, reports, research, AI configuration, and administration.
- Dashboard sessions and API tokens are hashed, expiring, and revocable.
- Project roles (`viewer`, `analyst`, `admin`, `owner`) are enforced server-side, including
  cross-project object checks and last-owner protection.
- Login failures are uniform and throttled; production startup requires explicit secrets.
- Error shapes and CLI exit codes are stable and documented.
- Unauthenticated access, role boundaries, project isolation, invalid limits, and missing objects
  are covered by automated and live workflow checks.

## 6. Dashboard

**Status: COMPLETED for reconnaissance workflows.**

Implemented and verified pages cover login, projects, targets/scope preview, scans and live progress,
scan detail, endpoints and provenance, integration health, coverage, limitations, report downloads,
team membership, and user administration.

Final dashboard gates:

- Vitest: **12 passed**.
- ESLint: **passed**.
- TypeScript `tsc --noEmit`: **passed**.
- Vite production build: **passed**; generated JavaScript bundle approximately **307.09 kB**
  (**93.51 kB gzip**).
- The live end-to-end run fetched the built dashboard and confirmed that its reconnaissance-only
  notice is populated from authenticated API metadata.

Research and AI dashboard pages, findings triage, and an evidence viewer are not implemented.

## 7. Persistence, migrations, queue, and object storage

**Status: COMPLETED for the supported local and single-host modes.**

- SQLite and PostgreSQL persistence are implemented.
- Alembic migrations apply successfully on PostgreSQL, and model/migration drift checks pass.
- The PostgreSQL full-text expression index is created explicitly by migration and intentionally
  filtered from Alembic autogeneration so it is not falsely proposed for removal.
- In-process and Redis queues are implemented, including cross-process cancellation and stale-scan
  recovery.
- Filesystem and S3-compatible object stores are implemented; all five report types were written to
  and downloaded from the S3 test service.
- Sensitive stored material uses the configured Fernet key; evidence and report paths apply
  redaction.
- The real-process test restarted API and worker processes and confirmed endpoint inventory, scan
  history, report objects, audit events, and the existing session remained intact.

Multi-host operation is architecturally possible but is **not verified**; run exactly one scheduler,
and account for the per-process login throttle.

## 8. Go worker and cross-language contracts

**Status: COMPLETED.**

- Go probing, crawling, normalization, scope enforcement, process supervision, cancellation, and
  contract handling are integrated.
- Python and Go share scope and URL vectors and reject incompatible contract versions.
- Worker request/event schemas and reserved testing schemas are generated and current.
- `go test ./...`: **passed**.
- `go vet ./...`: **passed**.
- `CGO_ENABLED=0 go build -o bin/apisec-goworker ./cmd/apisec-goworker`: **passed**.

## 9. External integrations and installer

**Status: PARTIALLY COMPLETED, with every exception explicitly identified.**

The generated real-program verification matrix records **27 registered reconnaissance adapters**:

- **25 verified** against controlled targets with real programs and parsed, target-matching events.
- **1 not installed:** `masscan`.
- **1 executed with no events:** `waybackurls`; its invocation completed, but its parser is not
  claimed as verified by that run.
- **6 deferred and unregistered:** `zap`, `schemathesis`, `restler`, `gitleaks`, `semgrep`, and
  `trufflehog`. They cannot be scheduled by a scan.

The installer now:

- detects host OS and architecture;
- selects only registered reconnaissance tools by default and installs supported methods;
- requires `--include-deferred` before deferred tools are considered;
- refuses policy-excluded tools;
- checks release platform compatibility and SHA-256 for downloaded release archives;
- supports `--check` for availability and pin status;
- reports unknown, unavailable, deferred, and version-mismatched tools clearly.

Post-handoff local environment update (2026-11-16): Playwright 1.65.2 and its Chromium runtime were
installed with the browser extra, and a real headless Chromium launch passed. The signed Arch
`masscan` 1.3.2 package was installed user-locally in `.tools/bin`; APIsec's pin/availability check
now recognizes both tools. The generated matrix remains historical until it is regenerated, and
`masscan` is not promoted to `verified` because no target scan was run. It remains a preflight-only
adapter that must be authorized and enabled explicitly.

## 10. Reports, research intelligence, and AI assistance

**Status: COMPLETED for reports; PARTIALLY COMPLETED for optional research/AI.**

- Inventory and coverage reports render as JSON, CSV, HTML, SARIF, and PDF.
- The live run generated and downloaded all five formats from S3. HTML escaping, CSP, CSV formula
  neutralization, attachment headers, and redaction are tested.
- Every report and API status states: **Security testing: NOT IMPLEMENTED / NOT RUN.** Findings and
  SARIF results remain empty.
- GitHub advisory and authorized local-export ingestion are implemented with attribution,
  de-duplication, bounded storage, and search. One live unauthenticated GitHub advisory sync of five
  advisories was previously completed on 2026-11-16.
- Anthropic, OpenAI-compatible, OpenRouter, LM Studio, and Ollama provider transports are wired.
  Metadata-only endpoint analysis and research extraction produce schema-validated suggestions that
  cannot invoke tools or alter scans.
- Provider credentials are environment-variable references only; context is minimized and redacted,
  output is validated, and usage/audit accounting is recorded.

No credentialed live AI provider request was made. Provider transports were tested with mocked HTTP,
including the real Anthropic SDK request path. Research trends, embeddings, alerts, AI chat, report
drafting, and dashboard pages for research/AI remain unimplemented.

## 11. Security controls and residual risk

**Status: COMPLETED for implemented controls; operational residual risks remain.**

Verified controls include deny-by-default scope, connect-time address validation, redirect checks,
metadata blocking, external-tool proxying/sandboxing where the host supports it, argv-only process
execution, hostile-import bounds, response/resource caps, cancellation, secret redaction, report
output neutralization, project RBAC, token handling, fixed scan ceilings, audit events, and explicit
reconnaissance-only labeling.

The Compose APIsec services were inspected with:

- uid/gid `10001:10001`;
- read-only root filesystems;
- all Linux capabilities dropped;
- `no-new-privileges`;
- internal backend network separation and loopback-only gateway publication.

Residual operational requirements:

- Restrict the worker's `egress` network at the host firewall to authorized target ranges.
- The supplied container cannot provide a separate network namespace per external tool; the image
  therefore ships no external tools.
- Put TLS termination in front of loopback for remote access.
- Back up PostgreSQL/object data and preserve `APISEC_SECRET_KEY` separately.
- Pin the SeaweedFS image by digest for production.
- Treat passive-adapter disclosure to third-party archives and certificate services as an explicit
  operator decision.

## 12. Automated test and quality results

**Status: COMPLETED.** Final results after the installer and documentation edits:

| Gate | Result |
| --- | --- |
| Python suite with PostgreSQL, Redis, and S3 variables | **265 passed in 105.22s** |
| Python suite without external backend variables | **257 passed, 8 skipped in 72.53s**; skips are the expected backend-dependent tests |
| Ruff format | **162 files already formatted** |
| Ruff lint | **all checks passed** |
| mypy | **no issues in 110 source files** |
| Generated docs | **up to date** |
| Alembic upgrade/drift check on PostgreSQL | **passed; no new upgrade operations detected** |
| Lock file | **`uv lock --check` passed** |
| Frozen AI dependency sync | **passed; 74 packages checked** |
| Go test/vet/build | **passed** |
| Dashboard test/lint/typecheck/build | **passed** |
| Contract/exclusion focused tests | **26 passed** |
| Installer help/unknown/deferred/platform policy smoke | **passed** |
| Post-handoff Playwright Chromium launch and masscan binary/pin check | **passed** |
| Git whitespace/error check | **passed** |

The full Python suite includes unit, contract, integration, end-to-end, and security tests. The eight
default skips are removed when the documented PostgreSQL, Redis, and S3 test variables are supplied.

## 13. Live end-to-end and deployment validation

**Status: COMPLETED for the documented single-host deployment.**

`scripts/e2e_live.py` passed **21/21 steps** using real API and worker processes with PostgreSQL,
Redis, and S3-compatible storage. It verified:

- migration and service health;
- dashboard serving and authentication;
- authorization/scope refusal before configuration;
- project, target, scope, and OpenAPI import flows;
- queued Redis worker execution against the loopback lab;
- scope and request-budget enforcement;
- endpoint inventory, validation, provenance, and coverage;
- JSON, CSV, HTML, SARIF, and PDF reports in S3;
- cross-process cancellation and error mapping;
- process restart with persistent data and a valid existing session.

Compose validation passed after correcting the duplicate Alembic configuration entry:

- `docker compose config -q`: passed with generated validation secrets.
- Multi-stage image build: passed.
- Final image smoke: application creation exposed 56 OpenAPI paths; image user is `10001` and the
  healthcheck is present.
- PostgreSQL, Redis, object store, migration, API, gateway, worker, scheduler, and outbound proxy
  started successfully and reached their expected healthy/completed states.
- Gateway, health endpoint, built dashboard, bootstrap login, and authenticated metadata smoke:
  passed through `http://127.0.0.1:58000`.
- Container hardening inspection: passed for every APIsec service.

The validation stack was stopped without deleting containers or volumes. No destructive Compose
cleanup was performed.

## 14. Startup and operator handoff

Single-process startup:

```bash
uv sync --extra ai
(cd workers/go && CGO_ENABLED=0 go build -o bin/apisec-goworker ./cmd/apisec-goworker)
(cd dashboard && npm ci && npm run build)

export APISEC_BOOTSTRAP_ADMIN_EMAIL=you@example.com
export APISEC_BOOTSTRAP_ADMIN_PASSWORD='a-long-passphrase'
uv run apisec serve          # dashboard + API on http://127.0.0.1:8000
```

Add `--extra browser` to the `uv sync` command only if the optional Playwright adapter is needed.
Optional registered tools can be installed or checked with:

```bash
python scripts/install_tools.py
python scripts/install_tools.py --check
uv run apisec tools verify
```

Compose startup:

```bash
cp deployments/compose/.env.example deployments/compose/.env
# Replace every placeholder; generate APISEC_SECRET_KEY with: uv run apisec admin gen-key
docker compose -f deployments/compose/docker-compose.yml \
  --env-file deployments/compose/.env up -d --build
```

The Compose gateway binds only to `127.0.0.1:${APISEC_PORT:-8000}`. Configure firewall egress,
TLS, backups, monitoring, and secret management before treating it as a production service.

## 15. Final status, blockers, and next steps

```text
COMPLETED           Reconnaissance platform foundation and cross-component integration
COMPLETED           Python, Go, dashboard, contracts, docs, image, Compose, and live E2E gates
COMPLETED           Scope, authorization, provenance, persistence, reports, and hardening controls
PARTIALLY COMPLETED Optional integration coverage: 25/27 registered adapters verified
PARTIALLY COMPLETED Research and AI: core API/CLI flows implemented; live providers and UI incomplete
NOT COMPLETED       Active vulnerability/security testing (intentionally not implemented or run)
NOT COMPLETED       Multi-host production validation and operator-owned perimeter controls
BLOCKERS            None for documented local/single-host reconnaissance startup
```

Recommended next actions, in order:

1. Protect the default branch and use reviewed pull requests for subsequent changes.
2. Configure host firewall restrictions for the worker network, TLS termination, backups, and
   production secret handling.
3. If `masscan` or `waybackurls` matters to release claims, repeat controlled adapter verification
   against an explicitly authorized local target and regenerate the matrix.
4. Configure a real AI provider only if desired, then run `apisec ai health <key>` and one bounded
   metadata-only task. Until then, keep live-provider support marked unverified.
5. Add research/AI dashboard pages, alerting/embeddings, and multi-host coordination only as separate
   scoped work.
6. Treat any future security-testing engine as a separate authorized milestone with its own safety,
   evidence, false-positive, and controlled-lab verification gates.

This is the honest completion boundary: the requested foundation is runnable and extensively
verified, while deferred and unverified capabilities remain explicitly labeled rather than being
presented as complete.
