# APIsec

[![CI](https://github.com/f4zzie/apisecurity/actions/workflows/ci.yml/badge.svg)](https://github.com/f4zzie/apisecurity/actions/workflows/ci.yml)
![Python 3.13+](https://img.shields.io/badge/Python-3.13%2B-3776ab)
![Go 1.26](https://img.shields.io/badge/Go-1.26-00add8)
![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue)

Self-hosted API reconnaissance platform: it discovers API endpoints from many independent sources,
merges them into one inventory with provenance, validates them, and reports coverage. Python owns
orchestration, policy and persistence; Go owns probing, crawling and process supervision; the two
talk over versioned JSONL contracts. A CLI, a REST API and a React dashboard all drive the same
backend services.

Use it only against systems you are authorised to test. A scan cannot be planned until the project
records an authorisation statement and an explicit scope.

> **Security testing: NOT IMPLEMENTED / NOT RUN.** APIsec currently performs reconnaissance only.
> It does not test for vulnerabilities and never produces findings. Every scan, report and API
> response says so, and each scan records it as a limitation. The contracts for test cases, test
> executions, findings and evidence are reserved and versioned
> ([docs/future-security-testing.md](docs/future-security-testing.md)) but nothing executes them.

## Architecture

```mermaid
flowchart LR
    subgraph Clients
        CLI[Typer CLI]
        UI[React dashboard]
        REST[REST API /api/v1]
    end
    subgraph Core["Python core (backend/apisec)"]
        SVC[Application services<br/>projects, scope, scans, reports]
        ORCH[Scan orchestrator<br/>profiles, checkpoints, cancel]
        PIPE[Endpoint pipeline<br/>normalise, merge, provenance]
        POL[ScopePolicy<br/>deny by default]
    end
    subgraph Egress["Every path to a target applies the same policy"]
        BROKER[RequestBroker<br/>native crawler, validation]
        PROXY[ScopeProxy<br/>external tools, browser]
        GO[Go worker<br/>probe, crawl, supervise]
    end
    DB[(SQLite / PostgreSQL)]
    Q[(In-process / Redis queue)]
    S3[(Filesystem / S3 objects)]

    CLI --> SVC
    UI --> REST --> SVC
    SVC --> ORCH --> PIPE
    ORCH --> BROKER & PROXY & GO
    BROKER & PROXY & GO -.check.-> POL
    PIPE --> DB
    ORCH --> Q
    SVC --> S3
```

### How one request is checked

```mermaid
sequenceDiagram
    participant A as Adapter (crawler, tool, worker)
    participant P as ScopePolicy
    participant D as DNS
    participant S as Socket connect
    A->>P: URL in scope? (host, port, path, method)
    P-->>A: allow / refuse with reason
    A->>D: resolve host
    D-->>S: addresses
    S->>P: is this exact address allowed?
    Note over S,P: checked inside connect, so a second DNS answer<br/>(rebinding) is validated again
    P-->>S: refuse private, metadata, WireServer, or excluded ranges
    S-->>A: connected, or refused and recorded
    A->>P: redirect? check the next hop the same way
```

## Dashboard

![APIsec dashboard showing endpoint discovery, validation coverage and recent scans](docs/images/dashboard-overview.png)

*A scan of the repository's own test lab. The dashboard always distinguishes reconnaissance coverage from security
testing.*

## Quick start

Requirements: Python 3.13+, [uv](https://docs.astral.sh/uv/), Go 1.26.12+, and Node.js 24+.
Docker is optional and is only needed for the Compose deployment.

```bash
git clone https://github.com/f4zzie/apisecurity.git
cd apisecurity
```

Single process (SQLite, embedded worker, files under `./var`):

```bash
uv sync --extra ai
(cd workers/go && CGO_ENABLED=0 go build -o bin/apisec-goworker ./cmd/apisec-goworker)
(cd dashboard && npm ci && npm run build)

export APISEC_BOOTSTRAP_ADMIN_EMAIL=you@example.com
export APISEC_BOOTSTRAP_ADMIN_PASSWORD='a-long-passphrase'     # 12+ characters, used once
uv run apisec serve                                             # dashboard + API on http://127.0.0.1:8000
```

The bootstrap account is created only when the user table is empty. On later starts, sign in with
the existing account or use `apisec admin create-user` / `apisec admin reset-password`. Local state,
secrets, installed tools and build outputs are ignored by Git.

Docker Compose (PostgreSQL, Redis, S3-compatible storage, API, gateway, worker, scheduler):

```bash
cp deployments/compose/.env.example deployments/compose/.env
uv run apisec admin gen-key        # paste into APISEC_SECRET_KEY; fill in the other values
docker compose -f deployments/compose/docker-compose.yml --env-file deployments/compose/.env up -d --build
```

The same workflow from the CLI:

```bash
uv run apisec project create "Shop API" --slug shop
uv run apisec project authorize shop --statement "Signed test agreement, ref 2026-11, valid to 2026-12-31" --by you@example.com
uv run apisec scope add shop api.example.com          # explicit include; 80/443 unless --port
uv run apisec scope add shop https://api.example.com/v1/payments --kind url_prefix --exclude
uv run apisec target add shop https://api.example.com/
uv run apisec scope preview shop                      # what would be contacted; sends nothing
uv run apisec scan plan shop --profile standard --import openapi=spec.yaml@https://api.example.com
uv run apisec scan run <scan-id>
uv run apisec endpoint list shop --validation live
uv run apisec report export <scan-id> --format html
```

Optional external tools: `python scripts/install_tools.py` selects only the registered
reconnaissance set from `configs/tools.lock.json` by default and installs the supported methods into
`./.tools` without elevated privileges; system/manual methods are reported. Deferred testing
tools require an explicit `--include-deferred`; `python scripts/install_tools.py --check` and
`uv run apisec tools verify` show availability and version-pin status. ProjectDiscovery httpx is
installed and looked up as `httpx-toolkit`,
the name distributions package it under (`pd-httpx` and an identity-checked `httpx` are accepted as
fallbacks). Add `--extra browser` to `uv sync` when the optional Playwright adapter is wanted.

Add `--json` before a subcommand for machine-readable output. CLI exit codes: `0` ok, `2`
validation, `3` not found, `4` scope/authorisation/policy refusal, `5` failed, `6` cancelled.

## Documentation

| | |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | components, scan lifecycle, provenance, contracts |
| [docs/threat-model.md](docs/threat-model.md) | threats, controls, residual risks |
| [docs/deployment.md](docs/deployment.md) | both deployment modes, configuration, migrations, what was verified |
| [docs/operator-guide.md](docs/operator-guide.md) | workflow, profiles, reading and analysing the inventory, reports, roles |
| [docs/developer-guide.md](docs/developer-guide.md) | setup, tests, adding adapters, schema and contract changes |
| [docs/integrations/verification-matrix.md](docs/integrations/verification-matrix.md) | every adapter with its real verification status |
| [docs/research-and-ai.md](docs/research-and-ai.md) | research library, AI providers and the analyst: setup, controls, limits |
| [docs/roadmap.md](docs/roadmap.md) | what is implemented, partly there and planned, including the BOLA/BFLA plan |
| [docs/samples/](docs/samples/README.md) | real reports from a scan of the bundled lab (HTML, JSON, CSV, SARIF) |
| [docs/future-security-testing.md](docs/future-security-testing.md) | how testing can be added later without changing inventory contracts |
| [docs/api/reference.md](docs/api/reference.md), [docs/cli-reference.md](docs/cli-reference.md) | generated from the code |

## How scope is enforced

There are three ways traffic can reach a target, and each applies the same `ScopePolicy`:

| Path | Used by | Enforcement |
| --- | --- | --- |
| `RequestBroker` | native crawler, validation, JS download | URL check, then the address is checked inside the socket connect, so a DNS answer cannot change between check and use. Redirects are followed one hop at a time with a scope check per hop. |
| `ScopeProxy` | external tools, headless browser | Loopback HTTP proxy; one validated request per connection; resolves and pins the address itself. |
| Go worker | `go-crawler`, `go-probe` | Same policy ported to Go; address checked in `net.Dialer.Control`. |

Loopback, private, link-local, CGNAT, multicast, reserved and cloud-metadata addresses (including
Azure WireServer, `168.63.129.16`) are refused by default. Private lab ranges need `scope allow-private`; metadata addresses are never reachable.
Exclusions override inclusions. `POST/PUT/PATCH` need explicit opt-in, `DELETE` is always refused.
Budgets, rate limits, response-size caps, timeouts, `Retry-After` and stop conditions are enforced
centrally, and one kill switch cancels the broker, the proxy and child processes.

Where the host supports it (bubblewrap with user namespaces), external tools run in their own
network namespace whose only route is the scope proxy, inside a systemd scope with memory, task and
CPU limits. Where it does not, the scan records "ran without network isolation" as a limitation.

Known limits:

- A TLS tunnel hides paths from the proxy. If the scope has a path-level exclusion on a host, the
  proxy refuses tunnels to that host, so external tools cannot scan it over HTTPS at all.
- Tools with no proxy support (Kiterunner, grpcurl, port scanners) can only have their inputs
  validated. They stay off unless `adapters.allow_preflight_only` is set.
- External tools are counted per connection, so their share of the request budget is approximate.
- Inside the provided containers there is no per-tool network namespace; the worker container's
  egress must be restricted at the host firewall (see the threat model).

## Excluded tools

OWASP Amass and Nuclei are not installed, invoked, wrapped or substituted. The adapter base class,
the registry, the process runner, the config validator, the tool installer and the Go supervisor
each refuse them, and a test scans the repository and dependency manifests for their names.

## Status

Implemented and covered by automated tests:

- Domain rules: scope policy, URL normalisation, path-template inference, explainable confidence,
  redaction, coverage maths.
- Scope-aware request broker, egress proxy, Go worker (probe, crawl, normalise, exec supervisor),
  network-isolated and resource-limited tool execution.
- Persistence on SQLite and PostgreSQL with Alembic migrations; queue in memory and on Redis;
  object store on the filesystem and S3; secret and evidence encryption.
- Reconnaissance adapters and importers (OpenAPI 2.0/3.0/3.1/3.2, Postman, HAR, Burp XML, Caido,
  mitmproxy, GraphQL, `.proto`), endpoint pipeline with immutable provenance, scan orchestrator with
  profiles, checkpoint/resume, cancellation and coverage.
- REST API (`/api/v1`) with sessions, API tokens and project-level roles (viewer, analyst, admin,
  owner) enforced server-side.
- Reports for inventory and coverage in HTML, JSON, CSV, SARIF and PDF.
- Endpoint intelligence from stored records: authentication classes, resource map, scan timeline and
  comparison, drift against an imported OpenAPI document, and an OWASP API Top 10 reference map that
  marks every category as not tested.
- Dashboard for all of the above and below: projects, scope with preview, scans with live progress,
  inventory with provenance, reports, research, AI models, analyst, integrations, team, audit and users.
- Docker Compose stack with non-root, read-only, capability-dropped containers, and every base
  image pinned by digest.
- CI that fails on known dependency advisories (pip-audit, govulncheck, npm audit), on secrets
  (Gitleaks, Semgrep) and on lint, type or test failures.
- Research library (GitHub advisories, uploaded exports) with attribution and optional search by
  meaning, in process or with pgvector.
- AI assistance, off until you add a provider: ten provider kinds including any OpenAI- or
  Anthropic-compatible service by base URL, ordered fallback, usage and cost; a read-only analyst whose
  facts must cite stored records (that a record exists is checked, the wording is not); two tasks whose
  output is stored as a suggestion. No hosted provider has been verified against its live service, only
  against mocked HTTP and a local stub.

Not implemented:

- The security-testing engine, the test catalogue, findings triage and the evidence viewer.
- Research trend analysis and alerts; AI triage and report drafting; streamed model responses and a
  circuit breaker for failing providers.
- CI/CD integration, webhooks and a read-only MCP server.

External integrations each have an explicit status in the
[verification matrix](docs/integrations/verification-matrix.md), produced by running the real
programs. Adapters listed there as `not_installed`, `executed_no_events`, `failed` or `timeout` are
**not verified**; do not assume their flags or parsers are correct.

## Tests

```bash
uv run pytest                                   # unit, contract, integration, e2e, security
(cd workers/go && go vet ./... && go test ./...)
(cd dashboard && npm run typecheck && npm run lint && npm test && npm run build)
uv run ruff check backend apps scripts tests && uv run mypy backend/apisec apps/api/apisec_api apps/cli/apisec_cli
uv run python scripts/generate_docs.py --check
```

PostgreSQL, Redis and S3 tests are skipped unless `APISEC_TEST_DATABASE_URL`,
`APISEC_TEST_REDIS_URL` and `APISEC_TEST_S3_ENDPOINT` are set; see the developer guide. The suite
starts `tests/vulnerable-labs/minilab`, a deliberately flawed API bound to loopback, and runs real
scans against it.

## License

[Apache License 2.0](LICENSE).
