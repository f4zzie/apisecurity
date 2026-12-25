# Architecture

APIsec is a self-hosted **API reconnaissance** platform: it discovers, imports, normalises and
validates API endpoints for systems the operator is authorised to assess.

**Security testing: NOT IMPLEMENTED / NOT RUN.** There is no vulnerability-check engine. Contracts
for one are reserved (see [future-security-testing.md](future-security-testing.md)).

## Components

```
            dashboard (React, static files)
                       |  HTTPS / JSON
  CLI (Typer) ---+     v
                 |  REST API (FastAPI)          gateway (containers only: publishes the port)
                 v     |
          application services  <-- one set of use cases for CLI, API and dashboard
                 |
     +-----------+-----------------------------+
     |           |                             |
  database    job queue                  object store
 (PostgreSQL  (Redis / in-process)   (S3-compatible / filesystem)
  / SQLite)      |
                 v
              worker  -- scan orchestrator -- adapters -- external tools (sandboxed)
                 |            |
                 |            +-- Go worker (probe, crawl, normalise, supervise) over JSONL
                 v
        scope-aware egress: RequestBroker / ScopeProxy / Go dialer  --->  targets
```

| Path | Responsibility | May import |
| --- | --- | --- |
| `backend/apisec/domain` | Pure rules: scope policy, URL normalisation, path templates, confidence, redaction, coverage maths, finding lifecycle functions | standard library only |
| `backend/apisec/application` | Use cases (`services.py`), read-only inventory analysis (`insights.py`) and users/roles (`access.py`) | domain, infrastructure |
| `backend/apisec/engine` | Scan orchestrator, endpoint pipeline, validator, evidence recorder, worker, scheduler | domain, infrastructure, recon |
| `backend/apisec/recon` | Adapter contract, hardened process runner, tool adapters, native adapters, importers | domain, infrastructure |
| `backend/apisec/integrations` | Adapter registry, excluded-tool guard, tool pins, deferred adapters | recon |
| `backend/apisec/infrastructure` | Database, queue, object store, crypto, logging/metrics, network egress | domain |
| `backend/apisec/intelligence` | Research library: source connectors, import, search, search by meaning | domain, infrastructure, ai |
| `backend/apisec/ai` | AI providers, task router, analyst. Reads stored records; never contacts a target | application, domain, infrastructure, intelligence |
| `backend/apisec/reporting` | Report document builder and renderers | application |
| `backend/apisec/testing` | **Contracts only** for a future testing module | pydantic |
| `apps/api`, `apps/cli` | Transports. No business logic. | application |
| `workers/go` | Go worker: scope policy port, probe, crawler, normaliser, process supervisor/relay | — |
| `workers/contracts` | JSON Schemas and shared test vectors for Go⇄Python and for reserved testing data | — |
| `dashboard` | React + TypeScript single-page app over the REST API | — |

Rules that hold throughout: adapters never write endpoints or findings (they yield events); the
dashboard never invokes tools; route handlers and CLI commands call services and nothing else.

## Reconnaissance lifecycle

A scan is planned (`plan_scan`), which resolves and hashes the complete configuration without
sending anything, then run by a worker through ordered stages:

| Stage | What happens |
| --- | --- |
| `scope_validation` | Refuses to continue without include rules or with an out-of-scope target |
| `passive_discovery` | Public datasets (certificate transparency, archives, DNS). Nothing is sent to the target |
| `spec_import`, `proxy_import` | Operator-uploaded documents are parsed (never executed) |
| `active_discovery` | Crawlers and probes, through the broker, the scope proxy or the Go worker |
| `browser_discovery` | Headless browser forced through the scope proxy (optional) |
| `js_analysis` | In-scope JavaScript is downloaded through the broker and analysed offline |
| `normalization` | Endpoints are derived incrementally as events arrive |
| `validation` | Safe-method requests decide `live` / `auth_required` / `not_found` / … |
| `test_planning`, `security_testing`, `triage` | **Reserved. Always `skipped`.** |
| `coverage` | Discovery coverage and limitations are computed and stored |

Stage status is checkpointed on the scan row. A failed scan resumes at the first stage that did
not complete; discovery is idempotent because events are de-duplicated and endpoints upserted.

## Data flow and provenance

1. An adapter yields a `DiscoveryEvent` (source, kind, classification, URL, method, parameters…).
2. `EndpointIngestor.record` stores it once as an immutable `discovery_events` row, with secret
   values in URLs redacted. Out-of-scope and invalid events are kept as events and go no further.
3. `finalize` normalises the URL, infers a path template only where evidence supports it, and
   upserts an `endpoints` row keyed by method + origin + template.
4. Every contributing event adds an `endpoint_observations` row pointing back to the raw event.
   Merging never discards observations; a later scan can fold a literal path into a template and
   the observations move with it.
5. `classification` reports how the endpoint is known (`observed`, `spec_defined`, `historical`,
   `javascript_reference`, `inferred`, `guessed`); it becomes `validated` only after the validator
   receives a response distinguishable from the host's catch-all behaviour. The original origin
   stays in `source_classification`. Confidence is a separate, explained number.

Reconnaissance observations are not findings. The `findings`, `test_cases`, `test_executions` and
`evidence` tables exist for the reserved contracts and are empty.

## Scope enforcement

One `ScopePolicy` (include/exclude rules, explicitly permitted private ranges, default ports)
governs three egress paths:

| Path | Used by | How |
| --- | --- | --- |
| `RequestBroker` | native crawler, validator, JS download, third-party data services | URL check; the resolved address is checked inside `connect`, on the address actually dialled; redirects one hop at a time; budgets, rate limits, size caps, timeouts, `Retry-After`, stop conditions; `DELETE` never, `POST/PUT/PATCH` only with opt-in |
| `ScopeProxy` | external tools, headless browser | Loopback/Unix-socket HTTP proxy; exactly one validated request per connection; resolves and pins the address itself; refuses TLS tunnels to hosts that have a path-level exclusion |
| Go worker | `go-crawler`, `go-probe` | The policy ported to Go and checked in `net.Dialer.Control`; shared vectors keep both implementations identical |

External tools additionally run in an empty network namespace whose only exit is a relay to the
scope proxy (see [threat-model.md](threat-model.md)).

Calls to AI providers are separate: they do not use the broker or a project's scope and have their own
address check (see [research-and-ai.md](research-and-ai.md#controls)).

## Contracts

- `workers/contracts/worker-request.schema.json`, `worker-event.schema.json` — JSONL between the
  Python engine and the Go worker, contract `1.0`. Unknown fields and other major versions are
  rejected on both sides.
- `workers/contracts/scope-vectors.json`, `url-vectors.json` — decisions both languages must agree on.
- `workers/contracts/testing/*.schema.json` — reserved shapes for test cases, executions, findings
  and evidence, generated from `apisec.testing.contracts`.
- Report documents carry `report_schema_version`; scan configurations carry `config_version`.
- REST API is versioned by path (`/api/v1`); its OpenAPI document is committed at `docs/api/openapi.json`.
