# Developer guide

## Setup

```bash
uv sync                                                   # Python env from uv.lock
(cd workers/go && go build -o bin/apisec-goworker ./cmd/apisec-goworker)
(cd dashboard && npm ci)
python scripts/install_tools.py                           # optional: pinned external tools into ./.tools
```

Run the pieces:

```bash
uv run apisec serve                 # API + built dashboard on :8000 (embedded worker)
(cd dashboard && npm run dev)       # dashboard dev server on :5173, proxies /api to :8000
```

## Tests and checks

```bash
uv run pytest                                   # unit, contract, integration, e2e, security
(cd workers/go && go vet ./... && go test ./...)
(cd dashboard && npm run typecheck && npm run lint && npm test && npm run build)
uv run ruff check backend apps
uv run python scripts/generate_docs.py --check  # generated references are current
```

Back-end integration tests are skipped unless the services are reachable:

```bash
docker run -d --rm --name apisec-test-pg -e POSTGRES_USER=apisec -e POSTGRES_PASSWORD=apisec -e POSTGRES_DB=apisec -p 127.0.0.1:55432:5432 postgres:17-alpine
docker run -d --rm --name apisec-test-redis -p 127.0.0.1:56379:6379 redis:7-alpine
# S3: any S3-compatible endpoint with access key "apisec" / secret "apisec-secret-key" on 127.0.0.1:59000

export APISEC_TEST_DATABASE_URL=postgresql://apisec:apisec@127.0.0.1:55432/apisec
export APISEC_TEST_REDIS_URL=redis://127.0.0.1:56379/0
export APISEC_TEST_S3_ENDPOINT=127.0.0.1:59000
uv run pytest                                   # now nothing is skipped
uv run python scripts/e2e_live.py               # real API + worker processes; DROPS that database's schema
uv run python scripts/verify_integrations.py    # runs every adapter for real; rewrites the matrix
```

The suite starts `tests/vulnerable-labs/minilab`, a deliberately flawed API bound to loopback.
It exists so discovery, validation and scope enforcement can be tested against something that
misbehaves (out-of-scope redirects, catch-all routes, oversized and compressed responses).

Tests are hermetic with respect to optional tools: the `db` fixture clears `APISEC_TOOL_LOCAL_DIR`
so locally installed tools do not change results. `ffuf` is used when it is on `PATH`.

## Adding an adapter

1. Subclass `ExternalToolAdapter` (or `NativeAdapter`) in `backend/apisec/recon`.
2. Declare `Capabilities`: stage, who receives traffic (`none`, `third_party`, `target`), and how
   scope is enforced (`broker`, `proxy`, `proxy_env`, `preflight`). Be accurate: this decides
   whether the tool is network-isolated and whether it needs explicit enabling.
3. `invocations()` returns argv lists. Pass target-derived values through `safe_arg`. Take the
   proxy from `ctx.proxy_url`, rates from `ctx.limits`.
4. `parse_line()` / `collect()` yield `DiscoveryEvent`s. Never write to the database.
5. Add the pin to `configs/tools.lock.json` and register the class in `integrations/registry.py`.
6. Add a parser test with real sample output, then run `scripts/verify_integrations.py <name>`
   and commit the updated matrix. An adapter is not "supported" until its row says `verified`.

The names in `integrations/forbidden.py` cannot be registered; the base class refuses them.

## Changing the schema

Edit `infrastructure/db/models.py`, then against a PostgreSQL database at head:

```bash
uv run alembic revision --autogenerate -m "what changed"
uv run alembic upgrade head && uv run alembic check
```

`test_migrations_match_models_and_use_native_types` fails if models and migrations diverge.

## Changing a contract

- Go⇄Python messages: edit the JSON Schema in `workers/contracts`, both implementations, and bump
  the minor version. A breaking change bumps the major version; each side rejects the other.
- Scope or URL rules: change Python, regenerate `url-vectors.json`, add cases to
  `scope-vectors.json`, and make the Go tests pass again. They must agree exactly.
- Testing contracts: edit `apisec/testing/contracts.py`, run `scripts/generate_docs.py`.

## Conventions

- Type hints everywhere; `ruff` config in `pyproject.toml`.
- Errors are `ApisecError` subclasses with a stable `code`; transports map them, never invent them.
- No broad `except` without a comment saying why and a log line or recorded status.
- Anything from a target, a tool or an uploaded file is untrusted: bound it, never execute it,
  redact before storing.
- Commits are the maintainer's call; the automation that built this milestone made none after the
  initial checkpoint.

## Working with a coding agent (OpenCode, Claude Code)

A coding agent is a development environment, not a model provider and not part of the product.
Point it at this guide and [architecture.md](architecture.md). Useful commands for it are the
"Tests and checks" block above. Constraints it must respect: never weaken scope enforcement or
the request broker; never add the excluded tools; do not implement executable security checks.
