# Deployment

Two supported ways to run APIsec. Both keep every port on loopback.

## 1. Single process (development, evaluation)

Requirements: Python 3.13+, [uv](https://docs.astral.sh/uv/), Go 1.26.12+, Node 24+.

```bash
uv sync --extra ai
(cd workers/go && CGO_ENABLED=0 go build -o bin/apisec-goworker ./cmd/apisec-goworker)
(cd dashboard && npm ci && npm run build)

export APISEC_BOOTSTRAP_ADMIN_EMAIL=you@example.com
export APISEC_BOOTSTRAP_ADMIN_PASSWORD='a-long-passphrase'     # 12+ characters, used once
uv run apisec serve                                             # http://127.0.0.1:8000
```

This uses SQLite, an in-process queue with an embedded worker, and filesystem storage under
`./var`. A secret key is generated at `./var/secret.key` (mode 600).

Optional external tools: `python scripts/install_tools.py` selects registered reconnaissance tools
from the lock file by default and installs supported methods into `./.tools` (no elevated
privileges); system/manual methods are reported. It prints the detected OS/architecture, checks
release compatibility and verifies release checksums. `python scripts/install_tools.py --check` and
`uv run apisec tools verify` show availability and version-pin status. Deferred testing tools are
not installed by default.
Add `--extra browser` to the sync command when the optional Playwright adapter is wanted.

## 2. Docker Compose (single host)

```bash
cp deployments/compose/.env.example deployments/compose/.env
uv run apisec admin gen-key        # paste into APISEC_SECRET_KEY; fill in the other values
docker compose -f deployments/compose/docker-compose.yml --env-file deployments/compose/.env up -d --build
# dashboard and API: http://127.0.0.1:8000  (APISEC_PORT)
```

| Service | Image | Network | Notes |
| --- | --- | --- | --- |
| `postgres` | `postgres:17-alpine` | backend | volume `pgdata` |
| `redis` | `redis:7-alpine` | backend | password, append-only file, volume `redisdata` |
| `objectstore` | `chrislusf/seaweedfs:4.53` | backend | S3 gateway with credentials, volume `objectdata` |
| `migrate` | `apisec` | backend | runs `apisec admin migrate` once, must exit 0 |
| `api` | `apisec` | backend | REST API + dashboard; **no route to the outside** |
| `gateway` | `apisec` | backend, frontend | publishes `127.0.0.1:${APISEC_PORT}`; holds no secrets |
| `worker` | `apisec` | backend, egress | runs scans; the only service that reaches targets |
| `scheduler` | `apisec` | backend | retention, stale-scan recovery |

All APIsec containers run as uid 10001, read-only root filesystem, all capabilities dropped,
`no-new-privileges`, with memory/CPU/pid limits. `backend` is an internal network.

Compose refuses to start if a required secret is missing.

### What was verified

On Linux x86-64 with Docker 29.9 / Compose 5.7: image build, `compose config`, stack start,
migration, health, login, project → import → scan → report through the gateway, hardening flags,
no outbound route from `api` and `scheduler`, and data intact after restarting every service.
The same checks can be repeated with `scripts/e2e_live.py` (API and worker as real processes
against PostgreSQL, Redis and S3) and the smoke steps in the developer guide.

### Things you must do yourself

- **Restrict the `egress` network** at the host firewall to the ranges you are authorised to test.
- **TLS and remote access**: put a reverse proxy in front of `127.0.0.1:${APISEC_PORT}`.
- **Backups**: `pg_dump` the `apisec` database and copy the `objectdata` volume; keep
  `APISEC_SECRET_KEY` separately. Without the key, stored credentials cannot be read.
- **External tools are not in the image.** Build a derived image if you want them; inside a
  container they are not network-isolated (see the threat model).
- The SeaweedFS image is pinned by tag, not digest. Pin a digest for production.

## Database migrations

PostgreSQL schema changes go through Alembic:

```bash
APISEC_DATABASE_URL=postgresql://… uv run apisec admin migrate
APISEC_DATABASE_URL=postgresql://… uv run alembic check          # model/migration drift
APISEC_DATABASE_URL=postgresql://… uv run alembic revision --autogenerate -m "describe change"
```

SQLite databases are created directly from the models and are meant for development.

## Configuration reference

Environment variables (prefix `APISEC_`):

| Variable | Default | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite:///./var/apisec.db` | SQLAlchemy URL; `postgresql://…` in deployments |
| `REDIS_URL` | empty | Queue and cross-process kill switch; empty means in-process queue |
| `OBJECT_STORE` | `fs` | `fs` or `s3` |
| `S3_ENDPOINT`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`, `S3_BUCKET`, `S3_SECURE` | — | S3-compatible storage |
| `SECRET_KEY` | generated in dev | Fernet key; **required** when `ENV=production` |
| `DATA_DIR` | `./var` | Filesystem store and generated key |
| `API_HOST`, `API_PORT` | `127.0.0.1`, `8000` | Listen address |
| `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD` | empty | First administrator, created only when no user exists |
| `SESSION_TTL_HOURS` | `12` | Dashboard session lifetime |
| `EMBEDDED_WORKER` | `auto` | `auto` (on without Redis), `on`, `off` |
| `CORS_ORIGINS` | `["http://localhost:5173"]` | JSON list; `[]` when the API serves the dashboard |
| `METRICS_TOKEN` | empty | Enables `/metrics` for `Authorization: Bearer <token>` |
| `TOOL_SANDBOX` | `auto` | `auto`, `bwrap` (required), `none` |
| `TOOL_EGRESS` | `auto` | `auto`, `isolated` (refuse to run a tool that cannot be confined), `host` |
| `TOOL_CGROUP` | `auto` | `auto` or `off` |
| `TOOL_LOCAL_DIR` | `.tools/bin` | Pinned tool directory; empty disables |
| `GO_WORKER_PATH` | auto-detected | Path to `apisec-goworker` |
| `MAX_IMPORT_BYTES` | 20 MiB | Upload limit |
| `LOG_LEVEL`, `LOG_JSON` | `INFO`, `true` | Structured logging |

Project configuration files (`apisec config validate|apply`) are versioned YAML; see
`backend/apisec/config/schema.py`. Credentials appear only as `env:VARIABLE` references.

## Scaling beyond one host

Not verified. The design allows it: the API is stateless, workers pull from Redis and can be
replicated, and all state is in PostgreSQL and object storage. Known gaps: the login throttle is
per process, and there is no leader election for the scheduler (run exactly one).
