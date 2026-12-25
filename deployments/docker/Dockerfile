# syntax=docker/dockerfile:1
# APIsec application image: API, worker and scheduler run from the same image with different commands.
# Base images are pinned by digest (the tag is kept for readability); Dependabot proposes updates.

FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS goworker
WORKDIR /src
COPY workers/go/go.mod workers/go/go.sum ./
RUN go mod download
COPY workers/go/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/apisec-goworker ./cmd/apisec-goworker

FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS dashboard
WORKDIR /src
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY dashboard/ ./
RUN npm run build

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv PATH=/opt/venv/bin:$PATH
COPY --from=ghcr.io/astral-sh/uv:0.13.8@sha256:5cc1805e2426484abca4ad46ea783bab281fdb225fd82d8ce6d66a81254bac85 /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --extra ai --no-install-project
COPY backend/ backend/
COPY apps/ apps/
COPY migrations/ migrations/
COPY configs/ configs/
COPY alembic.ini ./
RUN uv sync --frozen --no-dev --extra ai
COPY --from=goworker /out/apisec-goworker /usr/local/bin/apisec-goworker
COPY --from=dashboard /src/dist /app/dashboard/dist
# Unprivileged user; everything the process writes goes to /data (a volume) or /tmp (tmpfs).
RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin apisec \
    && mkdir -p /data && chown apisec:apisec /data
USER 10001
ENV APISEC_ENV=production APISEC_DATA_DIR=/data APISEC_GO_WORKER_PATH=/usr/local/bin/apisec-goworker \
    APISEC_DASHBOARD_DIR=/app/dashboard/dist APISEC_API_HOST=0.0.0.0 APISEC_TOOL_LOCAL_DIR=
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4).status == 200 else 1)"]
CMD ["apisec-api"]
