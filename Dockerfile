# syntax=docker/dockerfile:1.7
# WARDEN API + kernel image for a free, disk-less host (Render Free web service). The console is deployed separately
# (Vercel); Postgres is managed (Neon Free); every sandbox phase runs in its own E2B Firecracker microVM. No Docker
# daemon is needed at runtime, which is what Render's unprivileged containers require. See docs/DEPLOY_FREE.md.

FROM python:3.12-slim-bookworm AS build
COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/app/.venv
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY api ./api
COPY cli ./cli
COPY kernel ./kernel
COPY bench ./bench
COPY sandbox_runtime ./sandbox_runtime
COPY witness_runtime ./witness_runtime
COPY scripts ./scripts
COPY docker ./docker
COPY deploy ./deploy
RUN uv sync --frozen --no-dev

FROM python:3.12-slim-bookworm
# git: scenario diffs are built with `git diff` at startup; tini: PID 1 that forwards Render's SIGTERM
RUN apt-get update \
 && apt-get install -y --no-install-recommends git tini ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 --shell /usr/sbin/nologin warden
COPY --from=build --chown=warden:warden /app /app
USER warden
WORKDIR /app
# MALLOC_ARENA_MAX: glibc otherwise grows one arena per worker thread, which matters inside 512 MB
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 MALLOC_ARENA_MAX=2 PORT=10000
EXPOSE 10000
ENTRYPOINT ["tini", "--", "/app/.venv/bin/python", "/app/deploy/api_start.py"]
