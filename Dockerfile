# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

COPY pyproject.toml ./
COPY src/ ./src/

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir .


FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    PORT=8080

RUN groupadd --system --gid 10001 mcplock \
    && useradd --system --uid 10001 --gid mcplock --create-home --home-dir /home/mcplock mcplock \
    && mkdir -p /app /data \
    && chown -R mcplock:mcplock /app /data \
    && chmod 0755 /app /data

COPY --from=builder /opt/venv /opt/venv

WORKDIR /app

COPY --chown=mcplock:mcplock demo/ ./demo/
COPY --chown=mcplock:mcplock mcp-lock.yaml mcp-lock.docker.yaml ./

USER mcplock

EXPOSE 8080 8001

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; port = os.environ.get('PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=2).read()"]

CMD ["mcp-lock", "serve", "--host", "0.0.0.0", "--port", "8080"]
