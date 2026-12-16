# ---- Stage 1: Cross-compile zero-dependency Go lux-agent binaries ----
FROM --platform=$BUILDPLATFORM golang:1.23-alpine AS agent-builder

ARG AGENT_VERSION=0.3.5
ARG AGENT_SERVICE_NAME=lux-agent
ARG AGENT_DISPLAY_NAME="Lux Asset Agent"

WORKDIR /src/agent
COPY agent/ ./

ENV CGO_ENABLED=0
RUN LDFLAGS="-s -w -X github.com/hutchins79/lux/agent/internal/config.Version=${AGENT_VERSION} -X github.com/hutchins79/lux/agent/internal/config.DefaultServiceName=${AGENT_SERVICE_NAME} -X 'github.com/hutchins79/lux/agent/internal/config.DefaultDisplayName=${AGENT_DISPLAY_NAME}'" && \
    mkdir -p /out && \
    GOOS=windows GOARCH=amd64 go build -ldflags "${LDFLAGS}" -o /out/lux-agent-windows-amd64.exe ./cmd/lux-agent && \
    GOOS=windows GOARCH=arm64 go build -ldflags "${LDFLAGS}" -o /out/lux-agent-windows-arm64.exe ./cmd/lux-agent && \
    GOOS=linux   GOARCH=amd64 go build -ldflags "${LDFLAGS}" -o /out/lux-agent-linux-amd64 ./cmd/lux-agent && \
    GOOS=linux   GOARCH=arm64 go build -ldflags "${LDFLAGS}" -o /out/lux-agent-linux-arm64 ./cmd/lux-agent && \
    { \
      printf '{"version":"%s","binaries":{' "${AGENT_VERSION}"; \
      SEP=""; \
      for f in /out/lux-agent-*; do \
        bn=$(basename "$f"); \
        sha=$(sha256sum "$f" | awk '{print $1}'); \
        printf '%s"%s":{"sha256":"%s"}' "$SEP" "$bn" "$sha"; \
        SEP=","; \
      done; \
      printf '}}\n'; \
    } > /out/manifest.json

# ---- Stage 2: Python Control Plane + Bundled Agent Downloads ----
FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.source="https://github.com/hutchins79/lux" \
      org.opencontainers.image.description="Lux — Self-hosted Asset Management" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LUX_DATA_DIR=/data \
    LUX_VAULT_DIR=/data/vault \
    LUX_BRANDING_DIR=/data/branding \
    LUX_DOWNLOADS_DIR=/app/downloads \
    LUX_DATABASE_URL=sqlite+aiosqlite:////data/lux.db

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src/ ./src/
RUN pip install --no-cache-dir . && \
    mkdir -p /data/vault /data/branding /app/downloads

COPY --from=agent-builder /out/ /app/downloads/

RUN useradd -r -u 10001 -m lux && \
    chown -R lux:lux /data

USER lux
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/v1/health')" || exit 1

CMD ["uvicorn", "lux.main:app", "--host", "0.0.0.0", "--port", "8080"]
