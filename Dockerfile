FROM python:3.14.11-slim-trixie@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76

ARG VERSION=dev
ARG SOURCE_SHA=unknown
LABEL org.opencontainers.image.title="ck-mcp" \
      org.opencontainers.image.description="Synology MCP server with OAuth-scoped tools and Worker MCP gateway" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${SOURCE_SHA}"

RUN apt-get update && \
    apt-get -y upgrade && \
    apt-get install -y --no-install-recommends \
        ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .

RUN python -m pip install --require-hashes --no-cache-dir -r requirements.txt && \
    python -m pip check && \
    python -m pip uninstall -y pip && \
    rm -rf /usr/local/lib/python3.14/ensurepip

COPY server.py .
COPY listeners.py oauth_config.py oauth_server.py oauth_store.py oauth_admin.py ./
COPY healthcheck.py ./
COPY x_public.py ./
COPY exa_provider.py ./
COPY search_usage.py search_providers.py search_router.py search_merge.py ./
COPY openclaw_client.py openclaw_models.py openrouter.py ./
COPY openclaw_resources.py ./
COPY worker_client.py worker_admin.py ./
COPY openportfolio_client.py ./
COPY parqet_proxy.py parqet_signin.py ./

RUN groupadd --gid 10001 mcp && useradd --uid 10001 --gid mcp --no-create-home mcp && \
    mkdir -p /data && chown mcp:mcp /data

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV HOME=/tmp
ENV MCP_OAUTH_DATABASE=/data/oauth.sqlite3
ENV MCP_X_CACHE_PATH=/data/x-public.sqlite3
ENV SEARCH_USAGE_DATABASE=/data/search-usage.sqlite3
USER mcp

EXPOSE 8000 8001

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 CMD ["python", "healthcheck.py"]

CMD ["python", "server.py"]
