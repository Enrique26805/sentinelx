# SentinelX backend image: the FastAPI API plus the MCP servers it starts.
#
# The API starts each MCP server as a child process inside this container and
# talks to it over stdio, so one image holds the whole Python side.
#
# Build from the repository root:
#   docker build -f docker/backend.Dockerfile -t sentinelx-backend .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH=/opt/venv/bin:$PATH

# uv installs the exact versions recorded in uv.lock.
RUN pip install --no-cache-dir "uv>=0.11,<0.12"

WORKDIR /app

# Dependencies first: this layer is reused until uv.lock changes.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project

# Then the code and the files it reads at run time.
COPY src ./src
COPY knowledge ./knowledge
COPY docs/playbooks ./docs/playbooks
COPY docker/backend-entrypoint.sh /usr/local/bin/backend-entrypoint
# .gitattributes keeps the script's line endings as LF, but a Windows clone made
# before it existed can still hold CRLF, which stops the container from starting.
RUN uv sync --locked --no-dev \
    && sed -i 's/\r$//' /usr/local/bin/backend-entrypoint \
    && chmod 0755 /usr/local/bin/backend-entrypoint

# Run as an unprivileged user; the data volume is the only writable place.
RUN useradd --create-home --uid 10001 sentinelx \
    && mkdir -p /data \
    && chown sentinelx:sentinelx /data
USER sentinelx
ENV SENTINELX_DATA_DIR=/data

EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=5s --start-period=40s --retries=6 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4)"

ENTRYPOINT ["backend-entrypoint"]
