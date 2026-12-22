# syntax=docker/dockerfile:1

# Build stage: install the package and its runtime dependencies into a virtual
# environment with uv, using only the locked versions.
FROM python:3.13-slim AS build

COPY --from=ghcr.io/astral-sh/uv:0.13.12 /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/honeypot

WORKDIR /src

# Dependencies first, so that source changes do not invalidate this layer.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable


# Runtime stage: no build tools, no uv, an unprivileged user and a single
# writable directory for state.
FROM python:3.13-slim

RUN groupadd --system --gid 10001 honeypot \
    && useradd --system --uid 10001 --gid honeypot \
        --home-dir /var/lib/honeypot --no-create-home --shell /usr/sbin/nologin honeypot \
    && install -d -o honeypot -g honeypot -m 0750 /var/lib/honeypot

COPY --from=build /opt/honeypot /opt/honeypot
COPY configs/docker.yaml /etc/honeypot/honeypot.yaml

ENV PATH=/opt/honeypot/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER honeypot:honeypot
WORKDIR /var/lib/honeypot
VOLUME ["/var/lib/honeypot"]
EXPOSE 1883 1900/udp 2110 2121 2139 2143 2222 2323 2375 2445 2525 3306 3389 5000 5020 5053/tcp 5053/udp 5432 5683/udp 5900 6379 6443 8080 8088 8169 9000 9200 10102 10250 27017 30000-30009 47808/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["honeypot", "health", "--status-file", "/var/lib/honeypot/status.json", "--max-age", "60"]

STOPSIGNAL SIGTERM
ENTRYPOINT ["honeypot"]
CMD ["run", "--config", "/etc/honeypot/honeypot.yaml"]
