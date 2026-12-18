# Build stage: uv resolves the locked dependencies into /app/.venv.
FROM python:3.12-slim AS build
RUN pip install --no-cache-dir uv==0.11.32
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev

# Runtime stage: no uv or build tools, current Debian security fixes.
FROM python:3.12-slim
LABEL org.opencontainers.image.source=https://github.com/joelpandian-ux/Veridion \
      org.opencontainers.image.description="Veridion UECP API (policy firewall and agent gateway)" \
      org.opencontainers.image.licenses=LicenseRef-Veridion-Proprietary \
      org.opencontainers.image.vendor="JD Software Pvt Ltd"
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
# The project is installed editable from /app/src, so it finds /app/policies and /app/fixtures.
COPY --from=build /app/.venv ./.venv
COPY --from=build /app/src ./src
COPY LICENSE ./
COPY policies ./policies
COPY migrations ./migrations
# Demo reference data and samples; real deployments point UECP_REFERENCE_DIR at their own.
COPY fixtures ./fixtures
RUN useradd --uid 10001 --no-create-home uecp && mkdir -p /var/lib/uecp && chown uecp /var/lib/uecp
USER 10001
EXPOSE 8443
# uecp-serve: TLS 1.3 (mutual when UECP_TLS_REQUIRE_CLIENT_CERT=true) if UECP_TLS_CERT is set.
CMD ["/app/.venv/bin/uecp-serve", "--host", "0.0.0.0", "--port", "8443"]
