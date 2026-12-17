FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.5 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
COPY policies ./policies
COPY migrations ./migrations
RUN uv sync --frozen --no-dev
RUN useradd --uid 10001 --no-create-home uecp && mkdir -p /var/lib/uecp && chown uecp /var/lib/uecp
USER 10001
EXPOSE 8443
# uecp-serve: TLS 1.3 (mutual when UECP_TLS_REQUIRE_CLIENT_CERT=true) if UECP_TLS_CERT is set.
CMD ["/app/.venv/bin/uecp-serve", "--host", "0.0.0.0", "--port", "8443"]
