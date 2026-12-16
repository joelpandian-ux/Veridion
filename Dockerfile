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
EXPOSE 8443
CMD ["uv", "run", "--no-sync", "uvicorn", "uecp.api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8443"]
