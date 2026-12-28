FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS builder

WORKDIR /src

COPY pyproject.toml README.md LICENSE ./
COPY mcpsheriff ./mcpsheriff

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir .

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

LABEL org.opencontainers.image.title="mcpsheriff" \
      org.opencontainers.image.description="Offline Zero-LLM MCP security config scanner, conformance & drift CLI" \
      org.opencontainers.image.source="https://github.com/normahubcc/mcpsheriff" \
      org.opencontainers.image.licenses="MIT" \
      io.modelcontextprotocol.server.name="io.github.normahubcc/mcpsheriff"

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY --from=builder /opt/venv /opt/venv

RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin mcpsheriff \
    && mkdir -p /workspace \
    && chown root:root /workspace \
    && chmod 0555 /workspace

WORKDIR /workspace

USER 10001

ENTRYPOINT ["mcpsheriff"]
CMD ["--help"]
