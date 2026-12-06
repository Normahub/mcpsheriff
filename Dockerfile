FROM python:3.15-slim

LABEL org.opencontainers.image.title="mcpsheriff" \
      org.opencontainers.image.description="Offline Zero-LLM MCP security config scanner, conformance & drift CLI" \
      org.opencontainers.image.source="https://github.com/normahubcc/mcpsheriff" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY mcpsheriff ./mcpsheriff

RUN pip install --no-cache-dir . \
    && useradd --create-home --shell /usr/sbin/nologin mcpsheriff \
    && chown -R mcpsheriff:mcpsheriff /app

USER mcpsheriff

ENTRYPOINT ["mcpsheriff"]
CMD ["--help"]
