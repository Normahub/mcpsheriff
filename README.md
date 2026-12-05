# mcpsheriff

**Zero-LLM protocol conformance, Streamable HTTP security, OWASP safety, and
schema drift CLI for Model Context Protocol (MCP) servers.**

One command exercises a live stdio or Streamable HTTP server, exports JSON /
SARIF 2.1.0 / JUnit XML / Markdown / SVG badges, and catches real protocol bugs
before deployment.

## Installation

```bash
pip install mcpsheriff
```

Requires Python `3.10+`.

## Quick Start

```bash
# Test any stdio MCP server (everything after `--` belongs to your server)
mcpsheriff run -- python server.py
mcpsheriff run -- npx -y @modelcontextprotocol/server-everything

# Test a Streamable HTTP server with custom auth header (redacted from reports)
mcpsheriff run \
  --header "Authorization: Bearer $MCP_TOKEN" \
  --sarif results.sarif \
  --http https://mcp.example.com/mcp

# Save and compare schema/description snapshots (places --snapshot BEFORE --)
mcpsheriff run --snapshot mcp.snapshot.json --update-snapshot -- python server.py
mcpsheriff run --snapshot mcp.snapshot.json -- python server.py
```

## Rules Overview (20 Checks)

Inspect all rules and rule IDs anytime via `mcpsheriff list-checks`:

- **Protocol (`MCP-PROTO-001`..`008`):** `initialize` (`2025-11-25`) contract,
  SEP-986 tool naming (`[A-Za-z0-9_.\-/]{1,128}`), cursor pagination,
  unknown-tool `-32602` / `isError: true`, single-fetch resources & prompts,
  strict stdio JSON-RPC 2.0 hygiene, `-32601` recovery + `ping`, latency.
- **Schema (`MCP-SCHEMA-001`..`003`):** full Draft 2020-12 / 07 validation of
  `inputSchema` and `outputSchema`, local `$ref` resolution, array `items`
  provider compatibility, and `ToolAnnotations` consistency.
- **Streamable HTTP Security (`MCP-HTTP-001`..`005`):** untrusted `Origin` /
  DNS-rebinding (`403`, never `ACAO: *`), `MCP-Protocol-Version` (`400`),
  `notifications/initialized` `202 Accepted`, `Mcp-Session-Id` hygiene & `404`,
  and TLS check on remote URLs.
- **OWASP MCP Safety (`MCP-SEC-001`..`003`):** prompt-injection & invisible
  Unicode tag/bidi scanning, credential & stack-trace leak detection, plus
  opt-in `--active-security` `resources/read` traversal probes.
- **Schema Drift (`MCP-DRIFT-001`):** structural breaking-change detection
  plus SHA-256 description & `readOnlyHint` rug-pull tracking.

## Security Defaults & Configuration

- **Sanitized child environment:** stdio child processes receive only a minimal
  safe allowlist (`PATH`, `HOME`, locale, temp dirs) unless `--pass-env VAR`
  or `--inherit-env` is specified explicitly.
- **Redacted & escaped outputs:** Bearer tokens and common API key patterns are
  redacted; terminal ANSI/OSC escapes and XML 1.0 control characters are
  stripped cleanly across terminal, JSON, SARIF, JUnit, and Markdown outputs.
- **Config file (`mcpsheriff.toml`):** supports `profile` (`strict | ci |
  security`), `fail_on`, `timeout`, `ignore`, `pass_env`, and
  `active_security`.

## GitHub Actions

```yaml
- uses: normahubcc/mcpsheriff@v1
  with:
    command: python server.py
    fail-on: high
    sarif-file: mcpsheriff.sarif
```

## Badges

```bash
mcpsheriff run --json report.json -- python server.py
mcpsheriff badge --report report.json --out badge.svg \
  --shields-json shields.json
```

## Development

```bash
pip install -e ".[dev]"
ruff check .
mypy --strict mcpsheriff
pytest --cov=mcpsheriff
```

---

Maintained by [NormaHub](https://normahub.cc). [MIT License](LICENSE).
