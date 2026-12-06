<picture>
  <source
    media="(prefers-color-scheme: dark)"
    srcset="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/hero-dark.svg"
  >
  <source
    media="(prefers-color-scheme: light)"
    srcset="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/hero-light.svg"
  >
  <img
    alt="mcpsheriff"
    src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/hero-light.svg"
  >
</picture>

[![Python](https://img.shields.io/badge/python-3.10%2B-7B48E8?style=flat-square)](https://www.python.org/)
[![MCP Checks](https://img.shields.io/badge/MCP_checks-20_rules-7B48E8?style=flat-square)](#rule-suites-20-checks)
[![SARIF](https://img.shields.io/badge/SARIF-2.1.0-16a34a?style=flat-square)](#github-actions--badges)
[![License: MIT](https://img.shields.io/badge/license-MIT-16a34a.svg?style=flat-square)](LICENSE)

Zero-LLM protocol conformance, Streamable HTTP security, OWASP safety, and
schema drift CLI for Model Context Protocol (MCP) servers.

One command exercises a live stdio or Streamable HTTP server, exports JSON,
SARIF 2.1.0, JUnit XML, Markdown PR summaries, or matte SVG badges, and catches
protocol bugs before release.

## Live Demo (15s)

![mcpsheriff 15s terminal demo](https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/demo.gif)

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

# Test a Streamable HTTP server with redacted auth headers and SARIF export
mcpsheriff run \
  --header "Authorization: Bearer $MCP_TOKEN" \
  --sarif results.sarif \
  --http https://mcp.example.com/mcp

# Save and compare schema/description snapshots (`--snapshot` goes before `--`)
mcpsheriff run \
  --snapshot mcp.snapshot.json \
  --update-snapshot \
  -- python server.py
mcpsheriff run --snapshot mcp.snapshot.json -- python server.py
```

## Terminal & Report Output

<picture>
  <source
    media="(prefers-color-scheme: dark)"
    srcset="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/terminal-dark.svg"
  >
  <source
    media="(prefers-color-scheme: light)"
    srcset="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/terminal-light.svg"
  >
  <img
    alt="mcpsheriff terminal table"
    src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/terminal-light.svg"
  >
</picture>

ANSI color is enabled automatically on TTY stdout and disabled when piping,
setting `NO_COLOR`, or passing `--no-color`.

## Rule Suites (20 Checks)

Inspect all rules and IDs anytime via `mcpsheriff list-checks`:

| Suite | Rule IDs | Coverage |
| --- | --- | --- |
| Protocol | `MCP-PROTO-001`..`008` | Handshake, SEP-986, stdio, ping |
| Schema | `MCP-SCHEMA-001`..`003` | Draft 2020-12/07, `$ref`, hints |
| HTTP Security | `MCP-HTTP-001`..`005` | `Origin`, session IDs, headers, TLS |
| OWASP Safety | `MCP-SEC-001`..`003` | Prompt injection, leaks, traversal |
| Schema Drift | `MCP-DRIFT-001` | Breaking diffs and rug-pull hashes |

## Security Defaults & Flags

- **Sanitized child env:** stdio child processes receive only a minimal
  allowlist (`PATH`, `HOME`, locale, temp dirs) unless `--pass-env VAR` or
  `--inherit-env` is specified.
- **Redacted & escaped outputs:** Bearer tokens and API keys are redacted;
  ANSI/OSC escapes and invalid XML 1.0 chars are stripped across terminal,
  JSON, SARIF, JUnit, and Markdown reporters.
- **Common flags:** `--profile strict|ci|security`, `--fail-on high`,
  `--only`, `--ignore`, `--snapshot`, `--sarif`, `--junit`, `--markdown`,
  `--json`, `--no-color`, `--quiet`.

## GitHub Actions & Badges

```yaml
- uses: normahubcc/mcpsheriff@v1
  with:
    command: python server.py
    fail-on: high
    sarif-file: mcpsheriff.sarif
```

Generate a matte shield SVG badge or Shields.io JSON endpoint:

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
pytest --cov=mcpsheriff --cov-fail-under=85
```

---

Maintained by [Norma](https://normahub.cc). [MIT License](LICENSE).
