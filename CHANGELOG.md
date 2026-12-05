# Changelog

All notable changes to `mcpsheriff` are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[SemVer](https://semver.org/).

## [1.0.0] — 2026-12-05

### Breaking Changes

- Dropped Python 3.9 (requires Python `>=3.10`).
- Rebuilt transports on async `asyncio` subprocesses and `httpx` with strict
  `http://`/`https://` URL validation (`file://` and HTTP redirects refused).
- Default stdio environment is sanitized (`--pass-env` / `--inherit-env`
  opt-in) instead of inheriting parent secrets.
- Removed `normahub.cc/mcpsheriff` badge default link in favor of the GitHub
  project URL.

### Added

- `MCP-HTTP-001`..`005`: Streamable HTTP security checks (`Origin` DNS
  rebinding, `MCP-Protocol-Version`, `202 Accepted` notifications,
  `Mcp-Session-Id` hygiene/`404`, remote TLS).
- `MCP-SCHEMA-001`..`003`: full `jsonschema` Draft 2020-12 / Draft-07 validation
  for `inputSchema` + `outputSchema`, LLM provider compatibility (missing array
  `items`, top-level combinators), and `ToolAnnotations` contradictions.
- `MCP-SEC-001`..`003`: OWASP tool poisoning / invisible Unicode scanner,
  credential & traceback leak detection, and `--active-security` resource
  traversal probes.
- `MCP-DRIFT-001` v2 snapshot format keyed by resource `uri` with SHA-256
  rug-pull detection.
- SARIF 2.1.0 reporter (`--sarif`), Markdown PR summary (`--markdown`),
  `mcpsheriff.toml` config support, Shields.io JSON output (`--shields-json`),
  composite GitHub `action.yml`, and PyPI OIDC Trusted Publishing workflow.

### Fixed

- Adopted SEP-986 tool naming (`^[A-Za-z0-9_.\-/]{1,128}$`), removed false
  failures on dynamic `listChanged` empty tool lists or optional descriptions,
  caught `capabilities: null` and non-dict `serverInfo`, fixed unreachable
  `except RpcError:` branch in `errors.recovery`, made `stdout.hygiene` return
  `SKIP` on HTTP and flag non-JSON-RPC JSON dicts on stdio.
- Fixed subprocess EOF hang (now fails immediately), PGID child cleanup on POSIX,
  WHATWG streaming SSE parser, auth/`MCP-Protocol-Version` on HTTP `DELETE`,
  ANSI/OSC terminal stripping, XML 1.0 JUnit stripping, `--help` on subcommands,
  and `0/0` false-green / `bool`-typed counts in `mcpsheriff-badge`.

## [0.2.0] — 2025-11-01

Initial protocol conformance CLI and SVG badge generator.
