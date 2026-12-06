# Changelog

All notable changes to `mcpsheriff` are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[SemVer](https://semver.org/).

## [2.0.2] — 2026-12-06

### Security & Engine Hardening

- **Workspace-jailed, read-only default `mcpsheriff mcp-serve`:** removed default
  subprocess command execution and private-network SSRF vectors; exposed 4 workspace-safe
  tools (`audit_local_configs`, `audit_mcp_server`, `audit_skill_file`,
  `list_security_rules`) with opt-in `--allow-exec`, `--allow-private-http`, `--allow-global`,
  and `--workspace`, running on a single asyncio event loop.
- **Streamable HTTP, CORS & OAuth RFC 9728 hardening:** added non-hanging bounded SSE probing in
  `raw_probe_url`, stopped treating keyless `session_id` as auth context in `_has_auth_context`,
  mapped Fetch-blocked `ACAO: *` + `ACAC: true` to `medium`, separated `ProtocolError` into
  `error`, and enforced SSRF checks on `MCP-AUTH-001` `resource_metadata` URLs.
- **Rug-pull lockfile v3 (`drift.py`):** now hashes and fails (`critical`) on newly injected
  tools, prompts, resources, optional `inputSchema` properties, `initialize.instructions`,
  tool `title`, `prompt.arguments`, and `resource_templates`.
- **Scanner, Sanitizer, Fixer & Supply Chain:** removed global `os.environ` mutation in
  `scan --live` via `StdioSession(extra_env=...)`, expanded secret/URL/docker/runner detection,
  fixed source-dir skill false positives, enforced atomic `0600` `.mcpsheriff.bak` backups and
  `Authorization` diff redaction, supported `--json -` stdout output, added `MCP-CFG-000`
  compliance mapping & documentation, and removed fabricated `MITRE ATLAS` tags from pure
  protocol/schema linters.

### Release, Visuals, SEO & CI Pipeline

- **Deduplicated 2026 Benchmark (`117` live servers):** collapsed repeated subdomain endpoints,
  tracked full per-rule `Critical/High/Medium/Low/Error` severity breakdowns in `results.json`
  and `docs/data.json`, and refreshed HTTP conformance on `v2.0.2` (`55/80` CI pass, `20/29`
  HTTP CI pass with `0` critical/high Origin vulnerabilities).
- **Interactive & Static Docs Hub (`docs/`):** fixed `NO TARGETS` neutral pill and light-mode
  contrast in `html_report.py`, added clickable `help_uri` rule links, unified geometric shield
  mark across hub/assets/PDF, generated `robots.txt`, `sitemap.xml`, `llms.txt`, `CITATION.cff`,
  and pre-rendered `state-of-mcp-security-2026/` & `rules/` HTML pages.
- **Distribution & Supply Chain Hardening:** added `mcpsheriff-linux-arm64` (`ubuntu-24.04-arm`)
  to GitHub Releases (6 artifacts + `SHA256SUMS` = 7 assets), pinned `Dockerfile` base digest and
  all CI Action commit SHAs, upgraded `docs/install.sh` to SHA-256 verified binary installs with
  `uv tool`/`pipx` fallback, updated `server.json` to `2025-12-11` (`<= 100` char description +
  `pypi` & `oci`), and made `action.yml` skip `setup-python` when Python `3.10+` is present.

## [2.0.1] — 2026-12-06

### Fixed

- **Positional directory & explicit path isolation in `mcpsheriff scan <path>`:**
  passing a project directory (e.g. `mcpsheriff scan examples/vulnerable-mcp-demo`)
  now discovers project MCP configs (`.mcp.json`, `.cursor/mcp.json`, etc.), skills,
  and IDE hooks inside that directory without leaking unrelated files from the caller's
  working directory, handles standalone flat skill directories cleanly, and fails fast
  with exit `2` on non-existent target paths.
- **Homebrew tap formula:** updated `mcpsheriff.rb` to install SHA-256 verified
  standalone binaries on macOS ARM64 & Linux x64, with `python@3.12 -m venv` +
  `buildpath` fallback for Intel macOS and Linux ARM64 (avoiding `virtualenv_create`'s
  `without_pip: true` failure in Homebrew 4.x).
- **Release `SHA256SUMS` & workflow least-privilege hardening:** added a `checksums`
  release job generating a unified 5-asset `SHA256SUMS` (`whl`, `tar.gz`, `linux-x64`,
  `macos-arm64`, `windows-x64.exe`) with SLSA provenance attestation, and scoped
  GitHub Actions workflow tokens to least-privilege `contents: read` at top level
  with per-job write permissions.

## [2.0.0] — 2026-12-06

### Added

- **AI Agent Skills, Rules & IDE Hooks Static Scanner (`9` rules):** added
  `MCP-SKILL-001`..`006` and `MCP-HOOK-001`..`003` auditing `.claude/skills`,
  `.agents/skills`, `.cursor/rules`, `.cursorrules`, `CLAUDE.md`, `AGENTS.md`,
  `.github/copilot-instructions.md`, `.claude/settings*.json`, and
  `.cursor/hooks.json` with fail-closed `512 KiB` / `250` file limits.
- **Full OWASP MCP Top 10, MITRE ATLAS & CWE Compliance Engine:** mapped all
  **`40`** deterministic rules in `mcpsheriff/compliance.py`, surfacing tags
  in `mcpsheriff list-checks`, `--compliance owasp-mcp`, JSON, SARIF 2.1.0,
  and HTML reports.
- **Safe Auto-Fix (`--fix`, `--dry-run`):** automatically rewrites plaintext
  credentials (`MCP-CFG-001`) to `${ENV_VAR}` placeholders and upgrades remote
  cleartext `http://` endpoints (`MCP-CFG-003`) to `https://` with `0600`
  `.mcpsheriff.bak` backups and secret-redacted unified diffs.
- **Custom Organizational YAML/JSON/TOML Policies (`--rules`, `MCP-POLICY-001`)
  & Expiring SHA-256 Baseline Suppression (`--baseline`, `--write-baseline`):**
  supports `deny_servers`, `deny_tools`, `allow_hosts`, custom regex rules,
  and date-bound baseline exceptions (`expires: YYYY-MM-DD`).
- **Opt-In OSV.dev Supply-Chain CVE Lookup (`--check-cve`, `MCP-SUPPLY-001`):**
  queries OSV.dev batch vulnerability API for pinned `npx`/`uvx`/`pipx` MCP
  server packages without running any external package code.
- **Offline Interactive HTML Security Dashboard (`--html`):** self-contained
  single-file dark/light HTML report with live search, severity/status filters,
  and OWASP/ATLAS/CWE tags.
- **Built-in Read-Only MCP Server (`mcpsheriff mcp-serve`) & Claude Code
  Plugin:** exposes 4 read-only annotated MCP tools (`audit_local_configs`,
  `audit_mcp_server`, `audit_skill_file`, `list_security_rules`), passing
  its own live wire-protocol audit.
- **GitHub Action v2 with Sticky PR Comment Bot (`comment-pr: 'true'`),
  `mode: scan | run`, `rules`, `baseline`, and `html-file`.**
- **Tier-1 Repository, Trust & Distribution Ecosystem:** added `README.zh-CN.md`,
  `CODE_OF_CONDUCT.md`, `ROADMAP.md`, `CLAUDE.md`, `AGENTS.md`, `Makefile`,
  7 verified recipes under `examples/`, 20-case empirical `evals/` precision
  harness + `docs/FALSE_POSITIVE_AUDIT.md`, OpenSSF Scorecard, CodeQL,
  `self-scan.yml`, weekly ecosystem refresh workflow, `.pre-commit-hooks.yaml`,
  `docs/install.sh`, Homebrew tap formula, Official MCP Registry `server.json`,
  SLSA build provenance attestations, and `docs/reports/state-of-mcp-security-2026.pdf`.

### Fixed

- **`MCP-CFG-001` false positive on benign non-secret env vars & placeholders:**
  separated pattern-based secret detection from `SecretRedactor` literal
  collection so benign values such as `NODE_ENV=production`, `TZ=America/New_York`,
  and `API_KEY=changeme` produce `0.0%` false positives across `evals/benign/`.
- **`list-checks` OWASP column width:** widened column so dual OWASP tags
  (e.g. `MCP01,MCP07`) render without truncation.

## [1.2.0] — 2026-12-06

### Added

- **Offline static-first local audit (`mcpsheriff scan`):** discovers MCP
  configs for Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, OpenCode,
  and Codex CLI (`JSON`/`JSONC`/`TOML`) without executing child servers unless
  `--live` is explicitly supplied.
- **Config security rules (`MCP-CFG-001`..`005`) & cross-server shadowing
  (`MCP-SEC-004`):** detects hardcoded secrets, unpinned `npx`/`uvx`/`docker`
  runners, cleartext remote `http://`, inline shell wrappers, duplicate server
  names, and active cross-server tool collisions or shadowing directives.
- **Ergonomic rug-pull lockfiles:** `mcpsheriff lock` and `mcpsheriff verify`
  subcommands wrapping schema & description hash pinning.
- **MCP `2026-07-28` & OAuth `RFC 9728` coverage:** added protocol version
  negotiation support for `2026-07-28`, `MCP-PROTO-009` (`tools/list` order
  determinism), `MCP-HTTP-006` (local/private `Host` header DNS-rebinding
  guard), and `MCP-AUTH-001` (`WWW-Authenticate` + Protected Resource Metadata
  audit on HTTP `401` servers).
- **0–100 Score & `A+..F` Grade + `--style score` badge mode:** added overall
  health scoring to terminal, JSON, Markdown, badge CLI, and GitHub Action
  outputs (`score`, `grade`, `verdict`).
- **`action.yml`, GHCR container & trust docs:** added `headers`, `pass-env`,
  `config`, `only`, `ignore`, `timeout`, `badge-svg`, and optional
  `upload-sarif` inputs, `Dockerfile` + GHCR workflow, `docs/rules.md`,
  `SECURITY.md`, `CONTRIBUTING.md`, and issue templates.

### Fixed

- **`MCP-HTTP-001` public keyless CORS classification:** stopped marking public
  unauthenticated HTTPS servers with `Access-Control-Allow-Origin: *` (and no
  credentials) as `CRITICAL`; reserved `critical` for credentialed CORS,
  loopback/private DNS rebinding, and authenticated endpoints.
- **`HttpSession.notify()` `202`/`204` hang:** avoid blocking on response body
  reading after HTTP `202 Accepted` or `204 No Content`.
- **`MCP-PROTO-001` empty `serverInfo.version`:** treat empty or null version
  strings as a non-fatal advisory so the remaining checks still execute.
- **`mcpsheriff badge` denominator:** count `passed/applicable` (`total -
  skipped`) instead of showing `13/19` on compliant `stdio` servers.
- **Broken SARIF `helpUri`:** linked every rule to its exact anchor in
  `docs/rules.md`.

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
