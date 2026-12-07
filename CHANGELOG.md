# Changelog

All notable changes to `mcpsheriff` are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[SemVer](https://semver.org/).

## [Unreleased]

### Added

- **NIST AI RMF 1.0 compliance preset (`--compliance nist-ai-rmf`):** every rule
  now maps to NIST AI RMF subcategories alongside OWASP MCP Top 10, MITRE ATLAS,
  and CWE, with a terminal compliance matrix, JSON/SARIF taxonomy tags, and
  regression tests ([#13](https://github.com/normahubcc/mcpsheriff/issues/13)).

## [2.0.5] — 2026-12-07

### Fixed

- **GitHub Actions Marketplace compatibility (`action.yml`):** shortened
  `action.yml` `description` from 131 to 115 characters to satisfy GitHub
  Marketplace's `< 125` character limit, and added an automated regression
  guard in `tests/test_release_consistency.py`.

## [2.0.4] — 2026-12-07

### Added

- **Zed `context_servers` MCP configuration auto-discovery:** added project
  (`.zed/settings.json`) and OS user-level config scanning in `mcpsheriff/scanner.py`
  plus regression tests and clean fixture ([#29](https://github.com/normahubcc/mcpsheriff/pull/29) — thanks to first-time contributor **`@Puneet-S16`**!).

### Changed

- **Grouped Dependabot updates & docs polish:** enabled grouped weekly updates
  across `pip`, `github-actions`, and `docker` in `.github/dependabot.yml` and
  refined README, CONTRIBUTING, and 1280×640 social preview assets.

## [2.0.3] — 2026-12-06

### Security

- **Workspace containment & symlink jail:** enforced strict workspace root bounds
  (with `followlinks=False` and resolved `is_relative_to`) in local config, skill,
  and hook discovery across both `mcpsheriff scan` and `mcpsheriff mcp-serve`.
- **Fail-closed SSRF & `trust_env=False`:** blocked CGNAT `100.64.0.0/10`, Alibaba
  IMDS `100.100.100.200`, NAT64 `64:ff9b::/96`, and non-global IPs; failed closed
  on live DNS lookup errors; restricted local target `resource_metadata` probes to
  matching origin and port; disabled implicit `.netrc`/env proxy loading on HTTP probes.
- **Complete secret redaction & atomic file writes:** redacted HTTP(S) userinfo and
  sensitive query parameters across URLs, `MCP-CFG-003`, `mcp-serve` responses, HTML
  reports, and `ScanReport.to_dict()` `live_reports`; preserved replaced secret values
  when redacting minified JSON `--fix` diffs and wrote config backups/updates via
  `O_NOFOLLOW`, `0600` file mode, and atomic replace.
- **HTML XSS defense-in-depth:** escaped `<`, `>`, `&`, `\u2028`, and `\u2029` inside
  embedded report script JSON.

### Added

- **OCI workspace mount in `server.json` & multi-stage `Dockerfile`:** switched container
  runtime directory to `/workspace` (`0555`, non-root UID `10001`), added `.dockerignore`,
  shipped `docs/assets/logo.png`, and added `runtimeHint: docker` `--mount` arguments
  plus `--workspace /workspace` in `server.json`.
- **Live findings in `scan --sarif` & `--markdown`:** included failed/error live server
  checks from `--live` scans inside SARIF 2.1.0 and Markdown summaries, alongside an
  explicit `verdict` (`PASS` / `FAIL` / `NO TARGETS`) in JSON output.
- **Upgraded 2026 Research & SEO Pages:** expanded `/state-of-mcp-security-2026/` with
  methodology, `.a*` sampling skew and `@normahub/mcp-server` disclosures, per-applicable
  rule denominators, `MCP-PROTO-003` breakdown, timeout separation, and split stdio
  (`0.5 ms`) vs HTTP (`379.1 ms`) latencies.

### Fixed

- **Static scanner & parser coverage:** caught Claude Code colon wildcards
  (`Bash(curl:*)`), second live secrets following placeholder tokens in `MCP-SKILL-004`,
  zero-width joiners in `MCP-SKILL-001`, malformed `settings.json`/`hooks.json`
  (`MCP-CFG-000`), `bash -lc`/`powershell -enc` wrappers, and unpinned/pinned
  `uvx --with` dependencies.
- **CLI, `mcp-serve` & compliance fidelity:** allowed `lock --profile ci` (`ignore:
  ["latency"]`) while blocking partial snapshots lacking core capability checks; removed
  non-applicable `MITRE ATLAS` tags and pure wire-conformance `MCP08` credit in
  `compliance.py`; aligned terminal/Markdown/HTML verdicts with `--fail-on`; handled
  `timeout: null` and `SIGTERM`/`BrokenPipeError` cleanly in `mcp-serve`; converted
  relative `README.md` links to absolute GitHub URLs for PyPI; and updated CI/Release
  workflows to `codeql-action@v4`, `actions/checkout@v7.0.1`, fail-closed `install.sh`,
  and fork-PR-safe SARIF uploads.

## [2.0.2] — 2026-12-06

### Security

- **Workspace-jailed, read-only default `mcpsheriff mcp-serve`:** removed default
  subprocess command execution and private-network SSRF vectors; exposed 4 workspace-safe
  tools (`audit_local_configs`, `audit_mcp_server`, `audit_skill_file`,
  `list_security_rules`) with opt-in `--allow-exec`, `--allow-private-http`, `--allow-global`,
  and `--workspace`, running on a single asyncio event loop.
- **Streamable HTTP, CORS & OAuth RFC 9728 hardening:** added non-hanging SSE probing,
  stopped treating keyless sessions as authenticated context, mapped Fetch-blocked
  `ACAO: *` + `ACAC: true` to `medium`, separated transport `ProtocolError` into
  `error`, and enforced SSRF checks on OAuth `resource_metadata` URLs.

### Added

- **Rug-pull lockfile v3:** hashes and fails (`critical`) on newly injected tools,
  prompts, resources, optional `inputSchema` properties, `initialize.instructions`,
  tool `title`, `prompt.arguments`, and `resource_templates`.
- **Deduplicated 2026 Benchmark (`117` live servers) & SEO Hub (`docs/`):** collapsed
  repeated subdomain endpoints, tracked per-rule severity breakdowns, shipped dark/light
  HTML dashboards with clickable rule docs, `robots.txt`, `sitemap.xml`, `llms.txt`,
  `CITATION.cff`, and `state-of-mcp-security-2026/` + `rules/` static pages.
- **Distribution & Supply Chain:** added `mcpsheriff-linux-arm64` binary builds (6
  artifacts + `SHA256SUMS`), pinned `Dockerfile` base digest and CI action SHAs, upgraded
  `docs/install.sh` with `SHA256SUMS` checks, and aligned `server.json` with `2025-12-11`.

### Fixed

- **Scanner, Sanitizer, Fixer & Supply Chain:** eliminated global environment mutation
  in `scan --live`, expanded secret/URL/docker/runner detection, fixed source-dir skill
  false positives, enforced atomic `0600` `.mcpsheriff.bak` backups and secret-redacted
  diffs, added `--json -` stdout streaming, documented `MCP-CFG-000`, and cleaned
  compliance mappings.

## [2.0.1] — 2026-12-06

### Fixed

- **Positional directory & explicit path isolation in `mcpsheriff scan <path>`:**
  scoped discovery inside explicit project directories without leaking caller working
  directory files, handled standalone flat skill directories cleanly, and exited `2` on
  non-existent paths.
- **Homebrew tap formula & release `SHA256SUMS`:** published unified 5-asset checksums
  with SLSA provenance and scoped workflow tokens to least-privilege `contents: read`.

## [2.0.0] — 2026-12-06

### Added

- **AI Agent Skills, Rules & IDE Hooks Static Scanner (`9` rules):** `MCP-SKILL-001`..`006`
  and `MCP-HOOK-001`..`003` with fail-closed `512 KiB` / `250` file limits.
- **OWASP MCP Top 10, MITRE ATLAS & CWE Compliance Engine** across CLI, JSON, SARIF
  2.1.0, and HTML reports.
- **Safe Auto-Fix (`--fix`, `--dry-run`)**, **Custom Policy Engine (`--rules`)**,
  **Expiring Baseline (`--baseline`)**, **Opt-In OSV.dev CVE Lookup (`--check-cve`)**,
  **Offline HTML Dashboard (`--html`)**, **Built-in MCP Server (`mcpsheriff mcp-serve`)**,
  **Claude Code Plugin**, and **GitHub Action v2**.
- **Repository, Trust & Benchmark Artifacts:** `README.zh-CN.md`, `CODE_OF_CONDUCT.md`,
  `ROADMAP.md`, `CLAUDE.md`, `AGENTS.md`, `Makefile`, `examples/`, 20-case `evals/`
  corpus + `docs/FALSE_POSITIVE_AUDIT.md`, OpenSSF Scorecard, CodeQL, `self-scan.yml`,
  `.pre-commit-hooks.yaml`, `docs/install.sh`, Homebrew formula, `server.json`, SLSA
  provenance, and `docs/reports/state-of-mcp-security-2026.pdf`.

### Fixed

- **Benign env/placeholder false positives (`MCP-CFG-001`)** and **`list-checks` column
  width** (`MCP01,MCP07`).

## [1.2.0] — 2026-12-06

### Added

- **Offline static-first local audit (`mcpsheriff scan`)**, **Config security rules
  (`MCP-CFG-001`..`005`, `MCP-SEC-004`)**, **`mcpsheriff lock`/`verify`**, **MCP
  `2026-07-28` & OAuth RFC 9728**, **0–100 Score & `A+..F` Grade**, and **GitHub Action
  v1**.

### Fixed

- Public keyless `MCP-HTTP-001` CORS classification, HTTP `202`/`204` notification
  handling, empty `serverInfo.version`, badge denominator, and SARIF `helpUri` anchors.

## [1.0.0] — 2026-12-05

### Changed

- **Breaking:** dropped Python 3.9 (requires `>= 3.10`), rebuilt async transports on
  `asyncio` + `httpx` with strict URL validation, and sanitized default stdio environments.

### Added

- Streamable HTTP checks (`MCP-HTTP-001`..`005`), JSON Schema checks
  (`MCP-SCHEMA-001`..`003`), runtime tool security (`MCP-SEC-001`..`003`), `MCP-DRIFT-001`
  v2, SARIF/Markdown/Shields reporters, and PyPI OIDC Trusted Publishing.

## [0.2.0] — 2025-11-01

Initial protocol conformance CLI and SVG badge generator.

[Unreleased]: https://github.com/normahubcc/mcpsheriff/compare/v2.0.5...HEAD
[2.0.5]: https://github.com/normahubcc/mcpsheriff/compare/v2.0.4...v2.0.5
[2.0.4]: https://github.com/normahubcc/mcpsheriff/compare/v2.0.3...v2.0.4
[2.0.3]: https://github.com/normahubcc/mcpsheriff/compare/v2.0.2...v2.0.3
[2.0.2]: https://github.com/normahubcc/mcpsheriff/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/normahubcc/mcpsheriff/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/normahubcc/mcpsheriff/compare/v1.2.0...v2.0.0
[1.2.0]: https://github.com/normahubcc/mcpsheriff/compare/v1.0.0...v1.2.0
[1.0.0]: https://github.com/normahubcc/mcpsheriff/compare/v0.2.0...v1.0.0
[0.2.0]: https://github.com/normahubcc/mcpsheriff/releases/tag/v0.2.0
