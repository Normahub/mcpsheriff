<picture>
  <source
    media="(prefers-color-scheme: light)"
    srcset="docs/assets/hero-light.svg">
  <source
    media="(prefers-color-scheme: dark)"
    srcset="docs/assets/hero-dark.svg">
  <img
    alt="mcpsheriff — Offline MCP Security & Conformance Audit"
    src="docs/assets/hero-dark.svg"
    width="100%">
</picture>

# mcpsheriff

**Offline, zero-LLM MCP security config auditor, wire-protocol conformance
suite, OAuth 2.1 RFC 9728 validator, and schema rug-pull lockfile CLI.**

[![PyPI][b-pypi]][u-pypi]
[![CI][b-ci]][u-ci]
[![Leaderboard][b-lb]][u-lb]
[![GHCR][b-ghcr]][u-ghcr]
[![License][b-lic]](LICENSE)

[Quick Start](#quick-start) ·
[Live Leaderboard][u-lb] ·
[29 Rules](docs/rules.md) ·
[GitHub Action](#github-action-and-ci) ·
[Comparison](#how-mcpsheriff-compares)

---

**Most MCP bugs and security gaps never reach an LLM.** Servers leak tokens
in local IDE configs, print banners to `stdout`, fail to reject unknown tools,
skip `Origin` DNS-rebinding checks, or silently change tool schemas after
install.

`mcpsheriff` audits both **local IDE/agent configs (`scan`, zero code
executed)** and **live `stdio` or Streamable HTTP MCP servers (`run`, `lock`,
`verify`)** across **29 deterministic rules** — in CI, containers, or offline,
with **zero LLM calls or cloud API keys**.

<img
  src="docs/assets/demo.gif"
  alt="mcpsheriff scan and run terminal demo"
  width="92%">

---

## Quick Start

### 1. Audit local IDE & agent MCP configs safely (offline)

Scans `.mcp.json`, Claude Desktop/Code, Cursor, VS Code, Windsurf, OpenCode,
and Codex configs for plaintext tokens (`MCP-CFG-001`), unpinned runners
(`MCP-CFG-002`), cleartext `http://` URLs (`MCP-CFG-003`), inline shells
(`MCP-CFG-004`), and duplicate server names (`MCP-CFG-005`):

```bash
uvx mcpsheriff scan
```

Opt in to live startup and cross-server tool-shadowing detection
(`MCP-SEC-004`):

```bash
uvx mcpsheriff scan --live --sarif mcp-scan.sarif
```

### 2. Audit any MCP server (`stdio` or Streamable HTTP)

```bash
# Local stdio server (Python, Node, Go, Rust)
uvx mcpsheriff run -- python my_server.py
uvx mcpsheriff run -- npx -y @modelcontextprotocol/server-everything

# Remote Streamable HTTP endpoint (passive checks + RFC 9728 OAuth on 401)
uvx mcpsheriff run --http https://mcp.context7.com/mcp
uvx mcpsheriff run --http https://mcp.linear.app/mcp

# Export JSON, SARIF 2.1.0, Markdown PR summary, and SVG score badge
uvx mcpsheriff run --json report.json --sarif report.sarif -- python srv.py
uvx mcpsheriff badge --report report.json --style score --out badge.svg
```

### 3. Prevent schema drift & rug-pulls (`lock` / `verify`)

```bash
# Save deterministic SHA-256 lockfile of tools, resources, prompts & schemas
uvx mcpsheriff lock --file mcp.lock.json -- python my_server.py

# Fail CI if a dependency update mutates descriptions or breaks schemas
uvx mcpsheriff verify --file mcp.lock.json -- python my_server.py
```

### 4. Install permanently or run via Docker

```bash
pip install mcpsheriff
# or via GitHub Container Registry
docker run --rm ghcr.io/normahubcc/mcpsheriff:1.2.0 --help
```

---

## 2026 Ecosystem Audit (119 Live MCP Servers)

We audited **136** popular public MCP servers across `npm`, `PyPI`, keyless
Streamable HTTP, and enterprise OAuth 2.1 endpoints using strictly passive
checks. **119** endpoints produced verifiable protocol or OAuth telemetry:

- **Interactive Leaderboard:** [normahubcc.github.io/mcpsheriff][u-lb]
- **Full Audit Report:** [2026 Ecosystem Report][u-report]

<picture>
  <source
    media="(prefers-color-scheme: light)"
    srcset="docs/assets/benchmark-2026-light.png">
  <source
    media="(prefers-color-scheme: dark)"
    srcset="docs/assets/benchmark-2026-dark.png">
  <img
    alt="mcpsheriff 119-server MCP Ecosystem Benchmark (2026)"
    src="docs/assets/benchmark-2026-dark.png"
    width="100%">
</picture>

| Cohort / Metric | Empirical Result |
| --- | --- |
| Live servers audited | **119** (`82` Cohort 1 + `37` Cohort 2 `401`) |
| Cohort 1 CI pass (`--fail-on high`) | **62.2%** (`51/82`, mean **87.3/100**) |
| Cohort 1 strict (`0` fails) | **45.1%** (`37/82`), `54.9%` failed `>= 1` |
| `stdio` strict pass (`51` hosts) | **66.7%** (`34/51`), p50 **1.4 ms** |
| Keyless HTTP (`31` hosts) | **51.6%** CI (`16/31`), **9.7%** (`3/31`) |
| OAuth `401` (`37` endpoints) | **97.3%** (`36/37` Origin + RFC 9728) |
| Top blockers (#1, #2) | `HTTP-001` **23.2%**, `PROTO-003` **20.7%** |
| Next blockers (#3, #4) | `PROTO-007` **15.9%**, `HTTP-002` **12.2%** |

---

## How `mcpsheriff` Compares

| Feature | `mcpsheriff` | `agent-scan` | `mcp-scanner` | `conformance` |
| --- | --- | --- | --- | --- |
| Zero LLM / offline | Yes (all) | Cloud API | Optional LLM | Yes |
| Local IDE `scan` | 7 clients | Yes | Static rules | No |
| Spec `2026-07-28` | Yes | Partial | No | Yes |
| HTTP Origin/Host/OAuth | Full RFC 9728 | No | Limited | Partial |
| Cross-server shadow | `--live` | Yes | Partial | No |
| Provider Schema Compat | OAI/Ant/Gem | No | No | No |
| Rug-pull `lock`/`verify` | SHA-256 | Pinning | No | No |
| SARIF + Badge + Action | Native `@v1` | JSON | JSON | Exit code |

---

## 29 Deterministic Rules

Run `mcpsheriff list-checks` or open [`docs/rules.md`](docs/rules.md) for rule
anchors and copy-paste remediations.

| Suite | Rule IDs | Coverage |
| --- | --- | --- |
| Config | `MCP-CFG-001`..`005` | Secrets, unpinned runners, HTTP, shells |
| Cross-Server | `MCP-SEC-004` | Duplicate tool & directive shadowing |
| Protocol | `MCP-PROTO-001`..`009` | Handshake, SEP-986, order, stdout |
| Schema | `MCP-SCHEMA-001`..`003` | JSON Schema, provider compat, hints |
| HTTP & Auth | `MCP-HTTP-001`..`006`, `AUTH` | Origin, Host, TLS, RFC 9728 |
| Security | `MCP-SEC-001`..`003`, `DRIFT` | Poisoning, leaks, lockfile |

---

## GitHub Action and CI

Add `normahubcc/mcpsheriff@v1` to `.github/workflows/mcp-audit.yml`:

```yaml
name: MCP Security & Conformance
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  mcpsheriff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: normahubcc/mcpsheriff@v1
        with:
          command: python my_server.py
          fail-on: high
          badge-svg: mcpsheriff-badge.svg
          badge-style: score
          upload-sarif: 'true'
```

Outputs: `score` (`0..100`), `grade` (`A+..F`), `verdict` (`PASS`/`FAIL`),
`json-report`, `sarif-report`, `badge-svg`, and `badge-shields-json`.

---

## Responsible Use & Security

- `--active-security` (`MCP-SEC-003`) is disabled by default; run it only
  against servers and endpoints you own or have explicit permission to test.
- Never share `.mcp.json` secrets in bug reports or screenshots.
- Security policy: [`SECURITY.md`](SECURITY.md) · Contributing:
  [`CONTRIBUTING.md`](CONTRIBUTING.md) · Changelog: [`CHANGELOG.md`](CHANGELOG.md).

[b-pypi]: https://img.shields.io/pypi/v/mcpsheriff?color=22c55e&label=PyPI
[u-pypi]: https://pypi.org/project/mcpsheriff/
[b-ci]: https://github.com/normahubcc/mcpsheriff/actions/workflows/ci.yml/badge.svg
[u-ci]: https://github.com/normahubcc/mcpsheriff/actions/workflows/ci.yml
[b-lb]: https://img.shields.io/badge/Leaderboard-119%20Live%20Servers-7b48e8
[u-lb]: https://normahubcc.github.io/mcpsheriff/
[b-ghcr]: https://img.shields.io/badge/GHCR-mcpsheriff%3Av1.2.0-2496ed
[u-ghcr]: https://ghcr.io/normahubcc/mcpsheriff
[b-lic]: https://img.shields.io/badge/License-MIT-blue
[u-report]: benchmarks/ecosystem-audit-2026/REPORT.md
