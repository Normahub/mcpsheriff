<!-- mcp-name: io.github.normahubcc/mcpsheriff -->
<div align="center">

<h1>mcpsheriff</h1>

**English** · [Русский](https://github.com/normahubcc/mcpsheriff/blob/main/README.ru.md) · [简体中文](https://github.com/normahubcc/mcpsheriff/blob/main/README.zh-CN.md)

<p>
  <strong>Deterministic, zero-LLM offline security &amp; conformance auditor for MCP servers, IDE configs, AI agent skills &amp; hooks, OAuth 2.1 RFC 9728 endpoints, and SHA-256 rug-pull lockfiles.</strong>
  <br>
  <sub>Open-source (MIT) by <a href="https://github.com/normahubcc"><strong>Norma</strong></a>.</sub>
</p>

<p>
  <a href="https://pypi.org/project/mcpsheriff/"><img src="https://img.shields.io/pypi/v/mcpsheriff?style=flat-square&logo=pypi&logoColor=white&color=3B82F6" alt="PyPI Version"></a>
  <a href="https://github.com/marketplace/actions/mcpsheriff-mcp-skills-hooks-security-auditor"><img src="https://img.shields.io/badge/GitHub%20Marketplace-Action%20v2-2088FF?style=flat-square&logo=githubactions&logoColor=white" alt="GitHub Marketplace Action"></a>
  <a href="https://github.com/normahubcc/mcpsheriff/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/normahubcc/mcpsheriff/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI" alt="CI Status"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/normahubcc/mcpsheriff"><img src="https://img.shields.io/ossf-scorecard/github.com/normahubcc/mcpsheriff?style=flat-square&label=OpenSSF%20Scorecard" alt="OpenSSF Scorecard"></a>
  <a href="https://github.com/normahubcc/mcpsheriff/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-64748B?style=flat-square" alt="MIT License"></a>
</p>

<p>
  <a href="#quick-start">Quick Start</a> ·
  <a href="#why-mcpsheriff">Why mcpsheriff</a> ·
  <a href="#when-to-use-what">Comparison</a> ·
  <a href="#2026-live-ecosystem-audit-117-servers">117-Server Audit</a> ·
  <a href="#complete-40-rule-catalog">40 Rules</a> ·
  <a href="#limitations--non-goals">Limitations</a> ·
  <a href="https://normahubcc.github.io/mcpsheriff/">Live Hub</a>
</p>

</div>

## Quick Start

```bash
# Static-safe scan of IDE MCP configs, AI skills & hooks (zero code executed, 0 LLM calls)
uvx mcpsheriff scan --compliance owasp-mcp
```

<div align="center">
  <img src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/demo.gif" alt="mcpsheriff v2.0.5 demo: offline scan with OWASP Top 10, secret-redacted --fix diff, and v3 rug-pull verification" width="96%">
</div>

```bash
# Preview secret-redacted auto-fixes (plaintext tokens -> ${ENV_VAR}, http -> https)
uvx mcpsheriff scan --fix --dry-run

# Export offline interactive HTML report + SARIF 2.1.0 for GitHub Code Scanning
uvx mcpsheriff scan --html audit.html --sarif results.sarif

# Audit a live stdio or Streamable HTTP MCP server (wire protocol + OAuth 2.1 + security)
uvx mcpsheriff run -- python server.py
uvx mcpsheriff run --http https://mcp.example.com/mcp

# Lock tool/prompt/resource/instruction SHA-256 hashes (v3) to block rug-pulls in CI
uvx mcpsheriff lock --file mcp.lock.json -- python server.py
uvx mcpsheriff verify --file mcp.lock.json -- python server.py
```

> **Using an AI coding agent (Claude Code, Cursor, Codex, OpenCode, Windsurf)?**
> Run `uvx mcpsheriff scan --no-global --json -` to emit machine-readable JSON on stdout (`~1–2 ms` scan engine, `~130 ms` warm CLI) with zero code execution and zero API keys. You can also connect `mcpsheriff mcp-serve` (workspace-jailed, read-only by default) or load [skills/mcpsheriff/SKILL.md](https://github.com/normahubcc/mcpsheriff/blob/main/skills/mcpsheriff/SKILL.md) and [CLAUDE.md](https://github.com/normahubcc/mcpsheriff/blob/main/CLAUDE.md).

---

## Why mcpsheriff

Modern AI workspaces combine third-party MCP servers, markdown `SKILL.md` / `.cursor/rules` instructions, lifecycle
hooks, and remote Streamable HTTP endpoints. A single leaked token, unpinned `npx -y` package, poisoned skill file,
or permissive `Bash(*)` hook grants an attacker workstation-wide access.

<table>
  <tr>
    <td width="33%" valign="top">
      <img src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/icon-secrets.svg" width="36" height="36" alt="Secrets and Config Risk">
      <h4>Leaked Secrets &amp; Unpinned Runtimes</h4>
      Plaintext tokens in <code>.mcp.json</code> / <code>claude_desktop_config.json</code>, unpinned
      <code>npx -y</code> / <code>uvx</code> runners, and silent schema/metadata rug-pulls across upgrades.
    </td>
    <td width="33%" valign="top">
      <img src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/icon-skills.svg" width="36" height="36" alt="Agent Skills and Hooks Risk">
      <h4>Poisoned Skills &amp; Wildcard Hooks</h4>
      Prompt injections, bidi/invisible Unicode, exfiltration chains, obfuscated payloads, and
      <code>Bash(*)</code> auto-approve rules inside <code>SKILL.md</code>, <code>.cursor/rules</code>, and <code>settings.json</code>.
    </td>
    <td width="33%" valign="top">
      <img src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/icon-http.svg" width="36" height="36" alt="HTTP and OAuth Conformance Risk">
      <h4>Wire Spec &amp; HTTP/OAuth Gaps</h4>
      Across 80 full-conformance live MCP servers, <strong>51.2%</strong> (`41/80`) failed at least one strict conformance or CORS check, while
      <strong>97.3%</strong> (`36/37` endpoints; `33/34` unique domains) of enterprise OAuth 2.1 endpoints served valid RFC 9728 metadata.
    </td>
  </tr>
</table>

`mcpsheriff` enforces 40 deterministic rules (plus `MCP-CFG-000` config diagnostics) across the MCP wire protocol (`2026-07-28` / `2025-11-25`), Streamable HTTP, OAuth 2.1 RFC 9728, IDE configs, AI skills and hooks, custom YAML policies, and opt-in OSV.dev CVE lookups. It runs 100% offline with zero LLM calls and deterministic CI exit codes (`0` pass, `1` findings above threshold, `2` operational error), mapping findings to OWASP MCP Top 10, MITRE ATLAS, and CWE across terminal tables, JSON, SARIF 2.1.0, Markdown, and offline single-file HTML reports (`--html`).

For remediation, `mcpsheriff scan --fix --dry-run` rewrites plaintext secrets (`MCP-CFG-001`) to `${ENV_VAR}` placeholders and upgrades remote `http://` endpoints (`MCP-CFG-003`) to `https://` using atomic `0600` `.mcpsheriff.bak` backups and secret-redacted diffs. Its workspace-jailed MCP server (`mcpsheriff mcp-serve`) exposes 4 read-only auditing tools (`audit_local_configs`, `audit_mcp_server`, `audit_skill_file`, `list_security_rules`), with subprocess execution and private-IP HTTP disabled unless explicitly opted in.

Export a standalone, offline, searchable dark/light HTML dashboard with `--html audit.html`:

<div align="center">
  <img src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/html-dashboard-preview.png" alt="mcpsheriff v2.0.5 offline interactive HTML security report" width="96%">
</div>

### Install Options

| Method | Command / Source |
| :--- | :--- |
| **uvx (zero-install)** | `uvx mcpsheriff scan` |
| **pipx / pip** | `pipx install mcpsheriff` or `pip install mcpsheriff` |
| **Homebrew** | `brew install normahubcc/tap/mcpsheriff` |
| **Standalone Binaries (SLSA + SHA256SUMS)** | Linux (`x64`, `arm64`), macOS (`arm64`), Windows (`x64`) (unsigned OS binaries; verify via `SHA256SUMS` or `gh attestation verify` in [Releases](https://github.com/normahubcc/mcpsheriff/releases/tag/v2.0.5)) |
| **Docker / GHCR** | `docker run --rm -v "$PWD:/workspace:ro" ghcr.io/normahubcc/mcpsheriff:2.0.5 scan --no-global /workspace` |
| **GitHub Action** | `uses: normahubcc/mcpsheriff@v2` (isolated venv, SARIF + PR comment bot) |
| **Claude Code Plugin** | `/plugin marketplace add normahubcc/mcpsheriff` then `/plugin install mcpsheriff@normahub-mcpsheriff` (requires `uv`/`uvx`) |
| **MCP Server Mode** | `mcpsheriff mcp-serve` (workspace-jailed, read-only by default) |

> **Tip:** Prefer scripted binary installation verified against `SHA256SUMS`? Download, inspect, and run [docs/install.sh](https://github.com/normahubcc/mcpsheriff/blob/main/docs/install.sh):
> `curl -fsSLO https://normahubcc.github.io/mcpsheriff/install.sh && less install.sh && sh install.sh --version 2.0.5`.

---

## When to Use What

`mcpsheriff` is designed to complement cloud/LLM-assisted scanners as a fast, deterministic, air-gapped CI gate and live wire-protocol auditor:

| Capability | **mcpsheriff v2.0.5** | NVIDIA/SkillSpector | snyk/agent-scan | cisco/mcp-scanner | affaan-m/agentshield |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Zero-LLM / Air-gapped default** | **Yes (100% offline)** | Static + optional LLM | Cloud API | Optional LLM / VT | Optional Opus mode |
| **Live MCP Wire Protocol (`2026-07-28`)** | **Yes (23 rules)** | No | No | Partial | No |
| **HTTP Origin &amp; OAuth 2.1 RFC 9728** | **Yes** | No | No | No | No |
| **AI Skills (`SKILL.md`, `.cursor/rules`)** | **Yes (6 rules)** | Yes (static + behavioral) | Yes | Yes (YARA / LLM) | Yes (Claude) |
| **IDE MCP Configs (7 clients)** | **Yes (6 rules)** | No | Yes | Yes | Partial (Claude) |
| **IDE Hooks &amp; Wildcard Perms** | **Yes (3 rules)** | No | Partial | No | Yes |
| **Rug-Pull Lockfiles (`lock`/`verify` v3)** | **Yes (SHA-256)** | No | Partial (pinning) | No | No |
| **Safe `--fix` with `0600` backups** | **Yes** | No | No | No | Partial |
| **Policy + Expiring Baseline (`--baseline`)** | **Yes** | Yes (`--baseline`) | No | No | No |
| **Built-in MCP Server** | **Yes (4 tools)** | Yes (optional) | No | No | No |
| **CI Exports** | **SARIF · HTML · PR Bot** | JSON · SARIF · HTML | JSON | JSON · Table | Markdown |
| **License** | **MIT** | Apache-2.0 | Apache-2.0 | Apache-2.0 | MIT |

---

## 2026 Live Ecosystem Audit (117 Servers)

We ran `mcpsheriff` passively (`--timeout 15s`, deduplicated worker subdomains, never `--active-security`) against **117 live real-world MCP servers** (from `131` candidates): **80** full-conformance servers (`51` stdio + `29` keyless Streamable HTTP) plus **37** enterprise OAuth 2.1 RFC 9728 endpoints (`34` unique domains).

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/benchmark-2026-light.png">
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/benchmark-2026-dark.png">
    <img alt="mcpsheriff 2026 Live Ecosystem Audit: 117 Servers" src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/benchmark-2026-dark.png" width="96%">
  </picture>
</div>

| Cohort | Audited | Strict Pass | CI Pass (`--fail-on high`) | Key Empirical Finding |
| :--- | :---: | :---: | :---: | :--- |
| **Full Conformance (All)** | `80` | `39` (`48.8%`) | `55` (`68.8%`) | Mean score `89.3/100`; median `tools/list`: `0.5 ms` (stdio), `379.1 ms` (HTTP). |
| **Stdio Servers (npm + PyPI)** | `51` | `34` (`66.7%`) | `35` (`68.6%`) | Stdio high-severity failures: `MCP-PROTO-003` (`9`), `MCP-PROTO-007` (`4`), `MCP-PROTO-006` (`4`), `MCP-PROTO-004` (`3`). |
| **Keyless Streamable HTTP** | `29` | `5` (`17.2%`) | `20` (`69.0%`) | `MCP-HTTP-001`: `12` pass, **`0` crit/high** Origin bugs, `1` medium CORS block, `15` low public CORS, `1` error; `MCP-HTTP-002`: `8/29`; `MCP-PROTO-003`: `8/29`. |
| **Enterprise OAuth 2.1 (`401`)** | `37` | `36` (`97.3%`) | `-` | `36/37` endpoints (`33/34` unique domains) pass HTTPS + `Origin` guard + RFC 9728 metadata. |

Artifacts and methodology:

- [Interactive Hub &amp; Leaderboard](https://normahubcc.github.io/mcpsheriff/)
- [Pre-Rendered 2026 Report (HTML)](https://normahubcc.github.io/mcpsheriff/state-of-mcp-security-2026/)
- [2026 Whitepaper (PDF)](https://github.com/normahubcc/mcpsheriff/blob/main/docs/reports/state-of-mcp-security-2026.pdf)
- [Empirical Precision Audit (`evals/`)](https://github.com/normahubcc/mcpsheriff/blob/main/docs/FALSE_POSITIVE_AUDIT.md) (`20/20`, `0.0%` FPR)
- [Raw Dataset &amp; Methodology](https://github.com/normahubcc/mcpsheriff/tree/main/benchmarks/ecosystem-audit-2026)

---

## Complete 40-Rule Catalog

Security, HTTP/Origin, skill, hook, supply-chain, and policy rules map to **OWASP MCP Top 10**, **MITRE ATLAS** (`AML.T0051` / `AML.T0010` only where applicable), and **CWE** (pure wire-protocol and schema linters map strictly to CWE). Every rule also carries **NIST AI RMF 1.0** subcategory mappings, surfaced via `--compliance nist-ai-rmf`. Direct remediation docs are at [docs/rules.md](https://github.com/normahubcc/mcpsheriff/blob/main/docs/rules.md) and [normahubcc.github.io/mcpsheriff/rules/](https://normahubcc.github.io/mcpsheriff/rules/).

<details>
<summary><strong>Click to expand all 40 rules (+ MCP-CFG-000 config parse diagnostic)</strong></summary>

| Category | Rules | Highlights | OWASP MCP |
| :--- | :---: | :--- | :--- |
| **Wire Protocol (`MCP-PROTO-001..009`)** | `9` | Handshake `2026-07-28`, SEP-986 names, unknown tool `-32602`, resources/templates, prompts, stdout hygiene, recovery, latency, prompt-cache determinism | `MCP10` (`004`) |
| **Schema (`MCP-SCHEMA-001..003`)** | `3` | Draft 2020-12/07 schema check, OpenAI/Anthropic/Gemini compatibility, `ToolAnnotations` consistency | `MCP02`, `MCP03` |
| **Streamable HTTP (`MCP-HTTP-001..006`)** | `6` | `Origin` &amp; CORS guard, `Host` header DNS-rebinding guard, `MCP-Protocol-Version`, notification status, `Mcp-Session-Id` hygiene, remote TLS | `MCP01`, `MCP07` |
| **OAuth 2.1 (`MCP-AUTH-001`)** | `1` | HTTP `401` `WWW-Authenticate` + RFC 9728 Protected Resource Metadata validation (with SSRF guard) | `MCP07` |
| **Live Tool/Resource Security (`MCP-SEC-001..003`)** | `3` | Poisoned tool descriptions &amp; invisible Unicode, secret/stacktrace leaks, `--active-security` traversal probe | `MCP01`, `MCP03`, `MCP05`, `MCP06`, `MCP10` |
| **Rug-Pull Lockfile (`MCP-DRIFT-001`)** | `1` | SHA-256 v3 lockfiles covering tools, `inputSchema`, titles, prompts, `arguments`, resource templates &amp; instructions | `MCP03`, `MCP04` |
| **IDE Configs &amp; Shadowing (`MCP-CFG-001..005`, `MCP-SEC-004`)** | `6` | Plaintext credentials, unpinned `npx`/`uvx`/`pipx`/`docker`, cleartext `http://`, shell/root mounts, duplicate names, cross-server shadowing (+ `MCP-CFG-000` parse diagnostic) | `MCP01`, `MCP02`, `MCP03`, `MCP04`, `MCP05`, `MCP07`, `MCP09` |
| **AI Skills &amp; Rules (`MCP-SKILL-001..006`)** | `6` | Prompt injection &amp; hidden Unicode, `curl \| bash`, SSH/env exfiltration, embedded keys, base64 obfuscation, untrusted index/HTTP installs | `MCP01`, `MCP04`, `MCP05`, `MCP06`, `MCP10` |
| **IDE Hooks &amp; Perms (`MCP-HOOK-001..003`)** | `3` | `$TOOL_INPUT` command injection, `Bash(*)` / `Bash(curl:*)` / `mcp__*` / `bypassPermissions` wildcards, `/tmp` or remote scripts | `MCP02`, `MCP04`, `MCP05` |
| **Supply Chain &amp; Policy (`MCP-SUPPLY-001`, `MCP-POLICY-001`)** | `2` | Opt-in OSV.dev CVE lookup (`--check-cve`) and custom YAML/JSON/TOML policies (`--rules`) | `MCP02`, `MCP04`, `MCP08` |

Run `mcpsheriff list-checks` for exact rule severities and compliance tags.

</details>

---

## Integrations &amp; CI

<details>
<summary><strong>GitHub Actions (Isolated Venv + Sticky PR Comment Bot + Opt-in SARIF)</strong></summary>

```yaml
name: MCP Security Audit
on: [push, pull_request]

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  mcpsheriff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: normahubcc/mcpsheriff@v2
        with:
          mode: scan
          args: '--no-global'
          compliance: owasp-mcp
          # rules: examples/custom-rules/corporate-policy.yaml
          html-file: mcpsheriff-report.html
          sarif-file: mcpsheriff.sarif
          comment-pr: 'true'
          upload-sarif: 'false'  # set 'true' if GitHub Code Scanning / GHAS is active
          fail-on: high
```

</details>

<details>
<summary><strong>Built-in Read-Only MCP Server (Claude Code · Cursor · OpenCode · Windsurf)</strong></summary>

Exposes 4 workspace-jailed auditing tools (`audit_local_configs`, `audit_mcp_server`, `audit_skill_file`, `list_security_rules`). Pass `--allow-exec`, `--allow-private-http`, `--allow-global`, or `--workspace <dir>` only when explicitly needed:

```json
{
  "mcpServers": {
    "mcpsheriff": {
      "command": "uvx",
      "args": ["mcpsheriff@2.0.5", "mcp-serve"]
    }
  }
}
```

</details>

<details>
<summary><strong>Custom YAML Policy (--rules) &amp; Expiring Baseline (--baseline)</strong></summary>

```yaml
version: 1
deny_servers:
  - "untrusted-*"
deny_tools:
  - "shell_exec"
allow_hosts:
  - "*.internal.corp"
rules:
  - id: ORG-NO-PROD-DB
    severity: critical
    target: server_url
    pattern: "prod-db\\.internal"
    message: "Production database MCP servers are disallowed in developer workstations."
```

```bash
mcpsheriff scan --rules policy.yaml --write-baseline .mcpsheriff-baseline.json
mcpsheriff scan --rules policy.yaml --baseline .mcpsheriff-baseline.json --fail-on high
```

</details>

<details>
<summary><strong>pre-commit Hook, GitLab CI &amp; Examples</strong></summary>

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/normahubcc/mcpsheriff
    rev: v2.0.5
    hooks:
      - id: mcpsheriff-scan
```

See all 7 syntax-checked recipes in [examples/](https://github.com/normahubcc/mcpsheriff/tree/main/examples).

</details>

---

## Limitations & Non-Goals

- No semantic LLM or inter-procedural taint analysis: `mcpsheriff` is intentionally zero-LLM and deterministic (`~1-2 ms` scan engine). It catches known secret, unpinned-runner, transport, OAuth, drift, skill-injection, and wildcard-hook classes, not novel obfuscated application logic that requires deep semantic code review.
- Not a runtime sandbox or eBPF containment layer: `mcpsheriff` audits configs, markdown skills, hooks, and MCP wire contracts pre-flight or in CI. It does not isolate a running server's syscalls or egress traffic; pair it with containers, least-privilege tokens, and network egress controls.
- `--active-security` is strictly opt-in: path-traversal resource probes (`MCP-SEC-003`) are disabled by default across `run`, `mcp-serve`, and the 117-server ecosystem audit. Only enable `--active-security` against servers you own or have explicit authorization to test.
- Static and live boundary guarantees: `mcpsheriff scan` never executes third-party server binaries unless `--live` (`MCP-SEC-004` shadowing) is passed; `--check-cve` (OSV.dev) is also opt-in so default scans make zero external network requests. Empirical `0.0%` FPR (`20/20`) applies to the checked-in `evals/` benchmark; noisy org-specific skill packs can be scoped with `--baseline` or `--rules`.

---

## Contributing &amp; Trust Model

`mcpsheriff scan` stays static-safe by default (`512 KiB` / `250` file limits, workspace symlink escape blocking, no server execution without `--live`), passes terminal, JSON, SARIF, Markdown, HTML, `mcp-serve`, and `--fix` diffs through `SecretRedactor`, and ships through a verifiable supply chain (OIDC Trusted Publishing to PyPI and the Official MCP Registry, multi-stage pinned-digest GHCR container, `SHA256SUMS`, SLSA build provenance, OpenSSF Scorecard, CodeQL, and SHA-pinned CI actions).

Governance &amp; citation: [CONTRIBUTING.md](https://github.com/normahubcc/mcpsheriff/blob/main/CONTRIBUTING.md) · [ROADMAP.md](https://github.com/normahubcc/mcpsheriff/blob/main/ROADMAP.md) · [SECURITY.md](https://github.com/normahubcc/mcpsheriff/blob/main/SECURITY.md) · [CHANGELOG.md](https://github.com/normahubcc/mcpsheriff/blob/main/CHANGELOG.md) · [CITATION.cff](https://github.com/normahubcc/mcpsheriff/blob/main/CITATION.cff)

<div align="center">
  <br>
  <sub>Maintained by <a href="https://github.com/normahubcc">Norma (@normahubcc)</a> · MIT License</sub>
</div>
