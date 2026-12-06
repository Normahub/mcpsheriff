<div align="center">

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.png">
  <img alt="mcpsheriff v2.0.0 — Zero-LLM MCP, Skills, Hooks & OAuth 2.1 Security Auditor" src="docs/assets/hero-dark.png" width="100%">
</picture>

<br>

**English** · [简体中文](README.zh-CN.md)

<p>
  <strong>The deterministic, zero-LLM security &amp; conformance auditor for Model Context Protocol (MCP) servers, IDE configs, AI agent skills &amp; hooks, OAuth 2.1 RFC 9728 endpoints, and rug-pull lockfiles.</strong>
  <br>
  <sub>Open-source by <a href="https://normahub.cc"><strong>Norma</strong></a> — unified multi-model AI gateway &amp; MCP developer tooling.</sub>
</p>

<p>
  <a href="https://pypi.org/project/mcpsheriff/"><img src="https://img.shields.io/pypi/v/mcpsheriff?style=for-the-badge&logo=pypi&logoColor=white&color=3B82F6" alt="PyPI Version"></a>
  <a href="https://github.com/normahubcc/mcpsheriff/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/normahubcc/mcpsheriff/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=CI" alt="CI Status"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/normahubcc/mcpsheriff"><img src="https://img.shields.io/ossf-scorecard/github.com/normahubcc/mcpsheriff?style=for-the-badge&label=OpenSSF%20Scorecard" alt="OpenSSF Scorecard"></a>
  <a href="https://normahubcc.github.io/mcpsheriff/"><img src="https://img.shields.io/badge/Live_Audit_Hub-119_Servers-22C55E?style=for-the-badge&logo=githubpages&logoColor=white" alt="Live Audit Hub"></a>
  <a href="https://github.com/normahubcc/mcpsheriff/pkgs/container/mcpsheriff"><img src="https://img.shields.io/badge/GHCR-v2.0.1-8B5CF6?style=for-the-badge&logo=docker&logoColor=white" alt="GHCR Container"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-64748B?style=for-the-badge" alt="MIT License"></a>
</p>

<p>
  <a href="#quick-start">Quick Start</a> ·
  <a href="#why-mcpsheriff">Why mcpsheriff</a> ·
  <a href="#how-mcpsheriff-compares">Comparison</a> ·
  <a href="#2026-live-ecosystem-audit-119-servers">119-Server Audit</a> ·
  <a href="#complete-40-rule-catalog">40 Rules</a> ·
  <a href="#integrations--ci">CI &amp; MCP Server</a> ·
  <a href="#norma-open-source-ecosystem">Norma Ecosystem</a> ·
  <a href="https://normahubcc.github.io/mcpsheriff/">Live Hub</a>
</p>

</div>

> [!NOTE]
> **Are you an AI coding agent (Claude Code, Cursor, Codex, OpenCode, Windsurf)?**
> Run `uvx mcpsheriff scan --json` to audit this workspace's MCP configs, skills, and hooks in `< 50ms` with zero
> code execution and zero API keys. Install `mcpsheriff mcp-serve` as an MCP server (4 read-only tools) or load
> [skills/mcpsheriff/SKILL.md](skills/mcpsheriff/SKILL.md) and [CLAUDE.md](CLAUDE.md).

---

## Why mcpsheriff

AI coding environments now assemble untrusted MCP servers, markdown `SKILL.md` / `.cursor/rules` instructions,
lifecycle hooks, and remote Streamable HTTP endpoints in a single workspace. One leaked token, unpinned `npx`
server, poisoned tool schema, or `curl | bash` instruction gives an attacker full developer-machine access.

<table>
  <tr>
    <td width="33%" valign="top">
      <img src="docs/assets/icon-secrets.svg" width="36" height="36" alt="Secrets and Config Risk">
      <h4>Leaked Secrets &amp; Unpinned Runtimes</h4>
      Plaintext tokens in <code>.mcp.json</code> / <code>claude_desktop_config.json</code>, unpinned
      <code>npx -y</code> / <code>uvx</code> supply-chain triggers, and silent tool rug-pulls between releases.
    </td>
    <td width="33%" valign="top">
      <img src="docs/assets/icon-skills.svg" width="36" height="36" alt="Agent Skills and Hooks Risk">
      <h4>Poisoned Skills &amp; Wildcard Hooks</h4>
      Prompt injections, invisible Unicode directives, credential exfiltration, and <code>Bash(*)</code> auto-approve
      rules hiding in <code>SKILL.md</code>, <code>.cursor/rules</code>, <code>CLAUDE.md</code>, and
      <code>settings.json</code>.
    </td>
    <td width="33%" valign="top">
      <img src="docs/assets/icon-http.svg" width="36" height="36" alt="HTTP and OAuth Conformance Risk">
      <h4>Broken MCP Wire &amp; OAuth Security</h4>
      In our live audit of 119 servers, <strong>54.9%</strong> failed strict conformance and
      <strong>61.3%</strong> of public Streamable HTTP endpoints lacked <code>Origin</code> DNS-rebinding checks.
    </td>
  </tr>
</table>

**`mcpsheriff v2.0.0`** fixes all three in one fast, offline, deterministic binary:

- **40 deterministic rules** across MCP protocol (`2026-07-28` / `2025-11-25`), Streamable HTTP, OAuth 2.1 RFC 9728,
  IDE configs, AI skills & hooks, custom YAML policies, and opt-in OSV.dev CVEs.
- **Zero LLM calls & 100% offline by default** — never sends your configs, skills, or tool schemas to third-party APIs;
  guaranteed reproducible CI exit codes (`0` pass, `1` findings, `2` error).
- **OWASP MCP Top 10 + MITRE ATLAS + CWE compliance** built into CLI tables, SARIF 2.1.0, JSON, Markdown, and
  self-contained interactive HTML dashboards (`--html`).
- **Safe auto-fix (`--fix --dry-run`)** — rewrites plaintext credentials to `${ENV_VAR}` placeholders and upgrades
  cleartext `http://` endpoints to `https://` with `0600` `.mcpsheriff.bak` backups and secret-redacted diffs.
- **Built-in MCP Server (`mcpsheriff mcp-serve`) & Claude Code Plugin** — scores **`100/100 (A+)`** under its own
  wire-protocol audit.

---

## See It in Action

<div align="center">
  <img src="docs/assets/demo.gif" alt="mcpsheriff v2.0.0 live demo: scan with OWASP matrix, --fix --dry-run diff, and 100/100 A+ dogfooding run" width="96%">
</div>

<br>

Generate a shareable, zero-dependency, dark/light interactive HTML audit dashboard with search, severity filters,
and OWASP/ATLAS/CWE tags using `--html report.html`:

<div align="center">
  <img src="docs/assets/html-dashboard-preview.png" alt="mcpsheriff v2.0.0 offline interactive HTML security report" width="96%">
</div>

---

## Quick Start

Zero-install via `uvx` (recommended):

```bash
# 1. Static-safe audit of IDE MCP configs + AI skills + IDE hooks (no code executed)
uvx mcpsheriff scan --compliance owasp-mcp

# 2. Preview safe auto-remediation diffs (plaintext secrets -> ${ENV_VAR}, http -> https)
uvx mcpsheriff scan --fix --dry-run

# 3. Export an offline interactive HTML dashboard + SARIF 2.1.0 for GitHub Code Scanning
uvx mcpsheriff scan --html audit.html --sarif results.sarif

# 4. Audit a live stdio or Streamable HTTP MCP server (wire protocol + OAuth 2.1 + security)
uvx mcpsheriff run -- uvx mcpsheriff mcp-serve
uvx mcpsheriff run --http https://mcp.example.com/mcp

# 5. Lock tool/prompt/resource SHA-256 fingerprints to block rug-pulls in CI
uvx mcpsheriff lock --file mcp.lock.json -- python server.py
uvx mcpsheriff verify --file mcp.lock.json -- python server.py
```

### Install Anywhere

| Method | Command |
| :--- | :--- |
| **uvx (zero-install)** | `uvx mcpsheriff scan` |
| **Shell installer** | `curl -fsSL https://normahubcc.github.io/mcpsheriff/install.sh \| sh` |
| **pip / pipx** | `pipx install mcpsheriff` or `pip install mcpsheriff` |
| **Homebrew** | `brew install normahubcc/tap/mcpsheriff` |
| **Docker / GHCR** | `docker run --rm -v "$PWD:/work:ro" ghcr.io/normahubcc/mcpsheriff:2.0.1 scan --no-global /work` |
| **GitHub Action** | `uses: normahubcc/mcpsheriff@v2` (SARIF + sticky PR Comment Bot) |
| **Claude Code Plugin** | `/plugin marketplace add normahubcc/mcpsheriff` |
| **MCP Server Mode** | `mcpsheriff mcp-serve` (stdio MCP server, 4 read-only tools) |

---

## Architecture

```mermaid
flowchart LR
  subgraph Inputs["Workspace & Runtime Targets"]
    A1["IDE MCP Configs\nClaude · Cursor · VS Code\nWindsurf · Codex"]
    A2["AI Skills & Hooks\nSKILL.md · .cursor/rules\nCLAUDE.md · settings.json"]
    A3["Live MCP Servers\nstdio · Streamable HTTP\nOAuth 2.1 RFC 9728"]
  end

  subgraph Engine["mcpsheriff v2.0.0 (Zero-LLM · 100% Offline)"]
    E1["40 Deterministic Rules\nOWASP MCP Top 10 · ATLAS · CWE"]
    E2["Custom YAML Policy & Baseline\n--rules · --baseline · TTL"]
    E3["Opt-In OSV.dev CVE Lookup\n--check-cve"]
    E4["Rug-Pull Lockfile Engine\nmcp.lock.json SHA-256"]
  end

  subgraph Outputs["Actionable Outputs"]
    O1["Terminal & OWASP Matrix"]
    O2["Interactive HTML Dashboard"]
    O3["SARIF 2.1.0 & PR Bot"]
    O4["Safe --fix Diffs (0600 bak)"]
    O5["mcpsheriff mcp-serve"]
  end

  A1 & A2 & A3 --> E1
  E1 --> E2 --> E3 --> E4
  E4 --> O1 & O2 & O3 & O4 & O5
```

---

## How mcpsheriff Compares

| Capability | **mcpsheriff v2.0** | snyk/agent-scan | cisco/mcp-scanner | affaan-m/agentshield | NVIDIA/SkillSpector |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **100% Offline / Zero LLM API keys** | **Yes (default)** | Partial (cloud API) | Optional (LLM judge) | Partial (Opus mode) | Static + LLM |
| **IDE MCP Config Audit (5+ IDEs)** | **Yes** | Yes | Yes | Partial (Claude) | No |
| **AI Skills & Rules (`SKILL.md`, `.cursor/rules`)** | **Yes (6 rules)** | Yes | Yes | Yes (Claude) | Yes |
| **IDE Hooks & Wildcard Permissions** | **Yes (3 rules)** | Partial | No | Yes | No |
| **Live MCP Wire Conformance (`2026-07-28`)** | **Yes (22 rules)** | No | Partial | No | No |
| **Streamable HTTP Origin & OAuth 2.1 RFC 9728** | **Yes** | No | No | No | No |
| **Rug-Pull SHA-256 Lockfile (`lock`/`verify`)** | **Yes** | Partial (pinning) | No | No | No |
| **Safe Auto-Fix with Redacted Diffs (`--fix`)** | **Yes** | No | No | Partial | No |
| **Custom YAML Policy + Expiring Baseline** | **Yes** | No | No | No | No |
| **Built-in MCP Server (`mcp-serve`)** | **Yes (100/100 A+)** | No | No | No | No |
| **SARIF 2.1.0 + Offline Interactive HTML + PR Bot** | **Yes** | JSON | JSON / Table | Markdown | JSON / HTML |
| **License** | **MIT** | Apache-2.0 | Apache-2.0 | MIT | Apache-2.0 |

---

## 2026 Live Ecosystem Audit (119 Servers)

We ran `mcpsheriff` passively against **119 live real-world MCP servers** (`82` full-conformance servers across
`51` stdio + `31` Streamable HTTP endpoints, plus `37` enterprise OAuth 2.1 RFC 9728 gated endpoints).

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/benchmark-2026-light.png">
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmark-2026-dark.png">
    <img alt="mcpsheriff 2026 Live Ecosystem Audit — 119 MCP Servers" src="docs/assets/benchmark-2026-dark.png" width="96%">
  </picture>
</div>

| Cohort | Audited | Strict Pass | Key Empirical Finding |
| :--- | :---: | :---: | :--- |
| **Full Conformance (All)** | `82` | `37` (`45.1%`) | `45/82` (`54.9%`) fail at least one spec or security rule; avg score `87.3/100`. |
| **Stdio Servers** | `51` | `34` (`66.7%`) | Top failures: unknown tool error codes (`MCP-PROTO-003`), stdout pollution (`MCP-PROTO-006`). |
| **Public Streamable HTTP** | `31` | `3` (`9.7%`) | `19/31` (`61.3%`) accept arbitrary cross-origin `Origin` headers (`MCP-HTTP-001` DNS rebinding). |
| **Enterprise OAuth 2.1 (`401`)** | `37` | `36` (`97.3%`) | `36/37` serve valid RFC 9728 Protected Resource Metadata and enforce `Origin` checks. |

- **Interactive Hub & Live Leaderboard:** [normahubcc.github.io/mcpsheriff](https://normahubcc.github.io/mcpsheriff/)
- **2026 Research Whitepaper (PDF):** [docs/reports/state-of-mcp-security-2026.pdf](docs/reports/state-of-mcp-security-2026.pdf)
- **Empirical Precision & False-Positive Audit (`evals/`):** [docs/FALSE_POSITIVE_AUDIT.md](docs/FALSE_POSITIVE_AUDIT.md)
- **Raw Audit Dataset & Methodology:** [benchmarks/ecosystem-audit-2026/](benchmarks/ecosystem-audit-2026/)

---

## Complete 40-Rule Catalog

Every finding maps to **OWASP MCP Top 10**, **MITRE ATLAS**, and **CWE**, and links directly to remediation guidance
in [docs/rules.md](docs/rules.md).

<details>
<summary><strong>Click to expand all 40 deterministic rules (Protocol · Schema · HTTP · Auth · Security · Skills · Hooks · Supply Chain · Policy)</strong></summary>

| Category | Rules | Highlights | OWASP MCP |
| :--- | :---: | :--- | :--- |
| **Protocol (`MCP-PROTO-001..009`)** | `9` | Handshake `2026-07-28`, SEP-986 names, unknown tool JSON-RPC `-32602`, resources/prompts, stdout hygiene, error recovery, latency, prompt-cache determinism | `MCP08` |
| **Schema (`MCP-SCHEMA-001..003`)** | `3` | Valid JSON Schema, cross-provider OpenAI/Anthropic/Gemini compatibility, readOnly/destructive annotations | `MCP02`, `MCP08` |
| **Streamable HTTP (`MCP-HTTP-001..004`)** | `4` | Cross-origin DNS rebinding (`Origin`), `MCP-Protocol-Version` validation, `Accept` negotiation, `Mcp-Session-Id` lifecycle | `MCP07`, `MCP08` |
| **OAuth 2.1 Auth (`MCP-AUTH-001..003`)** | `3` | RFC 9728 Protected Resource Metadata, `WWW-Authenticate` challenge, unauthenticated bypass probe | `MCP01`, `MCP07` |
| **Live Tool Security (`MCP-SEC-001..004`)** | `4` | Tool poisoning & hidden Unicode, cross-server tool shadowing, active command/path/SSRF probes (`--active-security`) | `MCP03`, `MCP05`, `MCP06`, `MCP09` |
| **IDE Configs (`MCP-CFG-001..005`)** | `5` | Plaintext secrets, unpinned `npx`/`uvx`/`docker`, cleartext `http://`, dangerous shell/root mounts, duplicate servers | `MCP01`, `MCP02`, `MCP04`, `MCP07`, `MCP09` |
| **AI Skills & Rules (`MCP-SKILL-001..006`)** | `6` | Prompt injection & invisible chars, `curl \| bash` & reverse shells, `.env`/SSH exfiltration, embedded keys, base64 obfuscation, unpinned/insecure installs | `MCP01`, `MCP04`, `MCP05`, `MCP06` |
| **IDE Hooks & Perms (`MCP-HOOK-001..003`)** | `3` | Hook command injection, `Bash(*)` / `bypassPermissions` wildcards, untrusted `/tmp` or remote scripts | `MCP02`, `MCP04`, `MCP05` |
| **Supply Chain & Policy (`MCP-SUPPLY-001`, `MCP-POLICY-001`)** | `2` | Opt-in OSV.dev batch CVE/GHSA lookup (`--check-cve`) and custom corporate YAML/JSON/TOML policies (`--rules`) | `MCP02`, `MCP04`, `MCP07` |
| **Rug-Pull Lockfile (`verify`)** | `1` | SHA-256 drift detection across tools, input schemas, descriptions, prompts, and resources | `MCP03`, `MCP04`, `MCP08` |

Run `mcpsheriff list-checks` for the complete rule-by-rule table with severities and OWASP tags.

</details>

---

## Integrations & CI

<details>
<summary><strong>GitHub Actions (SARIF Code Scanning + Sticky PR Comment Bot)</strong></summary>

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
          args: '--no-global --compliance owasp-mcp'
          rules: examples/custom-rules/corporate-policy.yaml
          html-file: mcpsheriff-report.html
          sarif-file: mcpsheriff.sarif
          comment-pr: 'true'
          upload-sarif: 'true'
          fail-on: high
```

</details>

<details>
<summary><strong>Built-in MCP Server (Claude Code · Cursor · OpenCode · Windsurf)</strong></summary>

Give your AI coding agent 4 read-only, annotated auditing tools (`scan_workspace`, `verify_lockfile`, `list_rules`,
`explain_rule`) right inside its session:

```json
{
  "mcpServers": {
    "mcpsheriff": {
      "command": "uvx",
      "args": ["mcpsheriff@2.0.1", "mcp-serve"]
    }
  }
}
```

</details>

<details>
<summary><strong>Custom YAML Policy (--rules) &amp; Expiring Baseline (--baseline)</strong></summary>

```yaml
# policy.yaml — enforce org-wide MCP guardrails offline
version: 1
deny_servers:
  - "untrusted-*"
deny_tools:
  - "shell_exec"
allow_hosts:
  - "*.internal.corp"
  - "mcp.github.com"
rules:
  - id: ORG-NO-PROD-DB
    severity: critical
    target: server_url
    pattern: "prod-db\\.internal"
    message: "Production database MCP servers are disallowed in developer workstations."
```

```bash
# Enforce org policy + write/apply expiring baseline for known legacy exceptions
mcpsheriff scan --rules policy.yaml --write-baseline .mcpsheriff-baseline.json
mcpsheriff scan --rules policy.yaml --baseline .mcpsheriff-baseline.json --fail-on high
```

</details>

<details>
<summary><strong>pre-commit Hook &amp; GitLab CI</strong></summary>

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/normahubcc/mcpsheriff
    rev: v2.0.1
    hooks:
      - id: mcpsheriff-scan
```

See all 7 ready-to-copy recipes (GitHub Actions, GitLab CI, pre-commit, Corporate Policy, Baseline, Safe Claude Code
Hook, and Vulnerable Demo Workspace) in [examples/](examples/).

</details>

---

## Security & Trust Model

- **Static-safe by default:** `mcpsheriff scan` reads files with fail-closed size (`512 KiB`) and file-count (`250`)
  limits and never spawns servers or executes scripts unless you explicitly pass `--live`.
- **Automatic secret redaction:** Terminal output, JSON, SARIF, HTML, and `--fix` diffs pass through `SecretRedactor`
  so credentials are masked before hitting stdout or CI logs.
- **Supply-chain verifiable releases:** PyPI packages and GHCR containers ship with `SHA256SUMS`, OIDC Trusted
  Publishing, OpenSSF Scorecard, CodeQL, and SLSA build provenance attestations.
- **Self-audited on every PR:** `.github/workflows/self-scan.yml` runs `mcpsheriff scan`, `evals/run_evals.py`, and
  `mcpsheriff run -- python -m mcpsheriff mcp-serve` (`100/100 A+`) on every commit.

---

## Norma Open-Source Ecosystem

`mcpsheriff` is maintained as open-source software by [Norma](https://normahub.cc) (`normahub.cc`). Looking for unified multi-model routing or ready-to-use MCP tooling alongside offline security auditing?

| Project | Purpose | Links |
| :--- | :--- | :--- |
| **Norma Gateway** | Unified OpenAI-compatible multi-model API (`https://api.normahub.cc/v1`) across Frontier &amp; open-weights models | [normahub.cc](https://normahub.cc) · [Docs](https://normahub.cc/docs) · [Models](https://normahub.cc/models) |
| **`@normahub/mcp-server`** | Official MCP server for multi-model inference &amp; cost comparison — verified **`100/100 (A+)`** by `mcpsheriff` | [GitHub](https://github.com/normahubcc/mcp-server-normahub) · [Guides](https://normahub.cc/guides) |
| **`normahub-vscode-extension`** | Multi-model AI coding assistant &amp; side-by-side comparison inside VS Code / Cursor | [GitHub](https://github.com/normahubcc/normahub-vscode-extension) |
| **`mcpsheriff`** | Zero-LLM MCP, AI skills, IDE hooks &amp; OAuth 2.1 security auditor (this repository) | [Live Hub](https://normahubcc.github.io/mcpsheriff/) · [PyPI](https://pypi.org/project/mcpsheriff/) |

---

## Contributing & Community

Contributions, new deterministic rules, false-positive reports, and ecosystem benchmarks are warmly welcome!

- **Start contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) · [Good First Issues](https://github.com/normahubcc/mcpsheriff/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
- **Governance & roadmap:** [ROADMAP.md](ROADMAP.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md)
- **AI contributor guides:** [CLAUDE.md](CLAUDE.md) · [AGENTS.md](AGENTS.md)

<div align="center">
  <br>
  <sub>Built with care by <a href="https://normahub.cc">Norma</a> (<a href="https://github.com/normahubcc">@normahubcc</a>) · Released under the <a href="LICENSE">MIT License</a></sub>
</div>
