# mcpsheriff Public Roadmap

This roadmap tracks shipped capabilities and planned milestones for `mcpsheriff`. Have an idea for a deterministic
rule, compliance mapping, or IDE integration? Open a
[Rule Request](https://github.com/normahubcc/mcpsheriff/issues/new?template=rule_request.yml) or join
[GitHub Discussions](https://github.com/normahubcc/mcpsheriff/discussions).

## Shipped — `v1.2.0` (Foundation)

- Live MCP wire-protocol auditor (`stdio` + Streamable HTTP) for `2025-11-25` & `2026-07-28`
- Offline IDE MCP config scanner (`MCP-CFG-001..005`, `MCP-SEC-004`) across 7 AI IDEs
- Rug-pull SHA-256 lockfiles (`mcpsheriff lock` / `verify`)
- Streamable HTTP origin/session security (`MCP-HTTP-001..006`) & OAuth 2.1 RFC 9728 (`MCP-AUTH-001`)
- Live Ecosystem Audit & GitHub Pages Leaderboard

## Shipped — `v2.0.0` (Complete Offline Agentic Security Platform)

- **40 Deterministic Rules** covering MCP wire protocol, IDE configs, AI agent skills (`SKILL.md`, `.cursor/rules`,
  `CLAUDE.md`, `AGENTS.md`, `copilot-instructions.md`), IDE hooks & wildcard permissions, supply chain, and policies
- **OWASP MCP Top 10 + MITRE ATLAS + CWE** compliance tags in CLI, JSON, SARIF 2.1.0, and HTML reports
- **Safe Auto-Fix (`--fix --dry-run`)** with `0600` `.mcpsheriff.bak` backups and secret-redacted diffs
- **Custom Corporate Policy Engine (`--rules policy.yaml`)** + **Expiring Baseline Suppression (`--baseline`)**
- **Opt-In OSV.dev Supply-Chain CVE Lookup (`--check-cve`)**
- **Offline Interactive HTML Security Dashboard (`--html`)**
- **Built-in Read-Only MCP Server (`mcpsheriff mcp-serve`)** & **Claude Code Plugin**
- **GitHub Action v2** with sticky PR Comment Bot (`comment-pr: 'true'`) + `pre-commit` hooks + Homebrew Tap + Shell
  installer + SLSA Build Provenance

## Next — `v2.1.0` (Q1 2027)

- **VS Code / Cursor Extension** with inline diagnostics for `.mcp.json`, `SKILL.md`, and `.claude/settings.json`
- **Multi-Server Tool Graph Analysis**: detect cross-server data-flow chains (e.g., `filesystem.read` ->
  `http.post` exfiltration path risk scoring)
- **Additional Compliance Presets**: `--compliance nist-ai-rmf` and `--compliance eu-ai-act`
- **Official MCP Registry Listing**: automated publishing of `server.json` for `io.github.normahubcc/mcpsheriff`
- **Automated Weekly Benchmark Expansion**: expand passive live index from 119 -> 250+ public MCP servers

## Future — `v2.2.0` & Beyond

- **SBOM Generation (CycloneDX / SPDX)** for discovered MCP server packages and pinned versions
- **Policy Packs Repository**: community-maintained YAML policy packs for FinTech, Healthcare, and Defense teams
- **Deterministic Replay Capture**: record anonymized JSON-RPC transcripts for offline CI regression testing
