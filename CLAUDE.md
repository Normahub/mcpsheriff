# CLAUDE.md — Guide for AI Coding Agents Working in `mcpsheriff`

This repository implements **`mcpsheriff`**, a deterministic, zero-LLM security and conformance auditor for Model
Context Protocol (MCP) servers, IDE MCP configurations, AI agent skills/rules, IDE lifecycle hooks, and rug-pull
lockfiles.

## Core Design Invariants (Never Violate)

1. **Zero LLM calls & 100% offline by default:** Core rules must NEVER send workspace files, tool schemas, or
   secrets to external LLM APIs. Network calls are strictly opt-in (`--live`, `--http`, `--check-cve`).
2. **Static-safe by default:** `mcpsheriff scan` MUST NEVER spawn child processes or execute discovered server
   commands unless `--live` is explicitly passed. Enforce fail-closed bounds (`512 KiB` per file, `250` files max,
   and workspace symlink containment when `restrict_root` is set).
3. **Zero secret leakage:** Every new output format (terminal, JSON, SARIF, HTML, diffs, `mcp-serve` JSON) MUST pass
   sensitive strings through `mcpsheriff.security.sanitize.SecretRedactor`.
4. **Strict typing & quality gates:** All modules under `mcpsheriff/` must pass `mypy --strict`, `ruff check .`,
   and `pytest --cov=mcpsheriff --cov-fail-under=85`.

## Key Architecture Map

- `mcpsheriff/cli.py` — CLI entry point (`run`, `scan`, `lock`, `verify`, `badge`, `list-checks`, `mcp-serve`, `version`)
- `mcpsheriff/rules/` — Live wire-protocol, schema, HTTP, OAuth 2.1, and tool security rules (`23` rules)
- `mcpsheriff/scanner.py` — Static IDE config discovery (`MCP-CFG-000` parse diagnostic + `MCP-CFG-001..005`, `MCP-SEC-004`)
- `mcpsheriff/skills_scanner.py` — AI skills, rules, and hooks static auditor (`MCP-SKILL-001..006`, `MCP-HOOK-001..003`)
- `mcpsheriff/compliance.py` — OWASP MCP Top 10, MITRE ATLAS (`AML.T0051`/`AML.T0010`), and CWE mapping (`41` entries incl. `MCP-CFG-000`)
- `mcpsheriff/policy.py` — Custom YAML/JSON/TOML policy loader (`MCP-POLICY-001`) and expiring SHA-256 baseline engine
- `mcpsheriff/fixer.py` — Safe config auto-remediation (`--fix`, `--dry-run`) with `O_NOFOLLOW` + atomic `0600` `.mcpsheriff.bak` backups
- `mcpsheriff/supply_chain.py` — Opt-in OSV.dev batch CVE lookup (`MCP-SUPPLY-001`, `--check-cve`)
- `mcpsheriff/mcp_server.py` — Built-in stdio MCP server (`mcpsheriff mcp-serve`), workspace-jailed & read-only by default (`--allow-exec` / `--allow-private-http` / `--allow-global` opt-in)
- `mcpsheriff/reporters/` — Terminal, JSON, SARIF 2.1.0, JUnit XML, Markdown, Badge SVG, and offline Interactive HTML reporters
- `evals/` — Empirical false-positive / true-positive evaluation corpus (`python3 evals/run_evals.py`)

## Standard Verification Commands

```bash
ruff check .
mypy --strict mcpsheriff
pytest --cov=mcpsheriff --cov-report=term-missing --cov-fail-under=85 -q
python3 evals/run_evals.py
mcpsheriff run -- python3 -m mcpsheriff mcp-serve
```

## Adding a New Rule Checklist

1. Assign the next sequential ID (`MCP-PROTO-*`, `MCP-CFG-*`, `MCP-SKILL-*`, `MCP-HOOK-*`, etc.).
2. Add its `RuleSpec` and register its OWASP MCP Top 10 / MITRE ATLAS / CWE entry in `mcpsheriff/compliance.py`.
3. Add its remediation anchor `#<rule-id-lowercase>` to `docs/rules.md`.
4. Add both true-positive and benign false-positive test fixtures in `tests/` and `evals/`.
5. Regenerate `docs/data.json` & static pages (`python3 scripts/build_docs_seo.py`) and update rule count assertions in `tests/test_release_consistency.py`.
