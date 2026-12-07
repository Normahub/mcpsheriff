---
name: mcpsheriff
description: Offline zero-LLM security audit for MCP servers, IDE configs, AI agent skills, and hooks. Run before installing new MCP servers or skills, or before releasing an MCP server.
---

# mcpsheriff — Agent Security & Conformance Audit Skill

Use `mcpsheriff` whenever a user asks to audit MCP configurations, vet a new
agent skill (`SKILL.md`, `.cursor/rules`), inspect Claude Code hooks, verify
Streamable HTTP OAuth 2.1 RFC 9728 compliance, or prevent tool rug-pulls.

## Preferred Option: Bundled MCP Tools (`mcpsheriff mcp-serve`)

When `mcpsheriff` is connected as an MCP server (via the plugin or
`uvx mcpsheriff@2.0.4 mcp-serve`), prefer calling the read-only tools directly:

- `audit_local_configs` — static-safe audit of workspace configs, skills & hooks
- `audit_skill_file` — inspect a single `SKILL.md`, rule, or hook script
- `audit_mcp_server` — passive conformance + OAuth RFC 9728 probe on a live server
- `list_security_rules` — list all 40 deterministic rules with OWASP/CWE metadata

## Core CLI Commands (Zero LLM Calls, 100% Offline by Default)

1. **Audit current workspace MCP configs, skills, and hooks safely (`--no-global`, JSON to stdout):**

   ```bash
   uvx mcpsheriff@2.0.4 scan --no-global --json -
   ```

2. **Preview auto-remediations in current workspace (`--dry-run` first, never global by default):**

   ```bash
   uvx mcpsheriff@2.0.4 scan --no-global --fix --dry-run
   uvx mcpsheriff@2.0.4 scan --no-global --fix
   ```

3. **Audit a live MCP server (stdio or Streamable HTTP) with OWASP matrix:**

   ```bash
   uvx mcpsheriff@2.0.4 run --compliance owasp-mcp -- python server.py
   uvx mcpsheriff@2.0.4 run --http https://mcp.example.com/mcp
   ```

4. **Generate a self-contained HTML security report or SARIF 2.1.0 file:**

   ```bash
   uvx mcpsheriff@2.0.4 scan --no-global --html audit.html --sarif audit.sarif
   ```

5. **Pin & verify tool schemas against rug-pulls:**

   ```bash
   uvx mcpsheriff@2.0.4 lock --file mcp.lock.json -- python server.py
   uvx mcpsheriff@2.0.4 verify --file mcp.lock.json -- python server.py
   ```

## Safety Rules

- Always pass `--no-global` during automated/agent runs unless the user explicitly asks to audit their home directory IDE configs.
- Claude Desktop does **not** expand `${VAR}` placeholders at launch; review `--fix --dry-run` diffs before modifying `claude_desktop_config.json`, and remember `--fix` creates `0600` `.mcpsheriff.bak` backups.
- Never pass `--active-security` against third-party endpoints you do not own.
