---
name: mcpsheriff
description: Offline zero-LLM security audit for MCP servers, IDE configs, AI agent skills, and hooks. Run before installing new MCP servers or skills, or before releasing an MCP server.
---

# mcpsheriff — Agent Security & Conformance Audit Skill

Use `mcpsheriff` whenever a user asks to audit MCP configurations, vet a new
agent skill (`SKILL.md`, `.cursor/rules`), inspect Claude Code hooks, verify
Streamable HTTP OAuth 2.1 RFC 9728 compliance, or prevent tool rug-pulls.

## Core Commands (Zero LLM Calls, 100% Offline by Default)

1. **Audit local IDE MCP configs, skills, and hooks safely (no code executed):**

   ```bash
   uvx mcpsheriff scan
   ```

2. **Preview or apply safe auto-remediations (`--dry-run` first):**

   ```bash
   uvx mcpsheriff scan --fix --dry-run
   uvx mcpsheriff scan --fix
   ```

3. **Audit a live MCP server (stdio or Streamable HTTP) with OWASP matrix:**

   ```bash
   uvx mcpsheriff run --compliance owasp-mcp -- python server.py
   uvx mcpsheriff run --http https://mcp.example.com/mcp
   ```

4. **Generate a self-contained HTML security report or SARIF 2.1.0 file:**

   ```bash
   uvx mcpsheriff scan --html audit.html --sarif audit.sarif
   ```

5. **Pin & verify tool schemas against rug-pulls:**

   ```bash
   uvx mcpsheriff lock --file mcp.lock.json -- python server.py
   uvx mcpsheriff verify --file mcp.lock.json -- python server.py
   ```

## Safety Rules

- Never pass `--active-security` against third-party endpoints you do not own.
- Always run `--fix --dry-run` before `--fix` when modifying user configs.
