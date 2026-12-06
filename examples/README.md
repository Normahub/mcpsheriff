# mcpsheriff Examples & Copy-Paste Recipes

Every example in this directory is syntax-checked and schema-validated by CI (`tests/test_step1_hardening.py`).

| Directory | Purpose | Quick Test |
| :--- | :--- | :--- |
| [github-actions/](github-actions/mcp-security.yml) | GitHub Actions workflow with SARIF Code Scanning (opt-in) + sticky PR Comment Bot | Copy to `.github/workflows/mcp-security.yml` |
| [gitlab-ci/](gitlab-ci/.gitlab-ci.yml) | GitLab CI job emitting JSON, SARIF, and interactive HTML artifacts | Include in `.gitlab-ci.yml` |
| [pre-commit/](pre-commit/.pre-commit-config.yaml) | Local git pre-commit hook blocking leaked secrets and malicious skills | Copy to `.pre-commit-config.yaml` |
| [custom-rules/](custom-rules/corporate-policy.yaml) | Enterprise YAML policy (`deny_servers`, `deny_tools`, `allow_hosts`, custom regex) | `mcpsheriff scan examples/vulnerable-mcp-demo --no-global --rules examples/custom-rules/corporate-policy.yaml` |
| [baseline/](baseline/.mcpsheriff-baseline.json) | Expiring SHA-256 baseline suppression format (`expires: YYYY-MM-DD`) | `mcpsheriff scan examples/vulnerable-mcp-demo --no-global --write-baseline tmp-baseline.json && mcpsheriff scan examples/vulnerable-mcp-demo --no-global --baseline tmp-baseline.json` |
| [claude-code-hook/](claude-code-hook/settings.json) | Safe Claude Code `SessionStart` hook running exact-match `mcpsheriff` (requires `mcpsheriff` on `PATH`; zero wildcards) | Merge into `.claude/settings.json` |
| [vulnerable-mcp-demo/](vulnerable-mcp-demo/) | Offline safe demo workspace demonstrating `MCP-CFG-*`, `MCP-SKILL-*`, `MCP-HOOK-*` & `--fix` | `mcpsheriff scan examples/vulnerable-mcp-demo --no-global --compliance owasp-mcp` |
