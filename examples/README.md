# mcpsheriff Examples & Copy-Paste Recipes

Every example in this directory is validated by CI and ready to copy directly into your project.

| Directory | Purpose | Quick Test |
| :--- | :--- | :--- |
| [github-actions/](github-actions/mcp-security.yml) | GitHub Actions workflow with SARIF Code Scanning + sticky PR Comment Bot | Copy to `.github/workflows/mcp-security.yml` |
| [gitlab-ci/](gitlab-ci/.gitlab-ci.yml) | GitLab CI job emitting JSON, SARIF, and interactive HTML artifacts | Include in `.gitlab-ci.yml` |
| [pre-commit/](pre-commit/.pre-commit-config.yaml) | Local git pre-commit hook blocking leaked secrets and malicious skills | Copy to `.pre-commit-config.yaml` |
| [custom-rules/](custom-rules/corporate-policy.yaml) | Enterprise YAML policy (`deny_servers`, `deny_tools`, `allow_hosts`, custom regex) | `mcpsheriff scan --rules examples/custom-rules/corporate-policy.yaml` |
| [baseline/](baseline/.mcpsheriff-baseline.json) | Expiring SHA-256 baseline suppression format (`expires: YYYY-MM-DD`) | `mcpsheriff scan --baseline examples/baseline/.mcpsheriff-baseline.json` |
| [claude-code-hook/](claude-code-hook/settings.json) | Safe Claude Code `PreToolUse` hook that runs `mcpsheriff` with zero wildcards | Merge into `.claude/settings.json` |
| [vulnerable-mcp-demo/](vulnerable-mcp-demo/) | Offline safe demo workspace demonstrating `MCP-CFG-*`, `MCP-SKILL-*`, `MCP-HOOK-*` & `--fix` | `cd examples/vulnerable-mcp-demo && mcpsheriff scan --no-global --compliance owasp-mcp` |
