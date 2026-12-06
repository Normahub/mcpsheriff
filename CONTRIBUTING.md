# Contributing to mcpsheriff

Thank you for helping improve MCP server security and protocol conformance!

## Local Setup

Requires Python `>= 3.10`.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Verification Checks

Every pull request must pass strict linting, typing, and test coverage gates:

```bash
ruff check .
mypy --strict mcpsheriff
pytest --cov=mcpsheriff --cov-report=term-missing --cov-fail-under=85
```

## Adding or Adjusting Rules

1. Register metadata in `mcpsheriff/models.py` (`RULE_SPECS`),
   `mcpsheriff/scanner.py` (`SCAN_RULES`), `mcpsheriff/skills_scanner.py`
   (`SKILL_AND_HOOK_RULES`), `mcpsheriff/supply_chain.py`
   (`SUPPLY_CHAIN_RULES`), or `mcpsheriff/policy.py` (`POLICY_RULES`), plus
   its control mapping in `mcpsheriff/compliance.py`.
2. Add passing and failing fixtures in `tests/servers.py` or
   `tests/http_servers.py` (never hit live third-party domains in unit tests).
3. Document the exact `## MCP-...` rule section in `docs/rules.md` with clear
   remediation examples.
4. Keep reporters sanitized with `SecretRedactor` and `strip_terminal_escapes`.
