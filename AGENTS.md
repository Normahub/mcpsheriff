# AGENTS.md — Contributor & Autonomous Agent Instructions

See [CLAUDE.md](CLAUDE.md) for the complete architecture map, design invariants, and rule-authoring checklist.

## Quick Rules for Autonomous Agents

- **Always run before opening a PR or committing:**
  - `make lint` (`ruff check .`)
  - `make typecheck` (`mypy --strict mcpsheriff`)
  - `make test` (`pytest --cov=mcpsheriff --cov-fail-under=85`)
  - `make eval` (`python evals/run_evals.py` — must preserve `0` false positives on `evals/benign/`)
  - `make self-scan` (`mcpsheriff run -- python -m mcpsheriff mcp-serve` — must score `100/100 (A+)`)
- **Safety boundaries:**
  - Never run `--active-security` against third-party URLs you do not own.
  - Never add network calls to default `mcpsheriff scan`.
  - Never commit real API keys, tokens, or credentials (even in tests — use syntactically realistic dummy strings
    or env placeholders, and keep `SecretRedactor` tests self-contained).
  - Run `markdownlint -c .markdownlint.json` after editing Markdown files and `shellcheck` after editing shell scripts.
