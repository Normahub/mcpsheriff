## Summary

<!-- Describe what this PR changes and why. Link any related issue (`Fixes #123`). -->

## Type of Change

- [ ] New deterministic security / protocol rule
- [ ] Bug fix or false-positive fix
- [ ] Documentation, examples, or benchmark update
- [ ] CI / packaging / infrastructure improvement

## Verification Checklist

- [ ] `ruff check .` passes with zero warnings
- [ ] `mypy --strict mcpsheriff` passes with zero errors
- [ ] `pytest --cov=mcpsheriff --cov-fail-under=85` passes
- [ ] `python evals/run_evals.py` passes (`0` false positives, `0` false negatives)
- [ ] `mcpsheriff run -- python -m mcpsheriff mcp-serve` scores `100/100 (A+)`
- [ ] If adding a rule: updated `mcpsheriff/compliance.py`, `docs/rules.md`, and added benign + malicious fixtures
- [ ] Zero LLM calls or default network dependencies introduced
