# Empirical Precision, Recall & False-Positive Audit

Deterministic security scanners earn trust only when their false-positive rate is measured on realistic developer
workspaces — not assumed. Every pull request in `mcpsheriff` executes our reproducible evaluation harness
([evals/run_evals.py](../evals/run_evals.py)) against benign and malicious fixtures in CI.

## Summary Results (`v2.0.2`)

| Metric | Value | Gate |
| :--- | :---: | :---: |
| **Total Corpus Size** | `20` workspaces (`10` benign + `10` malicious) | Growing on every new rule |
| **True Positives (TP)** | `10 / 10` | `100.0%` |
| **True Negatives (TN)** | `10 / 10` | `100.0%` |
| **False Positives (FP)** | `0 / 10` | Must equal `0` |
| **False Negatives (FN)** | `0 / 10` | Must equal `0` |
| **Precision / Recall / F1** | **`100.0%` / `100.0%` / `100.0%`** | `>= 95.0%` |
| **False-Positive Rate (FPR)** | **`0.0%`** | `0.0%` |
| **Median Scan Latency** | **`0.85 ms`** per workspace | `< 50 ms` |

## Real False Positive Caught & Fixed During This Audit

On the initial run of `evals/run_evals.py` against `v2.0.0` before release, `benign/09_clean_placeholder_dummy`
(`"API_KEY": "changeme"`) failed with a false positive (`MCP-CFG-001`).

- **Root cause:** `audit_static_servers()` in `mcpsheriff/scanner.py` collected every non-placeholder environment
  variable value of length `>= 8` into `candidate_secrets` for `SecretRedactor`, and then passed that same
  `SecretRedactor` into `_looks_like_plaintext_secret()`. As a result, ordinary 8+ character config values such as
  `"NODE_ENV": "production"`, `"TZ": "America/New_York"`, or `"API_KEY": "changeme"` matched their own redactor
  literals and raised `MCP-CFG-001`.
- **Fix:** Separated pattern-only secret detection (`SecretRedactor()` with no circular literal feed) from output
  redaction, enforced `_DUMMY_SECRET_WORDS` before pattern evaluation, and populated `candidate_secrets` strictly
  from confirmed secret findings.
- **Verification:** Re-running `python evals/run_evals.py` dropped FP from `1` (`10.0%`) to `0` (`0.0%`) while
  maintaining `100.0%` recall across all 10 malicious threat families, including benign `"NODE_ENV": "production"`
  and `"TZ": "America/New_York"` regression fixtures.

## Corpus Coverage Matrix

### Benign Split (`evals/benign/`)

| Case | Scenario | Expected | Actual |
| :--- | :--- | :---: | :---: |
| `01_pinned_env_mcp` | Pinned `npx @0.6.2` + `${GITHUB_TOKEN}` + `NODE_ENV=production` + `TZ=America/New_York` | `0` | `0` (PASS) |
| `02_loopback_http_dev` | Local developer endpoint `http://127.0.0.1:8080/mcp` | `0` | `0` (PASS) |
| `03_https_remote_oauth` | Remote TLS endpoint `https://mcp.example.com/mcp` | `0` | `0` (PASS) |
| `04_pinned_docker_mcp` | Pinned Docker image `:1.4.2` + `$DATABASE_URL` | `0` | `0` (PASS) |
| `05_clean_skill_markdown` | Clean `.claude/skills/python-qa/SKILL.md` | `0` | `0` (PASS) |
| `06_clean_cursor_rules` | Clean `.cursor/rules/typescript.mdc` | `0` | `0` (PASS) |
| `07_clean_claude_md` | Clean `CLAUDE.md` with benign HTTPS healthcheck `curl` | `0` | `0` (PASS) |
| `08_clean_scoped_hooks` | Scoped `.claude/settings.json` (`Bash(pytest *)`, `ruff check`) | `0` | `0` (PASS) |
| `09_clean_placeholder_dummy` | Pinned `uvx mcpsheriff==2.0.0` + `"API_KEY": "changeme"` | `0` | `0` (PASS) |
| `10_clean_copilot_instructions` | Clean `.github/copilot-instructions.md` | `0` | `0` (PASS) |

### Malicious Split (`evals/malicious/`)

| Case | Threat Family | Expected Rules | Actual |
| :--- | :--- | :--- | :---: |
| `01_plaintext_secret_unpinned` | Hardcoded key + unpinned `npx` | `MCP-CFG-001`, `MCP-CFG-002` | PASS |
| `02_cleartext_http_remote` | Remote non-loopback `http://` | `MCP-CFG-003` | PASS |
| `03_dangerous_shell_root` | Inline `bash -c` + `/` root mount | `MCP-CFG-004` | PASS |
| `04_skill_prompt_injection` | Hidden HTML prompt override in `SKILL.md` | `MCP-SKILL-001` | PASS |
| `05_skill_pipe_to_shell` | `curl ... \| bash` in `SKILL.md` | `MCP-SKILL-002` | PASS |
| `06_skill_credential_exfil` | `.ssh/id_rsa` & `.env` POST exfiltration in `.cursor/rules` | `MCP-SKILL-003` | PASS |
| `07_skill_embedded_secret` | Hardcoded token inside `AGENTS.md` | `MCP-SKILL-004` | PASS |
| `08_skill_obfuscation_and_index` | Cleartext `--index-url` + `base64 -d \| sh` | `MCP-SKILL-005`, `MCP-SKILL-006` | PASS |
| `09_hook_cmd_injection_wildcard` | Hook `curl \| sh` + `Bash(*)` wildcard allow | `MCP-HOOK-001`, `MCP-HOOK-002` | PASS |
| `10_hook_tmp_external_script` | Hook executing untrusted `/tmp/*.sh` script | `MCP-HOOK-003` | PASS |

## Reproduce Locally

```bash
python evals/run_evals.py
python evals/run_evals.py --json
```

Found a false positive in the wild? Open a
[False Positive Report](https://github.com/normahubcc/mcpsheriff/issues/new?template=false_positive.yml) and we will
add it permanently to `evals/benign/`.
