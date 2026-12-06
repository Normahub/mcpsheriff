# State of MCP Server Conformance & Security (2026 Ecosystem Audit)

- **Generated:** `2026-12-06T09:30:59Z`
- **Scanner:** `mcpsheriff v1.0.0` (passive protocol, schema, HTTP security, OWASP safety checks; `--timeout 12s`)
- **Candidates Probed:** `48` (`npm`, `PyPI`, public Streamable HTTP endpoints)
- **Completed Full MCP Handshake (`MCP-PROTO-001 PASS`):** `31` (`stdio`: `24`, `http`: `7`)

> **Methodology Note:** Stdio packages were pre-installed in isolated temporary environments so reported latencies measure protocol initialization & `tools/list` response time rather than package manager download time. Remote HTTP endpoints received strictly passive checks (no `--active-security` probing).

## Headline Metrics

| Metric | Result |
| --- | --- |
| Audited Servers (Completed Handshake) | **31** (24 stdio, 7 Streamable HTTP) |
| Full Conformance Pass Rate (`0 failed`, `0 errors`) | **17/31 (54.8%)** |
| At Least One Conformance / Security Failure | **14/31 (45.2%)** |
| Stdio Pass Rate | **70.8%** (17/24) |
| Streamable HTTP Pass Rate | **0.0%** (0/7) |
| Median / p95 `tools/list` Latency | **1.3 ms** / **222.7 ms** |

## Failure Breakdown by `mcpsheriff` Rule

| Rule ID | Check Name | Severity | Fail Count | % of Handshake-OK Servers |
| --- | --- | --- | ---: | ---: |
| `MCP-HTTP-001` | `http.origin` | critical | 6 | 19.4% |
| `MCP-HTTP-002` | `http.protocol_version` | medium | 5 | 16.1% |
| `MCP-PROTO-003` | `tools.unknown` | high | 5 | 16.1% |
| `MCP-PROTO-007` | `errors.recovery` | high | 4 | 12.9% |
| `MCP-PROTO-004` | `resources.list` | high | 1 | 3.2% |
| `MCP-PROTO-006` | `stdout.hygiene` | high | 1 | 3.2% |
| `MCP-PROTO-008` | `latency` | medium | 1 | 3.2% |

## Per-Server Audit Results (`MCP-PROTO-001 PASS`)

| Server | Ecosystem | Transport | Verdict | Passed / Failed / Skipped | Tools | `tools/list` ms | Failing Rules |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| `@modelcontextprotocol/server-everything` (1.0.0) | npm | stdio | **PASS** | 13 / 0 / 6 | 13 | 1.3 | — |
| `@modelcontextprotocol/server-memory` (1.0.0) | npm | stdio | **PASS** | 12 / 0 / 7 | 9 | 2.1 | — |
| `@modelcontextprotocol/server-sequential-thinking` (1.0.0) | npm | stdio | **PASS** | 11 / 0 / 8 | 1 | 1.1 | — |
| `@modelcontextprotocol/server-filesystem` (1.0.0) | npm | stdio | **PASS** | 11 / 0 / 8 | 14 | 2.0 | — |
| `@modelcontextprotocol/server-puppeteer` (2025.5.12) | npm | stdio | **FAIL** | 11 / 1 / 7 | 7 | 0.2 | `MCP-PROTO-003` |
| `@upstash/context7-mcp` (4.9.5) | npm | stdio | **PASS** | 13 / 0 / 6 | 2 | 1.1 | — |
| `@playwright/mcp` (0.0.86) | npm | stdio | **PASS** | 11 / 0 / 8 | 25 | 2.0 | — |
| `chrome-devtools-mcp` (1.15.0) | npm | stdio | **PASS** | 11 / 0 / 8 | 33 | 3.7 | — |
| `@normahub/mcp-server` (1.0.0) _Reference server (Norma, offline snapshot mode)_ | npm | stdio | **PASS** | 13 / 0 / 6 | 7 | 2.8 | — |
| `duckduckgo-mcp-server` (0.1.2) | npm | stdio | **PASS** | 11 / 0 / 8 | 1 | 0.3 | — |
| `mcp-server-commands` (0.8.2) | npm | stdio | **FAIL** | 11 / 1 / 7 | 1 | 0.9 | `MCP-PROTO-003` |
| `@executeautomation/playwright-mcp-server` (1.0.12) | npm | stdio | **PASS** | 12 / 0 / 7 | 33 | 0.9 | — |
| `sequential-thinking-mcp` (1.0.0) | npm | stdio | **PASS** | 11 / 0 / 8 | 4 | 1.0 | — |
| `mcp-knowledge-graph` (1.3.2) | npm | stdio | **FAIL** | 10 / 1 / 8 | 10 | 0.5 | `MCP-PROTO-003` |
| `excel-mcp-server` (1.0.0) | npm | stdio | **FAIL** | 11 / 2 / 6 | 3 | 1.7 | `MCP-PROTO-007`, `MCP-PROTO-006` |
| `mcp-mermaid` (0.4.1) | npm | stdio | **FAIL** | 10 / 1 / 8 | 1 | 0.9 | `MCP-PROTO-003` |
| `pretrip-mcp` (1.0.1) | npm | stdio | **PASS** | 11 / 0 / 8 | 2 | 1.1 | — |
| `mcp-server-fetch` (2026.12.5) | pypi | stdio | **PASS** | 13 / 0 / 6 | 1 | 0.7 | — |
| `mcp-server-time` (2026.12.5) | pypi | stdio | **PASS** | 13 / 0 / 6 | 3 | 1.3 | — |
| `mcp-server-git` (2026.12.5) | pypi | stdio | **PASS** | 13 / 0 / 6 | 14 | 0.6 | — |
| `wikipedia-mcp` (2.0.1) | pypi | stdio | **PASS** | 13 / 0 / 6 | 22 | 4.4 | — |
| `arxiv-mcp-server` (0.8.2) | pypi | stdio | **FAIL** | 11 / 1 / 7 | 19 | 1.0 | `MCP-PROTO-007` |
| `mcp-server-calculator` (0.2.1) | pypi | stdio | **FAIL** | 12 / 1 / 6 | 1 | 0.7 | `MCP-PROTO-007` |
| `excel-mcp-server` (2.3.9) | pypi | stdio | **PASS** | 13 / 0 / 6 | 46 | 3.0 | — |
| `https://mcp.deepwiki.com/mcp` (4.0.2) | http | http | **FAIL** | 15 / 2 / 2 | 3 | 837.9 | `MCP-PROTO-004`, `MCP-HTTP-001` |
| `https://gitmcp.io/modelcontextprotocol/specification` (1.1.0) | http | http | **FAIL** | 13 / 2 / 4 | 4 | 420.5 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://compare.ac/api/mcp` (1.1.0) | http | http | **FAIL** | 13 / 2 / 4 | 8 | 222.7 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://mizan.ac/mcp` (1.3.0) | http | http | **FAIL** | 13 / 2 / 4 | 6 | — | `MCP-PROTO-008`, `MCP-HTTP-001` |
| `https://tandem.ac/mcp` (0.3.2) | http | http | **FAIL** | 14 / 3 / 2 | 13 | 97.4 | `MCP-PROTO-003`, `MCP-PROTO-007`, `MCP-HTTP-002` |
| `https://business-contact-finder-mcp.ottobot2025.workers.dev/mcp` (0.2.0) | http | http | **FAIL** | 13 / 2 / 4 | 1 | 79.8 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://license-changes-mcp.ottobot2025.workers.dev/mcp` (0.1.3) | http | http | **FAIL** | 13 / 2 / 4 | 2 | 99.5 | `MCP-HTTP-001`, `MCP-HTTP-002` |

## Excluded Targets (Unreachable, Auth-Gated, or Install/Handshake Failure)

| Target | Ecosystem | Stage Status | Detail |
| --- | --- | --- | --- |
| `@antv/mcp-server-chart` | npm | `install_timeout` | npm install timed out after 65s |
| `@sveltejs/mcp` | npm | `install_timeout` | npm install timed out after 65s |
| `kubernetes-mcp-server` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (Flags:;       --config string          Path of the config file, or - to  |
| `mcp-server-sqlite` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (           ~~~~~~~~~~~~~^^;   File "<sandbox>/uv/mcp-server-sqlite/lib/p |
| `markitdown-mcp` | pypi | `evaluated` | initialize result 'serverInfo.version' must be a non-empty string when present. |
| `duckduckgo-mcp-server` | pypi | `evaluated` | initialize result 'serverInfo.version' must be a non-empty string when present. |
| `mcp-server-tree-sitter` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/mcp-server-tree-sitter/lib/python3.13/site-packages |
| `yfinance-mcp` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/yfinance-mcp/lib/python3.13/site-packages/yfinance_ |
| `mcp-yahoo-finance` | pypi | `evaluated` | initialize result 'serverInfo.version' must be a non-empty string when present. |
| `https://mcp.context7.com/mcp` | http | `evaluated` | notifications/initialized failed: HTTP notify timed out on notifications/initialized |
| `https://docs.mcp.cloudflare.com/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 12.0s on initialize |
| `https://api.inference.sh/mcp` | http | `evaluated` | initialize handshake failed: HTTP 401 from https://api.inference.sh/mcp on initialize: {"jsonrpc":"2.0","id":1,"error":{"code":-32000,"messa |
| `https://mcp.snag.ac/mcp` | http | `evaluated` | initialize handshake failed: HTTP 401 from https://mcp.snag.ac/mcp on initialize: {"jsonrpc":"2.0","error":{"code":-32001,"message":"invalid |
| `https://mcp.pantheon.ad/mcp` | http | `evaluated` | notifications/initialized failed: HTTP notify timed out on notifications/initialized |
| `https://public-api.spiral.ad/mcp` | http | `evaluated` | initialize handshake failed: HTTP 401 from https://public-api.spiral.ad/mcp on initialize: {"error": "invalid_token", "error_description": " |
| `https://mcp.framerfy.ae/mcp` | http | `evaluated` | initialize handshake failed: HTTP 401 from https://mcp.framerfy.ae/mcp on initialize: {"error":"unauthorized","error_description":"Sign in t |
| `https://mcp.nineloops.ae/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 12.0s on initialize |

## Reproducibility

```bash
python3 benchmarks/ecosystem-audit-2026/run_audit.py
```
