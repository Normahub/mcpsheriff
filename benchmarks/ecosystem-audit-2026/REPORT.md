# State of MCP Server Conformance, HTTP Security & OAuth 2.1 (2026 Ecosystem Audit)

- **Generated:** `2026-12-06T10:40:00Z`
- **Scanner:** `mcpsheriff v1.2.0` (passive protocol, schema, HTTP security, RFC 9728 OAuth, OWASP checks; `--timeout 15s`)
- **Candidates Probed:** `136` (`npm`, `PyPI`, keyless & OAuth-gated Streamable HTTP endpoints)
- **Total Evaluated Live Servers:** **`119`** (`82` Full Handshake + `37` Enterprise OAuth 2.1 `HTTP 401` endpoints)

> **Methodology Note:** Stdio packages were pre-installed in isolated temporary environments so reported latencies measure protocol initialization & `tools/list` response time rather than package manager download time. Remote HTTP endpoints received strictly passive checks (never `--active-security`). OAuth-gated `401` endpoints are evaluated separately on passive transport & RFC 9728 readiness rather than penalized for requiring authentication.

## Headline Metrics

| Metric | Result |
| --- | --- |
| Total Audited Servers (Conformance + OAuth 401) | **119** |
| Cohort 1: Completed Full Handshake (`MCP-PROTO-001 PASS`) | **82** (51 stdio, 31 Streamable HTTP) |
| Cohort 1 Strict Pass Rate (`0 failed`, `0 errors`) | **37/82 (45.1%)** |
| Cohort 1 CI Pass Rate (`0 critical/high`, `--fail-on high`) | **51/82 (62.2%)** |
| Stdio Strict Pass Rate | **66.7%** (34/51) |
| Keyless HTTP Strict / CI Pass Rate | **9.7%** (3/31) / **51.6%** (16/31) |
| Mean Cohort 1 Score (`0..100`) | **87.3 / 100** |
| Median / p95 `tools/list` Latency | **1.4 ms** / **504.0 ms** |
| Cohort 2: Enterprise OAuth 2.1 (`HTTP 401`) Readiness | **36/37 (97.3%)** (`36/37` valid RFC 9728 metadata) |

## Failure Breakdown (Cohort 1: Full Handshake Servers)

| Rule ID | Check Name | Severity | Fail Count | % of Handshake-OK Servers |
| --- | --- | --- | ---: | ---: |
| `MCP-HTTP-001` | `http.origin` | high | 19 | 23.2% |
| `MCP-PROTO-003` | `tools.unknown` | high | 17 | 20.7% |
| `MCP-PROTO-007` | `errors.recovery` | high | 13 | 15.9% |
| `MCP-HTTP-002` | `http.protocol_version` | medium | 10 | 12.2% |
| `MCP-PROTO-004` | `resources.list` | high | 5 | 6.1% |
| `MCP-PROTO-006` | `stdout.hygiene` | high | 4 | 4.9% |
| `MCP-SCHEMA-002` | `tools.provider_compat` | medium | 2 | 2.4% |
| `MCP-HTTP-004` | `http.session` | medium | 1 | 1.2% |
| `MCP-PROTO-008` | `latency` | medium | 1 | 1.2% |
| `MCP-PROTO-009` | `tools.determinism` | low | 1 | 1.2% |
| `MCP-SCHEMA-003` | `tools.annotations` | medium | 1 | 1.2% |

## Enterprise OAuth 2.1 (`HTTP 401`) Passive Security Audit

| Endpoint | HTTPS (`MCP-HTTP-005`) | Origin Reject (`MCP-HTTP-001`) | RFC 9728 Metadata (`MCP-AUTH-001`) | OAuth Ready |
| --- | --- | --- | --- | --- |
| `https://mcp.linear.app/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.sentry.dev/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.notion.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.stripe.com` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.vercel.com` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.supabase.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.atlassian.com/v1/mcp` | `PASS` | `PASS` | `FAIL` | **INCOMPLETE** |
| `https://mcp.asana.com/v2/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.paypal.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.figma.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.neon.tech/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.intercom.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.webflow.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.posthog.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.mux.com` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.cloudflare.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://bindings.mcp.cloudflare.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://observability.mcp.cloudflare.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://radar.mcp.cloudflare.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.tavily.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.box.com` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.hubspot.com` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.zapier.com/api/mcp/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.inference.sh/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.snag.ac/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.serviceengineer.academy/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://app.apogee.ad/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://public-api.spiral.ad/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.tributs.ad/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.nineloops.ae/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://propick.ae/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://begad.ae/api/agent/mcp/account` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://googleads-mcp.mycontent.academy/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.avioverse.aero/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.lomi.africa/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.ugc.africa/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://signal.granek.agency/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |

## Per-Server Audit Results (Cohort 1: `MCP-PROTO-001 PASS`)

| Server | Ecosystem | Score (Grade) | Verdict | Passed / Failed / Skipped | Tools | `tools/list` ms | Failing Rules |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| `@modelcontextprotocol/server-everything` (1.0.0) | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 13 | 1.0 | — |
| `@modelcontextprotocol/server-memory` (1.0.0) | npm | 100 (A+) | **PASS** | 13 / 0 / 9 | 9 | 1.2 | — |
| `@modelcontextprotocol/server-sequential-thinking` (1.0.0) | npm | 100 (A+) | **PASS** | 11 / 0 / 11 | 1 | 1.2 | — |
| `@modelcontextprotocol/server-filesystem` (1.0.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 14 | 1.2 | — |
| `@modelcontextprotocol/server-puppeteer` (2025.5.12) | npm | 82 (B) | **FAIL** | 12 / 1 / 9 | 7 | 0.2 | `MCP-PROTO-003` |
| `@modelcontextprotocol/server-pdf` (2.0.4) | npm | 100 (A+) | **PASS** | 13 / 0 / 9 | 9 | 1.8 | — |
| `@upstash/context7-mcp` (4.9.5) | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 2 | 1.2 | — |
| `@playwright/mcp` (0.0.86) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 25 | 1.6 | — |
| `chrome-devtools-mcp` (1.15.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 33 | 3.7 | — |
| `@normahub/mcp-server` (1.0.0) _Reference server (Norma, offline snapshot mode)_ | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 7 | 2.3 | — |
| `duckduckgo-mcp-server` (0.1.2) | npm | 100 (A+) | **PASS** | 11 / 0 / 11 | 1 | 0.3 | — |
| `mcp-server-commands` (0.8.2) | npm | 82 (B) | **FAIL** | 11 / 1 / 10 | 1 | 0.3 | `MCP-PROTO-003` |
| `@executeautomation/playwright-mcp-server` (1.0.12) | npm | 100 (A+) | **PASS** | 13 / 0 / 9 | 33 | 0.5 | — |
| `sequential-thinking-mcp` (1.0.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 4 | 0.3 | — |
| `mcp-knowledge-graph` (1.3.2) | npm | 82 (B) | **FAIL** | 11 / 1 / 10 | 10 | 0.7 | `MCP-PROTO-003` |
| `excel-mcp-server` (1.0.0) | npm | 64 (D) | **FAIL** | 12 / 2 / 8 | 3 | 1.6 | `MCP-PROTO-007`, `MCP-PROTO-006` |
| `mcp-mermaid` (0.4.1) | npm | 82 (B) | **FAIL** | 10 / 1 / 11 | 1 | 0.5 | `MCP-PROTO-003` |
| `pretrip-mcp` (1.0.1) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 2 | 0.5 | — |
| `@hisma/server-puppeteer` (0.6.5) | npm | 82 (B) | **FAIL** | 12 / 1 / 9 | 7 | 0.2 | `MCP-PROTO-003` |
| `puppeteer-mcp-server` (0.7.2) | npm | 82 (B) | **FAIL** | 12 / 1 / 9 | 8 | 0.3 | `MCP-PROTO-003` |
| `ifconfig-mcp` (0.1.0) | npm | 64 (D) | **FAIL** | 11 / 2 / 9 | 2 | 0.2 | `MCP-PROTO-003`, `MCP-PROTO-004` |
| `bounded-filesystem-mcp` (0.1.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 14 | 0.9 | — |
| `@ui5/mcp-server` (0.3.3) | npm | 90 (A) | **FAIL** | 11 / 1 / 10 | 10 | 1.6 | `MCP-SCHEMA-003` |
| `@sap-ux/fiori-mcp-server` (1.18.7) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 9 | 9.1 | — |
| `filesystem-mcp` (2.0.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 4 | 1.5 | — |
| `fetch-mcp` (0.0.5) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 2 | 0.5 | — |
| `mcp-shell` (0.1.3) | npm | 64 (D) | **FAIL** | 10 / 2 / 10 | 1 | 0.5 | `MCP-PROTO-003`, `MCP-PROTO-004` |
| `mcp-obsidian` (1.0.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 2 | 0.2 | — |
| `@wonderwhy-er/desktop-commander` (0.3.5) | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 25 | 1.4 | — |
| `@iflow-mcp/mcp-starter` (0.2.0) | npm | 100 (A+) | **PASS** | 11 / 0 / 11 | 1 | 0.2 | — |
| `@iflow-mcp/matthewdailey-mcp-starter` (0.2.1) | npm | 100 (A+) | **PASS** | 11 / 0 / 11 | 1 | 0.2 | — |
| `@ignitionai/mcp-template` (1.0.0) | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 3 | 0.4 | — |
| `@thunder_ai/mcp-element-ui` (1.1.9) | npm | 82 (B) | **FAIL** | 11 / 1 / 10 | 13 | 0.5 | `MCP-PROTO-006` |
| `@szjc/szjc-mcp-server` (1.0.24) | npm | 82 (B) | **FAIL** | 11 / 1 / 10 | 13 | 0.3 | `MCP-PROTO-006` |
| `mcp-starter` (0.1.0) | npm | 64 (D) | **FAIL** | 10 / 2 / 10 | 1 | 0.2 | `MCP-PROTO-003`, `MCP-PROTO-004` |
| `terry-mcp` (0.3.0) | npm | 100 (A+) | **PASS** | 11 / 0 / 11 | 1 | 0.6 | — |
| `tea-color-to-vars-mcp-server` (1.0.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 1 | 1.2 | — |
| `hyper-mcp-shell` (1.1.2) | npm | 82 (B) | **FAIL** | 10 / 1 / 11 | 1 | 0.3 | `MCP-PROTO-006` |
| `mcp-server-fetch` (2026.12.5) | pypi | 100 (A+) | **PASS** | 13 / 0 / 9 | 1 | 0.4 | — |
| `mcp-server-time` (2026.12.5) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 3 | 0.8 | — |
| `mcp-server-git` (2026.12.5) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 14 | 1.2 | — |
| `markitdown-mcp` (0.0.1a9) | pypi | 100 (A+) | **PASS** | 13 / 0 / 9 | 1 | 0.4 | — |
| `wikipedia-mcp` (2.0.1) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 22 | 3.1 | — |
| `duckduckgo-mcp-server` (0.7.0) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 3 | 0.7 | — |
| `arxiv-mcp-server` (0.8.2) | pypi | 82 (B) | **FAIL** | 12 / 1 / 9 | 19 | 1.2 | `MCP-PROTO-007` |
| `mcp-server-calculator` (0.2.1) | pypi | 82 (B) | **FAIL** | 12 / 1 / 9 | 1 | 0.5 | `MCP-PROTO-007` |
| `mcp-yahoo-finance` (0.2.0) | pypi | 100 (A+) | **PASS** | 12 / 0 / 10 | 21 | 0.9 | — |
| `excel-mcp-server` (2.3.9) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 46 | 2.8 | — |
| `mcp-shell-server` (1.1.15) | pypi | 82 (B) | **FAIL** | 10 / 1 / 11 | 1 | 0.5 | `MCP-PROTO-007` |
| `shipready-mcp` (0.2.0) | pypi | 100 (A+) | **PASS** | 12 / 0 / 10 | 3 | 0.1 | — |
| `adeu` (4.2.1) | pypi | 100 (A+) | **PASS** | 12 / 0 / 10 | 6 | 0.1 | — |
| `https://mcp.deepwiki.com/mcp` (4.0.2) | http | 64 (D) | **FAIL** | 16 / 2 / 4 | 3 | 886.0 | `MCP-PROTO-004`, `MCP-HTTP-001` |
| `https://docs.mcp.cloudflare.com/mcp` (0.5.0) | http | 54 (D) | **FAIL** | 14 / 3 / 5 | 2 | 387.8 | `MCP-PROTO-007`, `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://mcp.exa.ai/mcp` (3.7.0) | http | 42 (F) | **FAIL** | 15 / 3 / 4 | 2 | 504.0 | `MCP-PROTO-007`, `MCP-HTTP-001`, `MCP-HTTP-004` |
| `https://mcp.firecrawl.dev/mcp` (3.42.0) | http | 30 (F) | **FAIL** | 13 / 4 / 5 | 3 | 723.8 | `MCP-PROTO-009`, `MCP-PROTO-003`, `MCP-PROTO-007`, `MCP-HTTP-001` |
| `https://gitmcp.io/modelcontextprotocol/specification` (1.1.0) | http | 42 (F) | **FAIL** | 13 / 3 / 6 | 4 | 373.8 | `MCP-PROTO-007`, `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://compare.ac/api/mcp` (1.1.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 8 | 336.3 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://mizan.ac/mcp` (1.3.0) | http | 78 (C) | **FAIL** | 14 / 2 / 6 | 6 | 403.2 | `MCP-PROTO-007`, `MCP-HTTP-001` |
| `https://tandem.ac/mcp` (0.3.2) | http | 54 (D) | **FAIL** | 15 / 3 / 4 | 13 | 95.4 | `MCP-PROTO-003`, `MCP-PROTO-007`, `MCP-HTTP-002` |
| `https://apexai.academy/mcp` (1.0.0) | http | 82 (B) | **FAIL** | 15 / 1 / 6 | 30 | 171.4 | `MCP-PROTO-003` |
| `https://ase.academy/mcp` (2026.4.1) | http | 100 (A+) | **PASS** | 17 / 0 / 5 | 4 | 191.3 | — |
| `https://mcp.getle.ad/mcp` (1.0.0) | http | 64 (D) | **FAIL** | 16 / 2 / 4 | 35 | 105.9 | `MCP-PROTO-003`, `MCP-PROTO-007` |
| `https://api.tide.ad/mcp` (2.0.0) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 38 | 108.6 | `MCP-HTTP-001` |
| `https://tax.brainy.ae/mcp` (0.1.0) | http | 100 (A+) | **PASS** | 16 / 0 / 6 | 5 | 120.3 | — |
| `https://tipline.brainy.ae/mcp` (1.1.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 6 | 204.9 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://48.brainy.ae/mcp` (0.3.0) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 5 | 225.3 | `MCP-HTTP-001` |
| `https://prices.brainy.ae/mcp` (1.1.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 20 | 462.0 | `MCP-SCHEMA-002`, `MCP-HTTP-001` |
| `https://mcp.discond.ae/mcp` (1.1.3) | http | 96 (A) | **FAIL** | 17 / 1 / 4 | 10 | 103.5 | `MCP-HTTP-001` |
| `https://easyvoice.ae/api/mcp` (1.0.0) | http | 72 (C) | **FAIL** | 14 / 2 / 6 | 7 | 129.9 | `MCP-SCHEMA-002`, `MCP-PROTO-003` |
| `https://employerofrecord.ae/mcp` (1.0.0) | http | 90 (A) | **FAIL** | 17 / 1 / 4 | 5 | 102.0 | `MCP-HTTP-002` |
| `https://fenlight.waggle.ae/mcp` (0.3.0) | http | 82 (B) | **FAIL** | 15 / 1 / 6 | 8 | 109.7 | `MCP-PROTO-003` |
| `https://vera.waggle.ae/v1/mcp` (0.2.0) | http | 82 (B) | **FAIL** | 15 / 1 / 6 | 16 | 96.2 | `MCP-PROTO-003` |
| `https://www.hood.ag/api/mcp` (0.1.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 5 | 271.5 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://www.almostimpossible.agency/mcp` (1.0.0) | http | 96 (A) | **FAIL** | 16 / 1 / 5 | 6 | 214.0 | `MCP-HTTP-001` |
| `https://plantguide.ae/mcp` (1.1.0) | http | 96 (A) | **FAIL** | 16 / 1 / 5 | 15 | 2524.7 | `MCP-HTTP-001` |
| `https://www.beachclubs.ae/mcp` (0.3.3) | http | 72 (C) | **FAIL** | 14 / 2 / 6 | 4 | — | `MCP-PROTO-007`, `MCP-PROTO-008` |
| `https://mrk.ae/api/mcp` (2.0.0) | http | 86 (B) | **FAIL** | 16 / 2 / 4 | 22 | 279.3 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://mcp.projectory.ae/mcp` (0.7.0) | http | 100 (A+) | **PASS** | 17 / 0 / 5 | 6 | 546.5 | — |
| `https://events.aero/mcp/events` (1.0.0) | http | 60 (D) | **FAIL** | 15 / 3 / 4 | 5 | 143.3 | `MCP-PROTO-003`, `MCP-PROTO-007`, `MCP-HTTP-001` |
| `https://mcp.goji.agency/mcp` (1.0.1) | http | 82 (B) | **FAIL** | 16 / 1 / 5 | 9 | 407.3 | `MCP-PROTO-004` |
| `https://business-contact-finder-mcp.ottobot2025.workers.dev/mcp` (0.2.0) | http | 86 (B) | **FAIL** | 13 / 2 / 7 | 1 | 86.0 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://license-changes-mcp.ottobot2025.workers.dev/mcp` (0.1.3) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 2 | 124.9 | `MCP-HTTP-001`, `MCP-HTTP-002` |

## Excluded Targets (Unreachable, Env-Gated, or Install/Handshake Failure)

| Target | Ecosystem | Stage Status | Detail |
| --- | --- | --- | --- |
| `jsonresume-mcp` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (    at Module.load (node:internal/modules/cjs/loader:1505:32);     at Fu |
| `@jsonresume/mcp` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `@mcp-monorepo/weather` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (    at async asyncRunEntryPointWithESMLoader (node:internal/modules/run_ |
| `mcp-fetch-node` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `learn-mcp` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  requireStack: [;     '<sandbox>/npm/learn-mcp/node_modules/learn-mcp/d |
| `sqlite-mcp-server` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/sqlite-mcp-alt/lib/python3.13/site-packages/sqlite_ |
| `mcp-python-interpreter` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/mcp-python-interpreter/lib/python3.13/site-packages |
| `mcp-server-reddit` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/mcp-server-reddit/lib/python3.13/site-packages/mcp_ |
| `mcp-pandas` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (    from . import server;   File "<sandbox>/uv/mcp-pandas/lib/python3.13 |
| `mcp-markdown` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/mcp-markdown/lib/python3.13/site-packages/mcp_markd |
| `ddg-mcp` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (    from . import server;   File "<sandbox>/uv/ddg-mcp-alt/lib/python3.1 |
| `paper-search-mcp` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/paper-search-mcp/lib/python3.13/site-packages/paper |
| `awslabs-aws-documentation-mcp-server` | pypi | `no_binary` | No console_scripts entry resolved |
| `https://mcp.context7.com/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://mcp.pantheon.ad/mcp` | http | `evaluated` | notifications/initialized failed: HTTP notify timed out on notifications/initialized |
| `https://begad.ae/api/agent/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://mcp.framerfy.ae/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |

## Reproducibility

```bash
python3 benchmarks/ecosystem-audit-2026/run_audit.py
```
