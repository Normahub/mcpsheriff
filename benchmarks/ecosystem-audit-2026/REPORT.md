# State of MCP Server Conformance, HTTP Security & OAuth 2.1 (2026 Ecosystem Audit)

- **Generated:** `2026-12-07T14:10:14Z`
- **Scanner:** `mcpsheriff v2.0.5` (passive protocol, schema, HTTP security, RFC 9728 OAuth, OWASP checks; `--timeout 15s`)
- **Sampling:** Stratified A–Z Official MCP Registry + curated top-vendor merge (seed `20261207`, `a*`-stem `3.4%`, `a*`-raw `10.8%`, withheld disclosure: `8`, strict pass excl. author `116/232` `50.0%`)
- **Candidates Probed:** `462` (`npm`, `PyPI`, keyless & OAuth-gated Streamable HTTP endpoints)
- **Total Evaluated Live Servers:** **`351`** (`233` Full Handshake + `118` Enterprise OAuth 2.1 `HTTP 401` endpoints)

> **Methodology Note:** Repeated subdomain endpoints from the same provider domain were deduplicated to one representative target per domain. Stdio packages were pre-installed in isolated temporary environments so reported latencies measure protocol initialization & `tools/list` response time rather than package download time. Remote HTTP endpoints received strictly passive checks (never `--active-security`). OAuth-gated `401` endpoints are evaluated separately on passive transport & RFC 9728 readiness rather than penalized for requiring authentication.

## Headline Metrics

| Metric | Result |
| --- | --- |
| Total Audited Servers (Conformance + OAuth 401) | **351** |
| Cohort 1: Completed Full Handshake (`MCP-PROTO-001 PASS`) | **233** (144 stdio, 89 Streamable HTTP) |
| Cohort 1 Strict Pass Rate (`0 failed`, `0 errors`) | **117/233 (50.2%)** |
| Cohort 1 CI Pass Rate (`0 critical/high`, `--fail-on high`) | **182/233 (78.1%)** |
| Stdio Strict Pass Rate | **75.0%** (108/144) |
| Keyless HTTP Strict / CI Pass Rate | **10.1%** (9/89) / **76.4%** (68/89) |
| Mean Cohort 1 Score (`0..100`) | **91.1 / 100** |
| Median / p95 `tools/list` Latency | **2.4 ms** / **736.8 ms** |
| Cohort 2: Enterprise OAuth 2.1 (`HTTP 401`) Readiness | **111/118 (94.1%)** (`111/118` valid RFC 9728 metadata) |

### Streamable HTTP Origin & CORS Breakdown (`MCP-HTTP-001`)

Out of **89** keyless Streamable HTTP endpoints completing `initialize`:

- **Strict Pass (`Origin` check rejected arbitrary origins):** `19`
- **Critical / High (`Origin` DNS-rebinding or credentialed CORS):** `0`
- **Medium (`ACAO: *` + `ACAC: true` CORS misconfiguration, Fetch-blocked):** `2`
- **Low Advisory (intentionally public stateless CORS `*` without credentials):** `66`
- **Transport Error (connection/timeout/protocol error):** `2`

## Failure Breakdown (Cohort 1: Full Handshake Servers)

| Rule ID | Check Name | Max Severity | Fail Count | Crit/High/Med/Low/Err | % of Handshake-OK |
| --- | --- | --- | ---: | --- | ---: |
| `MCP-HTTP-001` | `http.origin` | medium | 70 | `0/0/2/66/2` | 30.0% |
| `MCP-HTTP-002` | `http.protocol_version` | medium | 34 | `0/0/34/0/0` | 14.6% |
| `MCP-PROTO-003` | `tools.unknown` | high | 33 | `0/33/0/0/0` | 14.2% |
| `MCP-PROTO-007` | `errors.recovery` | high | 20 | `0/20/0/0/0` | 8.6% |
| `MCP-SCHEMA-003` | `tools.annotations` | medium | 11 | `0/0/11/0/0` | 4.7% |
| `MCP-SCHEMA-002` | `tools.provider_compat` | medium | 7 | `0/0/7/0/0` | 3.0% |
| `MCP-HTTP-004` | `http.session` | medium | 4 | `0/0/4/0/0` | 1.7% |
| `MCP-PROTO-004` | `resources.list` | high | 4 | `0/4/0/0/0` | 1.7% |
| `MCP-PROTO-006` | `stdout.hygiene` | high | 4 | `0/4/0/0/0` | 1.7% |
| `MCP-HTTP-003` | `http.notifications` | medium | 3 | `0/0/3/0/0` | 1.3% |
| `MCP-PROTO-002` | `tools.list` | high | 2 | `0/1/1/0/0` | 0.9% |
| `MCP-PROTO-008` | `latency` | medium | 2 | `0/0/2/0/0` | 0.9% |

## Enterprise OAuth 2.1 (`HTTP 401`) Passive Security Audit

| Endpoint | HTTPS (`MCP-HTTP-005`) | Origin Reject (`MCP-HTTP-001`) | RFC 9728 Metadata (`MCP-AUTH-001`) | OAuth Ready |
| --- | --- | --- | --- | --- |
| `https://mcp.semgrep.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.linear.app/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.sentry.dev/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.notion.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.stripe.com` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.vercel.com` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.supabase.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.githubcopilot.com/mcp/` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.atlassian.com/v1/mcp` | `PASS` | `PASS` | `FAIL` | **INCOMPLETE** |
| `https://mcp.paypal.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.figma.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.neon.tech/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.intercom.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.webflow.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.posthog.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.mux.com` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://bindings.mcp.cloudflare.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://observability.mcp.cloudflare.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://radar.mcp.cloudflare.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.tavily.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.box.com` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.hubspot.com` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.zapier.com/api/mcp/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.prisma.io/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.canva.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.buzzfy.co/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://www.easybits.cloud/api/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.fiz.co/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://jobhunt.app/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.palaner.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://titleman.ai/_mcp/titleman` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.unlimitedemailfinder.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.viuz.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.wiro.ai/v1` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.authhub.co/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.ctrader.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://domaincat.app/api/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://edictiq.com/api/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://fraintic.com/mcp` | `PASS` | `PASS` | `FAIL` | **INCOMPLETE** |
| `https://mcp.getversive.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.lumberroom.cloud/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://my.tickfire.app/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://openapi.enginy.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://queryaction.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.refd.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.tryclaro.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.vibesmonitor.com/functions/v1/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.flowlines.ai/mcp` | `PASS` | `PASS` | `FAIL` | **INCOMPLETE** |
| `https://api.izap.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://app.locus-intelligence.com/api/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.messgeo.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://www.nextlang.co/api/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://ofmakers.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://qrx.codes/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.vitalli.app` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.wines-export.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.xorventa.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://app.yachtmaster.cloud/api/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://zentrik.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://aigamedev.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://console.microsurveys.ai/api/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://fire.chilipiper.com/api/fire-edge/v1/org/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.kdpcoloringbook.com/mcp/` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.nineloops.ae/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.ritomira.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://sealgraf.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://ultimatebusinessmachines.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.widely-mobile.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.app.bindlegal.com/mcp` | `PASS` | `PASS` | `FAIL` | **INCOMPLETE** |
| `https://cosvexa.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.finboard.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.insideralpha.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://khive.ai/v1/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.lifeisagame.ai/mcp/conquer-fear` | `PASS` | `PASS` | `FAIL` | **INCOMPLETE** |
| `https://mcp.mcpku.com` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://onymu.com/api/v1/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.pricedna.co/v1/mcp` | `PASS` | `PASS` | `FAIL` | **INCOMPLETE** |
| `https://mcp.rawa.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.socialpatra.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://www.voydar.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://weelist.app/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.xcelsior.ca/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.zindex.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://agents.browserbox.io/oauth/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.buildambition.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.conecto.chat/v1/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://editor.blogmaker.app/api/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.guide.sonatype.com/mcp` | `PASS` | `PASS` | `FAIL` | **INCOMPLETE** |
| `https://jobagent-api.mobiusengine.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://api.kloudmate.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://local-mcp.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://app.netfiscus.com/api/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.openhelm.ai/research/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.rankworker.com/` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.xpoz.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.zuuz.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.biaedge.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.coldiq.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://fele-facture.ch/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.laurence.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.ocoya.com` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://productupload.co/api/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://quanterlab.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://rillow.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://tactfolio.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://www.wellintel.app/api/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://yepthere.au/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.zabio.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.ekwo.ai/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.orbisearch.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mcp.tributs.ad/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://vroomsy.app/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://clearspent.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://encompass-mcp.encompassconfirm.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://7gems.ai/v1/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://kovatools.com/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://mynaposter.com/api/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |
| `https://nordtell.com/api/mcp` | `PASS` | `PASS` | `PASS` | **PASS** |

## Per-Server Audit Results (Cohort 1: `MCP-PROTO-001 PASS`)

| Server | Ecosystem | Score (Grade) | Verdict | Passed / Failed / Skipped | Tools | `tools/list` ms | Failing Rules |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| `@modelcontextprotocol/server-everything` (1.0.0) | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 13 | 1.6 | — |
| `@modelcontextprotocol/server-memory` (1.0.0) | npm | 100 (A+) | **PASS** | 13 / 0 / 9 | 9 | 0.8 | — |
| `@modelcontextprotocol/server-sequential-thinking` (1.0.0) | npm | 100 (A+) | **PASS** | 11 / 0 / 11 | 1 | 1.0 | — |
| `@modelcontextprotocol/server-filesystem` (1.0.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 14 | 2.3 | — |
| `@modelcontextprotocol/server-puppeteer` (2025.5.12) | npm | 82 (B) | **FAIL** | 12 / 1 / 9 | 7 | 0.2 | `MCP-PROTO-003` |
| `@modelcontextprotocol/server-pdf` (2.0.4) | npm | 100 (A+) | **PASS** | 13 / 0 / 9 | 9 | 2.4 | — |
| `@upstash/context7-mcp` (4.9.7) | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 2 | 0.8 | — |
| `@playwright/mcp` (0.0.86) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 25 | 1.4 | — |
| `chrome-devtools-mcp` (1.15.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 33 | 3.6 | — |
| `@normahub/mcp-server` (1.0.0) _Reference server (Norma, offline snapshot mode)_ | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 7 | 2.6 | — |
| `duckduckgo-mcp-server` (0.1.2) | npm | 100 (A+) | **PASS** | 11 / 0 / 11 | 1 | 0.6 | — |
| `mcp-server-commands` (0.8.2) | npm | 82 (B) | **FAIL** | 11 / 1 / 10 | 1 | 0.9 | `MCP-PROTO-003` |
| `@executeautomation/playwright-mcp-server` (1.0.12) | npm | 100 (A+) | **PASS** | 13 / 0 / 9 | 33 | 0.4 | — |
| `sequential-thinking-mcp` (1.0.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 4 | 0.5 | — |
| `mcp-knowledge-graph` (1.3.2) | npm | 82 (B) | **FAIL** | 11 / 1 / 10 | 10 | 1.1 | `MCP-PROTO-003` |
| `excel-mcp-server` (1.0.0) | npm | 64 (D) | **FAIL** | 12 / 2 / 8 | 3 | 2.0 | `MCP-PROTO-007`, `MCP-PROTO-006` |
| `mcp-mermaid` (0.4.1) | npm | 82 (B) | **FAIL** | 10 / 1 / 11 | 1 | 0.2 | `MCP-PROTO-003` |
| `pretrip-mcp` (1.0.1) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 2 | 0.9 | — |
| `@hisma/server-puppeteer` (0.6.5) | npm | 82 (B) | **FAIL** | 12 / 1 / 9 | 7 | 0.6 | `MCP-PROTO-003` |
| `puppeteer-mcp-server` (0.7.2) | npm | 82 (B) | **FAIL** | 12 / 1 / 9 | 8 | 0.8 | `MCP-PROTO-003` |
| `ifconfig-mcp` (0.1.0) | npm | 64 (D) | **FAIL** | 11 / 2 / 9 | 2 | 0.8 | `MCP-PROTO-003`, `MCP-PROTO-004` |
| `bounded-filesystem-mcp` (0.1.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 14 | 1.3 | — |
| `@ui5/mcp-server` (0.3.3) | npm | 90 (A) | **FAIL** | 11 / 1 / 10 | 10 | 1.9 | `MCP-SCHEMA-003` |
| `@sap-ux/fiori-mcp-server` (1.18.9) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 9 | 7.8 | — |
| `filesystem-mcp` (2.0.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 4 | 1.2 | — |
| `fetch-mcp` (0.0.5) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 2 | 0.3 | — |
| `mcp-shell` (0.1.3) | npm | 64 (D) | **FAIL** | 10 / 2 / 10 | 1 | 0.2 | `MCP-PROTO-003`, `MCP-PROTO-004` |
| `mcp-obsidian` (1.0.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 2 | 0.3 | — |
| `@wonderwhy-er/desktop-commander` (0.3.5) | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 25 | 1.9 | — |
| `@iflow-mcp/mcp-starter` (0.2.0) | npm | 100 (A+) | **PASS** | 11 / 0 / 11 | 1 | 0.3 | — |
| `@thunder_ai/mcp-element-ui` (1.1.9) | npm | 82 (B) | **FAIL** | 11 / 1 / 10 | 13 | 0.3 | `MCP-PROTO-006` |
| `@szjc/szjc-mcp-server` (1.0.24) | npm | 82 (B) | **FAIL** | 11 / 1 / 10 | 13 | 0.2 | `MCP-PROTO-006` |
| `mcp-starter` (0.1.0) | npm | 64 (D) | **FAIL** | 10 / 2 / 10 | 1 | 0.2 | `MCP-PROTO-003`, `MCP-PROTO-004` |
| `terry-mcp` (0.3.0) | npm | 100 (A+) | **PASS** | 11 / 0 / 11 | 1 | 0.2 | — |
| `tea-color-to-vars-mcp-server` (1.0.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 1 | 0.8 | — |
| `hyper-mcp-shell` (1.1.2) | npm | 82 (B) | **FAIL** | 10 / 1 / 11 | 1 | 0.3 | `MCP-PROTO-006` |
| `mcp-server-fetch` (2026.12.5) | pypi | 100 (A+) | **PASS** | 13 / 0 / 9 | 1 | 0.5 | — |
| `mcp-server-time` (2026.12.5) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 3 | 0.9 | — |
| `mcp-server-git` (2026.12.5) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 14 | 1.3 | — |
| `markitdown-mcp` (0.0.1a9) | pypi | 100 (A+) | **PASS** | 13 / 0 / 9 | 1 | 0.3 | — |
| `wikipedia-mcp` (2.0.1) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 22 | 4.1 | — |
| `duckduckgo-mcp-server` (0.7.0) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 3 | 1.0 | — |
| `arxiv-mcp-server` (0.8.2) | pypi | 82 (B) | **FAIL** | 12 / 1 / 9 | 19 | 1.6 | `MCP-PROTO-007` |
| `mcp-server-calculator` (0.2.1) | pypi | 82 (B) | **FAIL** | 12 / 1 / 9 | 1 | 1.1 | `MCP-PROTO-007` |
| `mcp-yahoo-finance` (0.2.0) | pypi | 100 (A+) | **PASS** | 12 / 0 / 10 | 21 | 1.1 | — |
| `excel-mcp-server` (2.3.9) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 46 | 2.9 | — |
| `mcp-shell-server` (1.1.15) | pypi | 82 (B) | **FAIL** | 10 / 1 / 11 | 1 | 0.6 | `MCP-PROTO-007` |
| `https://mcp.deepwiki.com/mcp` (4.0.2) | http | 96 (A) | **FAIL** | 17 / 1 / 4 | 3 | 784.1 | `MCP-HTTP-001` |
| `https://docs.mcp.cloudflare.com/mcp` (0.5.0) | http | 100 (A+) | **PASS** | 17 / 0 / 5 | 2 | 460.6 | — |
| `https://mcp.exa.ai/mcp` (3.7.0) | http | 86 (B) | **FAIL** | 16 / 2 / 4 | 2 | 573.3 | `MCP-HTTP-001`, `MCP-HTTP-004` |
| `https://mcp.svelte.dev/mcp` (0.0.1) | http | 76 (C) | **FAIL** | 15 / 3 / 4 | 4 | 659.0 | `MCP-HTTP-001`, `MCP-HTTP-002`, `MCP-HTTP-004` |
| `base-memecoin-guard-mcp` (0.1.1) | pypi | 100 (A+) | **PASS** | 12 / 0 / 10 | 22 | 0.9 | — |
| `call-grokbot` (0.1.2) | npm | 100 (A+) | **PASS** | 13 / 0 / 9 | 4 | 0.8 | — |
| `@dakaio/domainscout-mcp` (2.0.3) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 1 | 1.0 | — |
| `eol-check-mcp` (0.1.2) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 4 | 1.3 | — |
| `@renzo.johnson/google-drive-mcp` (26.11.15) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 4 | 0.6 | — |
| `@swins/intent-engineering-mcp` (0.2.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 3 | 0.6 | — |
| `justdrop-mcp` (0.1.6) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 4 | 0.6 | — |
| `korova-mcp` (0.1.0) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 24 | 0.7 | — |
| `@gradusmusic/notation-mcp` (0.8.0) | npm | 90 (A) | **FAIL** | 11 / 1 / 10 | 20 | 0.8 | `MCP-SCHEMA-002` |
| `oddsrail` (0.19.0) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 42 | 1.4 | — |
| `peeptrend-mcp` (0.1.2) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 13 | 1.0 | — |
| `@aioproductoscom/mcp-studio` (0.2.6) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 14 | 0.8 | — |
| `tollwarden` (1.6.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 12 | 1.1 | — |
| `vedetta-mcp` (2.0.10) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 23 | 2.4 | — |
| `yourcompanyos-discovery-mcp` (1.0.0) | npm | 82 (B) | **FAIL** | 12 / 1 / 9 | 4 | 0.2 | `MCP-PROTO-003` |
| `apexcharts-mcp` (0.14.1) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 23 | 1.9 | — |
| `calculiva-mcp` (0.2.0) | npm | 100 (A+) | **PASS** | 13 / 0 / 9 | 4 | 3.7 | — |
| `elicitly` (0.8.10) | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 4 | 1.3 | — |
| `@ferscloud/fers-mcp` (2.124.2) | npm | 90 (A) | **FAIL** | 13 / 1 / 8 | 36 | 2.6 | `MCP-SCHEMA-003` |
| `jobyap-mcp` (1.1.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 9 | 143.0 | — |
| `limzo-mcp` (1.3.1) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 3 | 238.6 | — |
| `@zendiq/mcp` (1.0.6) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 3 | 0.4 | — |
| `nudg3-mcp` (1.1.0) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 11 | 1.9 | — |
| `oceanalt-aml-mcp` (0.7.7) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 16 | 1.4 | — |
| `todoglow-mcp` (1.1.2) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 8 | 1.0 | — |
| `@scopeblind/verify-mcp` (0.1.3) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 4 | 1.4 | — |
| `wikidata-google-knowledge-mcp` (0.3.0) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 8 | 0.6 | — |
| `x402-endpoint-search` (1.0.1) | npm | 82 (B) | **FAIL** | 10 / 1 / 11 | 1 | 0.6 | `MCP-PROTO-007` |
| `@renzo.johnson/youtube-mcp` (26.11.15) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 9 | 0.9 | — |
| `apiguru-mcp` (1.1.73) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 18 | 2.5 | — |
| `@foreverworks/mcp-bucharest-transit` (0.1.1) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 7 | 1.4 | — |
| `dwelldelta-mcp` (0.18.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 8 | 2.9 | — |
| `@formachines/errata-mcp` (0.1.3) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 3 | 0.5 | — |
| `feeling-search-mcp` (0.2.6) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 5 | 0.2 | — |
| `galaxymovies-mcp` (1.0.3) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 7 | 0.7 | — |
| `hypr-cua-mcp` (0.2.0) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 41 | 0.9 | — |
| `json-repair-lite` (1.0.3) | pypi | 82 (B) | **FAIL** | 13 / 1 / 8 | 2 | 1.4 | `MCP-PROTO-007` |
| `@axonscape/launchpad-mcp` (0.3.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 8 | 0.2 | — |
| `@spideriq/mcp-mail` (1.15.1) | npm | 82 (B) | **FAIL** | 11 / 1 / 10 | 97 | 2.0 | `MCP-PROTO-003` |
| `nove-mcp` (1.0.0) | npm | 100 (A+) | **PASS** | 13 / 0 / 9 | 3 | 92.0 | — |
| `oxford-ledge-mcp` (3.8.4) | pypi | 100 (A+) | **PASS** | 12 / 0 / 10 | 29 | 0.5 | — |
| `peppyneuron-mcp` (0.1.4) | npm | 72 (C) | **FAIL** | 6 / 2 / 14 | — | 0.3 | `MCP-PROTO-002`, `MCP-PROTO-003` |
| `quanttogo-mcp` (1.1.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 12 | 761.8 | — |
| `@easyonward/mcp-server` (0.2.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 2 | 0.5 | — |
| `tanvo-mcp` (0.2.1) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 10 | 1.2 | — |
| `yomio-mcp-stdio` (1.0.0) | npm | 82 (B) | **FAIL** | 11 / 1 / 10 | 28 | 915.0 | `MCP-PROTO-003` |
| `blixtworks-mcp` (1.1.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 4 | 0.5 | — |
| `mcp-church` (1.0.0) | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 11 | 390.4 | — |
| `fetchkiosk-mcp` (0.2.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 22 | 1.1 | — |
| `@lintelly/hr-deutschland` (0.3.4) | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 38 | 1.8 | — |
| `intodns-mcp` (1.11.3) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 45 | 4.6 | — |
| `json-shaper-lite` (1.1.4) | pypi | 82 (B) | **FAIL** | 13 / 1 / 8 | 2 | 2.9 | `MCP-PROTO-007` |
| `kogiqa-mcp` (1.3.184) | npm | 82 (B) | **FAIL** | 11 / 1 / 10 | 47 | 0.4 | `MCP-PROTO-003` |
| `mcparmory-google-sheets` (1.0.3) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 17 | 53.0 | — |
| `obra-cto` (0.3.1) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 5 | 1.1 | — |
| `@agentgate-builder/pkgguard` (0.1.1) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 2 | 0.9 | — |
| `quorum-mcp-server` (4.0.0) | npm | 90 (A) | **FAIL** | 12 / 1 / 9 | 16 | 1.0 | `MCP-SCHEMA-003` |
| `random-profiles-mcp` (1.4.4) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 8 | 0.8 | — |
| `@metricspot/mcp-server` (0.1.2) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 6 | 0.4 | — |
| `@cmdrvl/twinning-mcp` (0.7.1) | npm | 90 (A) | **FAIL** | 11 / 1 / 10 | 7 | 0.2 | `MCP-SCHEMA-002` |
| `utilvo-mcp-server` (1.0.0) | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 4 | 0.2 | — |
| `vertical-marketplace-mcp` (0.1.0) | npm | 82 (B) | **FAIL** | 11 / 1 / 10 | 55 | 259.8 | `MCP-PROTO-003` |
| `withparallel-google-ads-audit` (0.1.0) | pypi | 82 (B) | **FAIL** | 11 / 1 / 10 | 3 | 1.0 | `MCP-PROTO-003` |
| `@readfetch/mcp-x402-proxy` (0.1.26) | npm | 72 (C) | **FAIL** | 10 / 2 / 10 | 15 | 222.9 | `MCP-SCHEMA-002`, `MCP-PROTO-003` |
| `mcp-youtube-transcripts` (0.2.0) | npm | 100 (A+) | **PASS** | 11 / 0 / 11 | 1 | 89.2 | — |
| `@ellul-estate/clauselane-com-clauselane-contract-register-tools-mcp` (1.0.0) | npm | 100 (A+) | **PASS** | 13 / 0 / 9 | 7 | 1.1 | — |
| `deletedtweetsviewer-mcp` (1.0.1) | npm | 82 (B) | **FAIL** | 7 / 1 / 14 | — | 215.8 | `MCP-PROTO-002` |
| `@ellul-estate/eorcompass-com-eor-pricing-index-mcp` (1.0.0) | npm | 100 (A+) | **PASS** | 13 / 0 / 9 | 7 | 0.5 | — |
| `hproxy-mcp` (1.0.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 3 | 254.3 | — |
| `joan-mcp` (0.1.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 3 | 0.2 | — |
| `kedimeet-mcp` (1.1.0) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 5 | 0.7 | — |
| `@veranoapp/linkonda-mcp` (0.1.6) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 7 | 0.8 | — |
| `@percher/mcp` (2.0.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 61 | 1.2 | — |
| `newsbyagents-mcp` (0.2.0) | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 6 | 2.2 | — |
| `orisha-data-mcp` (0.1.1) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 4 | 0.5 | — |
| `stochastly-mcp` (0.2.2) | pypi | 72 (C) | **FAIL** | 10 / 2 / 10 | 29 | 1.1 | `MCP-SCHEMA-003`, `MCP-PROTO-007` |
| `vp0-mcp` (0.3.0) | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 9 | 0.8 | — |
| `@eazetech/website-security-audit-mcp` (0.1.1) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 3 | 1.2 | — |
| `@tensorfeed/x402-base-mcp` (0.2.1) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 15 | 1.0 | — |
| `backtest-auditor` (0.7.0) | pypi | 100 (A+) | **PASS** | 14 / 0 / 8 | 6 | 0.6 | — |
| `devglow-mcp` (1.8.0) | npm | 90 (A) | **FAIL** | 11 / 1 / 10 | 19 | 1.7 | `MCP-SCHEMA-003` |
| `@simonmak-ascent/esg-hub-mcp` (1.4.3) | npm | 100 (A+) | **PASS** | 13 / 0 / 9 | 15 | 3.7 | — |
| `feush-mcp` (0.2.0-beta.7) | npm | 100 (A+) | **PASS** | 13 / 0 / 9 | 7 | 0.3 | — |
| `@renzo.johnson/google-docs-mcp` (26.11.15) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 3 | 0.6 | — |
| `@autonomous-ai/harness-mcp` (0.2.0) | npm | 100 (A+) | **PASS** | 11 / 0 / 11 | 1 | 0.2 | — |
| `jidoseal-mcp` (0.3.2) | pypi | 100 (A+) | **PASS** | 12 / 0 / 10 | 6 | 0.1 | — |
| `kavel-mcp` (0.1.1) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 4 | 0.7 | — |
| `prometiam-risk-mcp` (0.4.95) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 39 | 9.7 | — |
| `@aquex/reasonbook` (4.17.0) | npm | 72 (C) | **FAIL** | 11 / 2 / 9 | 15 | 1.4 | `MCP-SCHEMA-002`, `MCP-PROTO-003` |
| `spaces-mcp-server` (1.10.0) | npm | 100 (A+) | **PASS** | 13 / 0 / 9 | 30 | 0.4 | — |
| `trademark-clearance-mcp` (0.11.7) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 12 | 1.3 | — |
| `ue-conduit` (2.0.1065) | npm | 100 (A+) | **PASS** | 14 / 0 / 8 | 35 | 6.9 | — |
| `@keyhalve/verify-mcp` (0.1.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 3 | 179.6 | — |
| `@agentgate-builder/x402fix` (0.1.0) | npm | 100 (A+) | **PASS** | 11 / 0 / 11 | 1 | 0.6 | — |
| `ahfh-mcp` (1.0.1) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 6 | 0.9 | — |
| `bellwether-mcp` (0.1.0) | npm | 100 (A+) | **PASS** | 12 / 0 / 10 | 5 | 0.5 | — |
| `@ellul-estate/carbikly-com-carbikly-tools-mcp` (1.0.0) | npm | 100 (A+) | **PASS** | 13 / 0 / 9 | 7 | 0.4 | — |
| `https://mcp.calleri.ch/mcp` (1.0.0) | http | 82 (B) | **FAIL** | 15 / 1 / 6 | 2 | 927.0 | `MCP-PROTO-007` |
| `https://howtomakemoneyonsnapchat.com/mcp` (1.4.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 8 | 796.3 | `MCP-SCHEMA-002`, `MCP-HTTP-001` |
| `https://app.krosos.com/api/mcp` (1dfd8315f1ddd156ee7f835fd910861a0acd6841) | http | 82 (B) | **FAIL** | 15 / 1 / 6 | 93 | 179.5 | `MCP-PROTO-003` |
| `https://newlithicrobotics.com/mcp` (1.0.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 5 | 206.0 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://mcp.ortexo.com/mcp` (1.2.0) | http | 68 (D) | **FAIL** | 14 / 3 / 5 | 44 | 164.4 | `MCP-PROTO-003`, `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://stmtai.com/mcp` (1.0.0) | http | 82 (B) | **FAIL** | 15 / 1 / 6 | 5 | 298.1 | `MCP-PROTO-003` |
| `https://mcp.bolduclogistique.ca/mcp` (1.0.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 6 | 98.7 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://hostlo.ai/mcp` (0.1.0) | http | 60 (D) | **FAIL** | 13 / 3 / 6 | 36 | 266.1 | `MCP-PROTO-003`, `MCP-PROTO-007`, `MCP-HTTP-001` |
| `https://icons.oma-kase.com/mcp` (0.10.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 3 | 206.5 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://kbasevo.com/mcp` (1.0.0) | http | 96 (A) | **FAIL** | 16 / 1 / 5 | 7 | 416.4 | `MCP-HTTP-001` |
| `https://mcp.normhyra.ai/` (0.1.0) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 5 | 2311.9 | `MCP-HTTP-001` |
| `https://promptmentions.com/api/mcp` (1.1.0) | http | 54 (D) | **FAIL** | 13 / 3 / 6 | 12 | 138.5 | `MCP-SCHEMA-003`, `MCP-PROTO-003`, `MCP-PROTO-007` |
| `https://scratchdb.com/mcp/` (1.2.0) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 6 | 185.3 | `MCP-HTTP-001` |
| `https://api.wellspent.co/mcp` (1.0.0) | http | 90 (A) | **FAIL** | 16 / 1 / 5 | 7 | 208.6 | `MCP-HTTP-001` |
| `https://api.yourmelody.ai/mcp` (1.0.0) | http | 100 (A+) | **PASS** | 16 / 0 / 6 | 2 | 774.2 | — |
| `https://zuerstzuhause.ch/mcp` (d26e7f96b254a30540ed94ff18fdcdc90e581c71) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 2 | 55.2 | `MCP-HTTP-001` |
| `https://agr.speedydrone.ca/mcp` (1.2.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 7 | 736.8 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://mcp.breckenwander.com/mcp` (0.2.0) | http | 68 (D) | **FAIL** | 14 / 3 / 5 | 4 | — | `MCP-PROTO-007`, `MCP-PROTO-008`, `MCP-HTTP-001` |
| `https://datacommenter.com/wp-json/tdc/v1/mcp` (1.0.0) | http | 80 (B) | **FAIL** | 14 / 2 / 6 | 17 | 514.6 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://www.expressnumber.com/api/mcp` (0.1.0) | http | 60 (D) | **FAIL** | 13 / 3 / 6 | 3 | 208.1 | `MCP-PROTO-003`, `MCP-PROTO-007`, `MCP-HTTP-001` |
| `https://jobsglitch.com/mcp` (1.2.0) | http | 100 (A+) | **PASS** | 16 / 0 / 6 | 5 | 107.6 | — |
| `https://kerbtape.com/mcp` (1.1.0) | http | 96 (A) | **FAIL** | 16 / 1 / 5 | 10 | 379.6 | `MCP-HTTP-001` |
| `https://receptionistcosts.com/mcp` (1.0.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 3 | 150.2 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://api.toolocate.com/mcp` (1.0.0) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 4 | 271.4 | `MCP-HTTP-001` |
| `https://mcp.unitedpetclub.com` (1.0.16) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 116 | 1578.7 | `MCP-HTTP-001` |
| `https://mcp.bidbudai.com/mcp` (1.2.0) | http | 96 (A) | **FAIL** | 17 / 1 / 4 | 5 | 185.2 | `MCP-HTTP-001` |
| `https://datasheetvend.com/api/mcp` (1.0.0) | http | 78 (C) | **FAIL** | 14 / 2 / 6 | 66 | 1853.9 | `MCP-PROTO-003`, `MCP-HTTP-001` |
| `https://grants.ayskilllab.com/mcp` (1.0.0) | http | 100 (A+) | **PASS** | 16 / 0 / 6 | 5 | 147.2 | — |
| `https://homeenergyalmanac.com/mcp` (1.0.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 2 | 175.3 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://www.itseasy.co/api/mcp` (1.0.0) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 3 | 690.1 | `MCP-HTTP-001` |
| `https://api.qorlie.com/mcp` (0.3.1) | http | 58 (D) | **FAIL** | 12 / 4 / 6 | 11 | 459.2 | `MCP-SCHEMA-003`, `MCP-PROTO-007`, `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://theswarmhq.com/mcp` (1.0.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 25 | 546.2 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://mcp.yentaknows.ai/mcp` (0.2.0) | http | 100 (A+) | **PASS** | 18 / 0 / 4 | 18 | 479.9 | — |
| `https://api.agent-preflight.com/mcp` (0.3.0) | http | 100 (A+) | **PASS** | 16 / 0 / 6 | 2 | 685.3 | — |
| `https://mcp.deyaho.com/mcp` (0.1.16) | http | 50 (D) | **FAIL** | 12 / 4 / 6 | 6 | 119.2 | `MCP-PROTO-003`, `MCP-PROTO-007`, `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://eclipsemission.com/mcp` (1.1.1) | http | 96 (A) | **FAIL** | 17 / 1 / 4 | 6 | 154.4 | `MCP-HTTP-001` |
| `https://govapiatlas.com/mcp` (1.0.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 2 | 96.2 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://jetopolis.app/mcp` (20cbc16) | http | 34 (F) | **FAIL** | 14 / 2 / 5 | 7 | 1173.1 | `MCP-PROTO-004`, `MCP-PROTO-007`, `MCP-HTTP-001` |
| `https://mcp.nobleblocks.com/mcp` (4.0.0) | http | 96 (A) | **FAIL** | 17 / 1 / 4 | 11 | 234.3 | `MCP-HTTP-001` |
| `https://qubesync.com/mcp` (1.0.0) | http | 76 (C) | **FAIL** | 13 / 3 / 6 | 268 | 474.9 | `MCP-SCHEMA-003`, `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://yamagishi.sakuraweb.com/mcp/` (0.1.0) | http | 86 (B) | **FAIL** | 15 / 2 / 5 | 3 | 377.6 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://mcp.dosvirgos.com/docs/mcp` (1.1.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 2 | 88.2 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://mcp.fireshift.ai/mcp` (1.0.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 2 | 172.0 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://ismsdirectory.com/api/mcp` (1.4.0) | http | 90 (A) | **FAIL** | 16 / 1 / 5 | 4 | 204.2 | `MCP-HTTP-004` |
| `https://patientvo.com/mcp` (1.0.0) | http | 96 (A) | **FAIL** | 16 / 1 / 5 | 7 | 364.6 | `MCP-HTTP-001` |
| `https://qumge.com/mcp` (1.2.0) | http | 76 (C) | **FAIL** | 13 / 3 / 6 | 23 | 279.7 | `MCP-SCHEMA-002`, `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://superhotgeo.com/mcp` (1.1.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 7 | 232.3 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://www.twominutetoolkit.com/mcp` (1.0.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 23 | 247.6 | `MCP-SCHEMA-003`, `MCP-HTTP-001` |
| `https://www.undetectedgpt.ai/api/mcp` (1.0.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 2 | 198.2 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://votepredictor.com/api/mcp` (1.0.0) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 4 | 634.4 | `MCP-HTTP-001` |
| `https://whatismyiper.com/api/mcp` (1.1.0) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 6 | 151.3 | `MCP-HTTP-001` |
| `https://www.domainposture.com/mcp/mcp` (0.1.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 22 | 1178.0 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://essentras.com/api/mcp` (1.7.0) | http | 78 (C) | **FAIL** | 15 / 2 / 5 | 10 | 209.1 | `MCP-PROTO-007`, `MCP-HTTP-001` |
| `https://generategreetings.com/api/mcp` (1.1.0) | http | 100 (A+) | **PASS** | 17 / 0 / 5 | 3 | 289.4 | — |
| `https://hadacart.com/api/catalog/mcp` (1.1.0) | http | 90 (A) | **FAIL** | 15 / 1 / 6 | 5 | 390.0 | `MCP-SCHEMA-002` |
| `https://www.infinityvolume.com/api/mcp` (1.3.1) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 12 | 618.5 | `MCP-HTTP-001`, `MCP-HTTP-004` |
| `https://www.joinsandwich.com/api/mcp` (0.1.2) | http | 76 (C) | **FAIL** | 13 / 3 / 6 | 3 | 283.6 | `MCP-HTTP-001`, `MCP-HTTP-002`, `MCP-HTTP-003` |
| `https://kahvetabela.com/api/mcp` (1.0.0) | http | 86 (B) | **FAIL** | 15 / 2 / 5 | 8 | 133.6 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://mamatool.com/mcp` (1.0.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 5 | 122.3 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://nittim.com/api/mcp?src=registry` (0.2.0+f9a0f4f) | http | 42 (F) | **FAIL** | 14 / 2 / 5 | 15 | — | `MCP-PROTO-003`, `MCP-PROTO-008`, `MCP-HTTP-001` |
| `https://usgrowzones.com/mcp` (1.0.0) | http | 90 (A) | **FAIL** | 15 / 1 / 6 | 4 | 158.0 | `MCP-HTTP-002` |
| `https://mcp.vaytax.com/mcp` (1.1.0) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 3 | 103.3 | `MCP-HTTP-001` |
| `https://x402.n9t2.com/mcp` (1.7.0) | http | 82 (B) | **FAIL** | 17 / 1 / 4 | 22 | 1490.3 | `MCP-PROTO-007` |
| `https://www.absolutebestair.com/api/mcp` (1.0.0) | http | 100 (A+) | **PASS** | 16 / 0 / 6 | 7 | 720.1 | — |
| `https://mcp.boostermage.com/mcp` (1.0.4) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 15 | 728.8 | `MCP-HTTP-001` |
| `https://free100realtorleads.com/api/mcp` (1.0.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 3 | 140.1 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://interaction-checker.com/mcp` (1.0.0) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 8 | 116.4 | `MCP-HTTP-001` |
| `https://keepbal.com/mcp` (1.0.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 4 | 164.0 | `MCP-SCHEMA-003`, `MCP-HTTP-001` |
| `https://legalheadquarters.com/mcp` (1.0.1) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 4 | 207.4 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://mcp-data.tunnelmind.ai/mcp` (1.0.0) | http | 40 (F) | **FAIL** | 12 / 5 / 5 | 114 | 164.9 | `MCP-PROTO-003`, `MCP-PROTO-007`, `MCP-HTTP-001`, `MCP-HTTP-002`, `MCP-HTTP-003` |
| `https://nofussblueprint.com/mcp` (1.0.0) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 6 | 197.1 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://qurangallery.com/mcp/shamela` (0.3.0) | http | 78 (C) | **FAIL** | 16 / 2 / 4 | 15 | 268.9 | `MCP-PROTO-003`, `MCP-HTTP-001` |
| `https://run1ads.ai/mcp/rpc` (v1.0 · 2026-10-16 · consultant) | http | 50 (D) | **FAIL** | 12 / 4 / 6 | 19 | 249.4 | `MCP-PROTO-003`, `MCP-PROTO-007`, `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://mcp.seatwifi.com/mcp` (1.2.2) | http | 96 (A) | **FAIL** | 16 / 1 / 5 | 12 | 653.1 | `MCP-HTTP-001` |
| `https://useplek.com/mcp/` | http | 96 (A) | **FAIL** | 17 / 1 / 4 | 8 | 185.3 | `MCP-HTTP-001` |
| `https://webmatik.ai/mcp` (1.0.0) | http | 68 (D) | **FAIL** | 13 / 3 / 6 | 2 | 194.4 | `MCP-PROTO-003`, `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://x402.fablerlabs.com/mcp` (1.0.5) | http | 86 (B) | **FAIL** | 14 / 2 / 6 | 2 | 129.6 | `MCP-HTTP-001`, `MCP-HTTP-002` |
| `https://mcp.aircargomcp.com/mcp` (0.1.0) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 3 | 374.7 | `MCP-HTTP-001` |
| `https://bonissystems.com/api/knox/agents/booking-request/mcp` (1.0.0) | http | 58 (D) | **FAIL** | 12 / 4 / 6 | 3 | 269.9 | `MCP-PROTO-003`, `MCP-HTTP-001`, `MCP-HTTP-002`, `MCP-HTTP-003` |
| `https://hallucinatte.com/mcp` (1.0.0) | http | 90 (A) | **FAIL** | 15 / 1 / 6 | 16 | 310.0 | `MCP-SCHEMA-003` |
| `https://ip99.com/mcp` (1.0.0) | http | 72 (C) | **FAIL** | 13 / 2 / 7 | 1 | 355.2 | `MCP-PROTO-003`, `MCP-HTTP-002` |
| `https://mcp.joinbuffet.com/mcp` (1.1.0) | http | 100 (A+) | **PASS** | 18 / 0 / 4 | 5 | 490.0 | — |
| `https://lpreportly.com/mcp` (1.0.0) | http | 96 (A) | **FAIL** | 16 / 1 / 5 | 7 | 441.2 | `MCP-HTTP-001` |
| `https://portageprep.ca/mcp` (1.1.0) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 4 | 273.5 | `MCP-HTTP-001` |
| `https://sellcodebasetoai.com/mcp` (1.0.0) | http | 96 (A) | **FAIL** | 15 / 1 / 6 | 3 | 503.8 | `MCP-HTTP-001` |

## Excluded Targets (Unreachable, Env-Gated, or Install/Handshake Failure)

| Target | Ecosystem | Stage Status | Detail |
| --- | --- | --- | --- |
| `@jsonresume/mcp` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `@mcp-monorepo/weather` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (    at async asyncRunEntryPointWithESMLoader (node:internal/modules/run_ |
| `mcp-fetch-node` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `learn-mcp` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  requireStack: [;     '<sandbox>/npm/learn-mcp/node_modules/learn-mcp/d |
| `prisma` | npm | `install_failed` | Handshake did not complete |
| `sqlite-mcp-server` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/sqlite-mcp-alt/lib/python3.13/site-packages/sqlite_ |
| `mcp-python-interpreter` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/mcp-python-interpreter/lib/python3.13/site-packages |
| `mcp-server-reddit` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/mcp-server-reddit/lib/python3.13/site-packages/mcp_ |
| `mcp-pandas` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (    from . import server;   File "<sandbox>/uv/mcp-pandas/lib/python3.13 |
| `mcp-markdown` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/mcp-markdown/lib/python3.13/site-packages/mcp_markd |
| `paper-search-mcp` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/paper-search-mcp/lib/python3.13/site-packages/paper |
| `https://mcp.context7.com/mcp` | http | `runner_timeout` | mcpsheriff process timed out after 65s |
| `https://mcp.firecrawl.dev/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://gitmcp.io/modelcontextprotocol/specification` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://mcp.cloudflare.com/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `fair-value` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/fair-value-pypi/lib/python3.13/site-packages/mcp_se |
| `@toolprint/hypertool-mcp` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `lodekeep` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `meuhtml` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `qualiloop` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  QUALILOOP_TOKEN        a CLI sign-in token, for CI instead of qualiloo |
| `repocanvas` | npm | `evaluated` | initialize handshake failed: Timed out after 15.0s waiting for initialize |
| `unified-reading` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `@symbolon-city/wallet` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (set SYMBOLON_WALLET_PASSWORD (at least 12 characters) to protect the wal |
| `xbrlkit` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (usage: xbrlkit [-h] [--user-agent USER_AGENT];                {build,fet |
| `brandrail` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `docfig` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `@getmcpads/google-search-console-mcp-server` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly ({"ts":"2026-12-07T13:59:23.661Z","level":"error","platform":"cli","msg": |
| `hkex-filing-scraper` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (Error: MCP support is not installed. Install with: pip install "hkex-fil |
| `icemoon-mcp` | npm | `install_failed` | Handshake did not complete |
| `kane-beam` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `@zeugwerk/plcsense` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (@zeugwerk/plcsense: plcsense npm package does not support linux-x64. Sup |
| `qrblox-mcp` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (qrblox-mcp: missing QRBLOX_API_KEY.; Merchant tools require a Qrblox API |
| `@agentutility/mcp-rollforge` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly ([@agentutility/mcp-rollforge] FATAL: X402_PRIVATE_KEY env var is require |
| `soleil-clusters-mcp` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (Not signed in. Run `npx soleil-clusters-mcp login`, or set SOLEIL_API_TO |
| `ustaxrecords-mcp` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (Error: ustaxrecords-mcp: failed to load tax-sale data from https://ustax |
| `@offline-protocol/cli` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (      --org <ORG>  Organization to use for this command (id or name), ov |
| `@clize/inbox` | npm | `no_binary` | No bin entry resolved in package.json |
| `kashrock-mcp` | pypi | `evaluated` | initialize handshake failed: Timed out after 15.0s waiting for initialize |
| `raehyeon` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `@revclamp/unified-ats-jobs-mcp` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `veyora` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `@wilm-ai/wilma-cli` | npm | `install_timeout` | npm install timed out after 90s |
| `arxyne` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `dialmcp-connector` | npm | `install_timeout` | npm install timed out after 90s |
| `engineering-corpus` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (usage: corpus [-h] [--version];               {index,remove,search,eval, |
| `@snopek-games/godai` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `@workpods/local-seo` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `nginx-proxy-manager-mcp-full` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/nginx-proxy-manager-mcp-full-pypi/lib/python3.13/si |
| `@xianghairui/botnudge` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly ((node:69755) ExperimentalWarning: SQLite is an experimental feature and  |
| `@microsoft/fabric-mcp` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (info: DataFactory.MCP.Services.AuthenticationStateManager[0];       Publ |
| `go2fa` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `@asksakina/islamic-knowledge-mcp` | npm | `evaluated` | initialize handshake failed: Timed out after 15.0s waiting for initialize |
| `@getmcpads/pinterest-ads-mcp-server` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly ([pinterest-ads-mcp] ERROR config: Missing credentials: Set PINTEREST_ACC |
| `@spark-apps/quickpeek` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `@eclipsesource/review-guard-mcp` | npm | `evaluated` | initialize handshake failed: Timed out after 15.0s waiting for initialize |
| `toolaby` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `uk-companies-house-mcp` | npm | `evaluated` | initialize handshake failed: JSON-RPC error -32603: fetch failed |
| `arsguard` | pypi | `install_timeout` | uv pip install timed out after 90s |
| `@topy-ai/cfo-mcp` | npm | `evaluated` | initialize handshake failed: JSON-RPC error -32000: Not signed in. Run `cfo-cli login` (or set TOPY_API_KEY). |
| `intangible-valuation` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/intangible-valuation-pypi/bin/intangible-valuation- |
| `lopebase` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  a browser page for the person to approve.;   Or set LOPEBASE_TOKEN to  |
| `machins` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  File "<sandbox>/uv/machins-pypi/bin/machins", line 4, in <module>;     |
| `nauro` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (  setup                    Configure tool integrations.;   config        |
| `octapi-mcp` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `quasarui-mcp` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (    at StreamableHTTPClientTransport.send (file://<sandbox>/npm/quasarui |
| `dsail` | pypi | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (usage: dsail [-h] [--url URL] [--credential CREDENTIAL];              {v |
| `etincel` | npm | `evaluated` | initialize handshake failed: MCP server closed stdout unexpectedly (no stderr). |
| `https://digitalgemology.com/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://mcp.gage.cash/mcp?via=registry` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://api.industry-lens.com/mcp/public` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://leadproof.co/mcp` | http | `evaluated` | initialize handshake failed: HTTP 503 from https://leadproof.co/mcp on initialize: {"jsonrpc":"2.0","id":null,"error":{"code":-32000,"messag |
| `https://mcp.manawa.app/mcp` | http | `evaluated` | notifications/initialized failed: HTTP notify timed out on notifications/initialized |
| `https://mcp.qencode.com/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://api.remoote.app/remoote/agents/mcp` | http | `evaluated` | initialize handshake failed: HTTP transport error on initialize: [Errno -2] Name or service not known |
| `https://xurprise.ai/api/mcp` | http | `evaluated` | initialize handshake failed: HTTP transport error on initialize: [Errno -2] Name or service not known |
| `https://mcp.yellowkey.ai/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://zozin.be/api/mcp` | http | `evaluated` | notifications/initialized failed: HTTP notify timed out on notifications/initialized |
| `https://api.joinvorn.com/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://unitecargo.com/api/agent/v1/mcp` | http | `evaluated` | initialize handshake failed: HTTP 400 from https://unitecargo.com/api/agent/v1/mcp on initialize: {"jsonrpc":"2.0","id":1,"error":{"code":-3 |
| `https://mcp.xfix.ai/mcp` | http | `evaluated` | initialize handshake failed: HTTP transport error on initialize: [Errno -2] Name or service not known |
| `https://career.graphlog.ai/mcp` | http | `evaluated` | initialize handshake failed: Refusing HTTP 301 redirect on POST https://career.graphlog.ai/mcp -> https://app.rolerecord.com/mcp |
| `https://mcp.get-ctms.com/api/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://haltstate.ai/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://pocketdrives.ai/mcp` | http | `evaluated` | notifications/initialized failed: HTTP notify timed out on notifications/initialized |
| `https://scraperwatch.com/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://mcp.entscheidsuche.ch/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://www.lexploris.com/api/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://www.mihom.ca/mcp` | http | `evaluated` | initialize handshake failed: HTTP 403 from https://www.mihom.ca/mcp on initialize: <html> <head><title>403 Forbidden</title></head> <body> < |
| `https://api.ottodata.app/mcp` | http | `evaluated` | notifications/initialized failed: HTTP notify timed out on notifications/initialized |
| `https://mcp.prod.bap.horizonmedia.com/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://mcp.vibe-bi.ai` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://api.xpnai.app/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://mcp.zvonai.ai/v2/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://hourbun.com/api/v1/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://mcp.tryoids.com/mcp` | http | `evaluated` | initialize handshake failed: HTTP transport error on initialize: [Errno -2] Name or service not known |
| `https://api.useopsis.com/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://app.hazelchat.co/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://mafactureok.com/api/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://www.yerevanestate.am/api/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://mcp.aviansuite.com/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://sellcoursestoai.com/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://checkneatly.com/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://mcp.ghostedit.ai` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://humanendpoint.au/mcp` | http | `evaluated` | notifications/initialized failed: HTTP notify timed out on notifications/initialized |
| `https://journeyman.softwareengineeringprofessional.com/api/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://projectfingerprint.com/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://mcp.zebracat.ai/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://mcp.ditto.audio` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://flipdomain.ai/mcp` | http | `evaluated` | initialize handshake failed: HTTP 405 from https://flipdomain.ai/mcp on initialize:  |
| `https://qrforprint.com/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |
| `https://rend.ai/api/mcp` | http | `evaluated` | initialize handshake failed: HTTP request timed out after 15.0s on initialize |

## Reproducibility

```bash
python3 benchmarks/ecosystem-audit-2026/run_audit.py
```
