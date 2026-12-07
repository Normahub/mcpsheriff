#!/usr/bin/env python3
"""Generate SEO/GEO static assets (robots.txt, sitemap.xml, llms.txt, static HTML) from data."""

from __future__ import annotations

import html
import json
import re
import statistics
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mcpsheriff.compliance import compliance_dict  # noqa: E402

DOCS_DIR = REPO_ROOT / "docs"
DATA_PATH = DOCS_DIR / "data.json"
INDEX_PATH = DOCS_DIR / "index.html"
RESULTS_PATH = REPO_ROOT / "benchmarks" / "ecosystem-audit-2026" / "results.json"
METHODOLOGY_PATH = REPO_ROOT / "benchmarks" / "ecosystem-audit-2026" / "methodology.json"
BASE_URL = "https://normahub.github.io/mcpsheriff"
REPO_URL = "https://github.com/Normahub/mcpsheriff"
ORG_URL = "https://github.com/Normahub"

SHIELD_SVG = (
    '<svg viewBox="0 0 36 36" width="24" height="24" fill="none" '
    'xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
    '<path d="M18 3L5 8.5v9.2c0 8.1 5.5 14.3 13 16.3 7.5-2 13-8.2 13-16.3V8.5L18 3Z" '
    'fill="url(#ms-s)" stroke="#ffffff" stroke-opacity="0.22" stroke-width="1.4"/>'
    '<path d="M13 18.2l3.4 3.4L23.5 14" stroke="#ffffff" stroke-width="2.6" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    "<defs><linearGradient id=\"ms-s\" x1=\"5\" y1=\"3\" x2=\"31\" y2=\"34\" "
    'gradientUnits="userSpaceOnUse"><stop stop-color="#10b981"/>'
    '<stop offset="1" stop-color="#06b6d4"/></linearGradient></defs></svg>'
)

FAVICON_DATA_URI = (
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 36 36'%3E"
    "%3Crect width='36' height='36' rx='9' fill='%230f172a'/%3E"
    "%3Cpath d='M18 5L7 9.6v7.7c0 6.8 4.6 12 11 13.7 6.4-1.7 11-6.9 11-13.7V9.6L18 5Z' "
    "fill='%2310b981'/%3E"
    "%3Cpath d='M13.5 18l3 3 6-6.5' stroke='%23ffffff' stroke-width='2.4' fill='none' "
    "stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E"
)

OWASP_CONTROLS: list[tuple[str, str]] = [
    ("MCP01", "Token Mismanagement & Secret Exposure"),
    ("MCP02", "Privilege Escalation via Scope Creep"),
    ("MCP03", "Tool Poisoning & Metadata Manipulation"),
    ("MCP04", "Software Supply Chain Attacks & Tampering"),
    ("MCP05", "Command Injection & Unsafe Execution"),
    ("MCP06", "Prompt Injection via Contextual Payloads"),
    ("MCP07", "Insufficient Authentication & Origin Validation"),
    ("MCP08", "Lack of Audit and Telemetry"),
    ("MCP09", "Shadow MCP Servers & Cross-Server Hijacking"),
    ("MCP10", "Context Injection & Resource Over-Sharing"),
]

def _load_results_and_methodology() -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    results_payload = (
        json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
        if RESULTS_PATH.is_file()
        else None
    )
    methodology = (
        json.loads(METHODOLOGY_PATH.read_text(encoding="utf-8"))
        if METHODOLOGY_PATH.is_file()
        else None
    )
    return results_payload, methodology


def _compute_applicable_denominators(
    data: dict[str, Any],
    results_payload: dict[str, Any] | None,
) -> dict[str, tuple[int, str]]:
    s = data["stats"]
    handshake_ok = int(s["audited_handshake_ok"])
    http_count = int(s["http_count"])
    stdio_count = int(s["stdio_count"])

    scope_labels: dict[str, str] = {
        "MCP-HTTP-001": "Keyless HTTP endpoints",
        "MCP-HTTP-002": "Keyless HTTP endpoints",
        "MCP-HTTP-003": "Keyless HTTP endpoints",
        "MCP-HTTP-004": "Keyless HTTP endpoints",
        "MCP-HTTP-005": "Keyless HTTP endpoints",
        "MCP-HTTP-006": "Keyless HTTP endpoints",
        "MCP-PROTO-005": "Keyless HTTP endpoints",
        "MCP-PROTO-006": "Stdio servers (npm + PyPI)",
        "MCP-PROTO-004": "Servers declaring resources capability",
        "MCP-PROTO-009": "Cohort 1 servers with >1 deterministic candidate tool",
    }

    denoms: dict[str, tuple[int, str]] = {}
    if isinstance(results_payload, dict) and isinstance(results_payload.get("servers"), list):
        counts: dict[str, int] = {}
        for srv in results_payload["servers"]:
            if srv.get("cohort") != "conformance":
                continue
            for res in srv.get("results", []):
                if res.get("status") in ("pass", "fail", "error"):
                    rid = str(res["rule_id"])
                    counts[rid] = counts.get(rid, 0) + 1
        for rid, cnt in counts.items():
            denoms[rid] = (cnt, scope_labels.get(rid, "All Cohort 1 handshake-OK servers"))
        if denoms:
            return denoms

    return {
        "MCP-HTTP-001": (http_count, "Keyless HTTP endpoints"),
        "MCP-HTTP-002": (http_count, "Keyless HTTP endpoints"),
        "MCP-HTTP-003": (http_count, "Keyless HTTP endpoints"),
        "MCP-HTTP-004": (http_count, "Keyless HTTP endpoints"),
        "MCP-HTTP-005": (http_count, "Keyless HTTP endpoints"),
        "MCP-PROTO-006": (stdio_count, "Stdio servers (npm + PyPI)"),
        "MCP-PROTO-003": (handshake_ok, "All Cohort 1 handshake-OK servers"),
        "MCP-PROTO-007": (handshake_ok, "All Cohort 1 handshake-OK servers"),
        "MCP-SCHEMA-002": (handshake_ok, "All Cohort 1 handshake-OK servers"),
        "MCP-SCHEMA-003": (handshake_ok, "All Cohort 1 handshake-OK servers"),
    }


def _esc(val: object) -> str:
    return html.escape(str(val), quote=True)


def _replace_marker(text: str, marker: str, body: str) -> str:
    start = f"<!-- {marker}_START -->"
    end = f"<!-- {marker}_END -->"
    pat = re.compile(re.escape(start) + r".*?" + re.escape(end), re.DOTALL)
    replacement = f"{start}\n{body}\n{end}"
    if pat.search(text):
        return pat.sub(replacement, text, count=1)
    return text


def _compute_split_metrics(data: dict[str, Any]) -> dict[str, Any]:
    conf = data["conformance"]
    stdio_lats = [
        float(s["latency_ms"])
        for s in conf
        if s.get("ecosystem") in ("npm", "pypi") and s.get("latency_ms") is not None
    ]
    http_lats = [
        float(s["latency_ms"])
        for s in conf
        if s.get("ecosystem") == "http" and s.get("latency_ms") is not None
    ]
    stdio_p50 = round(statistics.median(stdio_lats), 1) if stdio_lats else 0.0
    http_p50 = round(statistics.median(http_lats), 1) if http_lats else 0.0

    # Registered vendor domain deduplication for Cohort 2 (*.mcp.cloudflare.com -> 1 vendor)
    vendors: dict[str, bool] = {}
    for srv in data["oauth_401"]:
        host = (urlsplit(srv["target"]).hostname or "").lower()
        parts = host.split(".")
        vendor = "cloudflare.com" if host.endswith(".cloudflare.com") else ".".join(parts[-2:])
        vendors[vendor] = vendors.get(vendor, True) and bool(srv.get("oauth_ready"))
    oauth_unique_total = len(vendors)
    oauth_unique_ready = sum(1 for ok in vendors.values() if ok)

    return {
        "stdio_p50_ms": stdio_p50,
        "http_p50_ms": http_p50,
        "oauth_unique_total": oauth_unique_total,
        "oauth_unique_ready": oauth_unique_ready,
        "oauth_unique_pct": round(100.0 * oauth_unique_ready / max(oauth_unique_total, 1), 1),
    }


def _write_robots() -> None:
    content = "\n".join(
        [
            "User-agent: *",
            "Allow: /",
            "",
            "User-agent: Googlebot",
            "Allow: /",
            "",
            "User-agent: OAI-SearchBot",
            "Allow: /",
            "",
            "User-agent: GPTBot",
            "Allow: /",
            "",
            "User-agent: ClaudeBot",
            "Allow: /",
            "",
            "User-agent: PerplexityBot",
            "Allow: /",
            "",
            f"Sitemap: {BASE_URL}/sitemap.xml",
            "",
        ]
    )
    (DOCS_DIR / "robots.txt").write_text(content, encoding="utf-8")


def _write_sitemap(lastmod: str) -> None:
    urls = [
        (f"{BASE_URL}/", "1.0", "weekly"),
        (f"{BASE_URL}/check/", "0.9", "weekly"),
        (f"{BASE_URL}/state-of-mcp-security-2026/", "0.9", "weekly"),
        (f"{BASE_URL}/rules/", "0.9", "weekly"),
        (f"{BASE_URL}/reports/state-of-mcp-security-2026.pdf", "0.8", "monthly"),
        (f"{BASE_URL}/llms.txt", "0.7", "weekly"),
    ]
    rows = "\n".join(
        "  <url>\n"
        f"    <loc>{_esc(loc)}</loc>\n"
        f"    <lastmod>{_esc(lastmod)}</lastmod>\n"
        f"    <changefreq>{freq}</changefreq>\n"
        f"    <priority>{prio}</priority>\n"
        "  </url>"
        for loc, prio, freq in urls
    )
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"{rows}\n"
        "</urlset>\n"
    )
    (DOCS_DIR / "sitemap.xml").write_text(xml, encoding="utf-8")


def _write_llms_txt(data: dict[str, Any], extra: dict[str, Any]) -> None:
    s = data["stats"]
    ev = data["evals"]
    ver = data["mcpsheriff_version"]
    md = "\n".join(
        [
            f"# mcpsheriff v{ver}",
            "",
            "> Deterministic, offline zero-LLM security & conformance auditor for Model Context",
            "> Protocol (MCP) servers, IDE configs, AI agent skills & hooks, OAuth 2.1 RFC 9728",
            "> endpoints, and SHA-256 rug-pull lockfiles.",
            "",
            "## Quick Install & Run",
            "",
            "- Zero-install scan: `uvx mcpsheriff scan --compliance owasp-mcp`",
            "- Machine JSON on stdout: `uvx mcpsheriff scan --no-global --json -`",
            "- Live stdio server audit: `uvx mcpsheriff run -- python server.py`",
            "- Passive HTTP/OAuth audit: `uvx mcpsheriff run --http https://mcp.example.com/mcp`",
            "- Lock/verify anti-rug-pull: `uvx mcpsheriff lock` / `uvx mcpsheriff verify`",
            "- Homebrew: `brew install normahubcc/tap/mcpsheriff`",
            f"- Container: `docker run --rm -v \"$PWD:/workspace:ro\" ghcr.io/normahubcc/mcpsheriff:{ver} scan --no-global /workspace`",
            "",
            "## Read-Only Built-In MCP Server (`mcpsheriff mcp-serve`)",
            "",
            "Workspace-jailed by default (`--allow-exec` and `--allow-private-http` are opt-in):",
            "- `audit_local_configs`: statically audit IDE MCP configs & skills",
            "- `audit_mcp_server`: inspect HTTP/stdio MCP server conformance (with opt-in flags)",
            "- `audit_skill_file`: audit a single skill/rules file inside workspace root",
            "- `list_security_rules`: return the full 40-rule + OWASP MCP catalog",
            "",
            "## Empirical 2026 Ecosystem Benchmark",
            "",
            f"- Dataset date: `{data['generated_at']}` (`{s['candidates_total']}` candidates, `{s['total_audited']}` live audited)",
            f"- Breakdown: `{s['audited_handshake_ok']}` full handshake (`{s['stdio_count']}` stdio + "
            f"`{s['http_count']}` deduplicated HTTP) + `{s['oauth_401_count']}` OAuth 401 endpoints (`{extra['oauth_unique_total']}` unique domains)",
            f"- Cohort 1 strict pass rate: `{s['pass_count']}/{s['audited_handshake_ok']} ({s['pass_rate_pct']}%)`",
            f"- Cohort 1 CI pass rate (`--fail-on high`): `{s['ci_pass_count']}/{s['audited_handshake_ok']} ({s['ci_pass_rate_pct']}%)`",
            f"- Streamable HTTP strict / CI pass: `{s['http_pass_count']}/{s['http_count']} ({s['http_pass_rate_pct']}%)` strict / "
            f"`{s['http_ci_pass_count']}/{s['http_count']} ({s['http_ci_pass_rate_pct']}%)` CI pass",
            f"- `MCP-HTTP-001` split across `{s['http_count']}` HTTP servers: `{s['http_origin_pass_count']}` strict pass, "
            f"`{s['http_origin_high_critical_count']}` published critical/high, `{s['http_origin_medium_count']}` medium Fetch-blocked CORS, "
            f"`{s['http_origin_low_advisory_count']}` low public CORS advisories, `{s['http_origin_error_count']}` POST error",
            f"- Split median `tools/list` latency: `{extra['stdio_p50_ms']} ms` (stdio) vs `{extra['http_p50_ms']} ms` (HTTP, p95 `{s['latency_p95_ms']} ms`)",
            f"- Enterprise OAuth 2.1 RFC 9728 ready: `{s['oauth_ready_count']}/{s['oauth_401_count']} ({s['oauth_ready_pct']}%)` endpoints / "
            f"`{extra['oauth_unique_ready']}/{extra['oauth_unique_total']} ({extra['oauth_unique_pct']}%)` unique domains",
            f"- CI eval precision (`evals/run_evals.py`): `{ev['precision_pct']}%` precision, "
            f"`{ev['recall_pct']}%` recall, `{ev['fpr_pct']}%` FPR across `{ev['total_cases']}` fixtures",
            "",
            "## Canonical Pages",
            "",
            f"- Interactive Hub: {BASE_URL}/",
            f"- Zero-Install Browser Scanner (100% client-side, 0 bytes uploaded): {BASE_URL}/check/",
            f"- 2026 Empirical Research Report: {BASE_URL}/state-of-mcp-security-2026/",
            f"- 40 Rules & OWASP MCP Top 10 Catalog: {BASE_URL}/rules/",
            f"- 2026 PDF Whitepaper: {BASE_URL}/reports/state-of-mcp-security-2026.pdf",
            f"- Raw Dataset JSON: {BASE_URL}/data.json",
            f"- GitHub Repository: {REPO_URL}",
            "",
        ]
    )
    (DOCS_DIR / "llms.txt").write_text(md, encoding="utf-8")


def _shared_page_css() -> str:
    return (
        ":root{--bg:#0b0e14;--surface:#131822;--surface2:#19202d;--border:#252e3f;"
        "--text:#e6edf3;--muted:#9aa4b2;--accent:#34d399;--accent2:#06b6d4;--red:#f87171;"
        "--amber:#fbbf24;--link:#34d399;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
        "--sans:Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;}"
        "@media(prefers-color-scheme:light){:root{"
        "--bg:#f8fafc;--surface:#ffffff;--surface2:#f1f5f9;--border:#cbd5e1;"
        "--text:#0f172a;--muted:#475569;--accent:#047857;--accent2:#0e7490;"
        "--red:#b91c1c;--amber:#92400e;--link:#047857;}}"
        "*{box-sizing:border-box;}body{margin:0;background:var(--bg);color:var(--text);"
        "font-family:var(--sans);line-height:1.6;-webkit-font-smoothing:antialiased;}"
        "a{color:var(--link);text-decoration:none;}a:hover{text-decoration:underline;}"
        ".wrap{max-width:1180px;margin:0 auto;padding:26px 20px 64px;}"
        "header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;"
        "gap:14px;padding-bottom:18px;border-bottom:1px solid var(--border);}"
        ".brand{display:flex;align-items:center;gap:12px;}"
        ".logo{width:40px;height:40px;border-radius:10px;display:grid;place-items:center;"
        "background:linear-gradient(145deg,#0f172a,#111c2d);"
        "border:1px solid rgba(16,185,129,.42);}"
        ".nav{display:flex;flex-wrap:wrap;gap:8px;align-items:center;}"
        ".btn{display:inline-flex;align-items:center;padding:7px 12px;border-radius:8px;"
        "border:1px solid var(--border);background:var(--surface);color:var(--text);"
        "font-size:13px;font-weight:600;}"
        ".btn-primary{background:#047857;border-color:#047857;color:#ffffff;}"
        "h1{margin:22px 0 8px;font-size:28px;letter-spacing:-0.02em;}"
        "h2{margin:28px 0 10px;font-size:19px;border-bottom:1px solid var(--border);padding-bottom:6px;}"
        "h3{margin:16px 0 6px;font-size:15.5px;}"
        ".sub{color:var(--muted);font-size:14px;margin:0 0 18px;}"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;"
        "margin:18px 0 24px;}"
        ".card{background:var(--surface);border:1px solid var(--border);border-radius:12px;"
        "padding:16px;margin-bottom:16px;}"
        ".callout{background:var(--surface2);border-left:4px solid var(--accent);"
        "border-radius:0 10px 10px 0;padding:13px 16px;margin:14px 0;font-size:13.5px;}"
        ".kv{font-family:var(--mono);font-size:24px;font-weight:800;margin:4px 0;}"
        ".kl{font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);}"
        ".ks{font-size:12px;color:var(--muted);margin-top:3px;}"
        ".table-wrap{background:var(--surface);border:1px solid var(--border);border-radius:12px;"
        "overflow-x:auto;margin-bottom:22px;}"
        "table{width:100%;border-collapse:collapse;font-size:13px;}"
        "th,td{padding:10px 13px;border-bottom:1px solid var(--border);text-align:left;"
        "vertical-align:top;}th{background:var(--surface2);font-size:11px;text-transform:uppercase;"
        "letter-spacing:.04em;color:var(--muted);white-space:nowrap;}"
        ".mono{font-family:var(--mono);font-size:12px;}.nowrap{white-space:nowrap;}"
        ".tag{display:inline-block;font-family:var(--mono);font-size:11px;font-weight:700;"
        "padding:2px 7px;border-radius:6px;margin:1px 2px 1px 0;}"
        ".tag-pass{background:rgba(16,185,129,.16);color:var(--accent);}"
        ".tag-warn{background:rgba(245,158,11,.16);color:var(--amber);}"
        ".tag-fail{background:rgba(239,68,68,.16);color:var(--red);}"
        ".tag-muted{background:var(--surface2);color:var(--muted);border:1px solid var(--border);}"
        "code{font-family:var(--mono);overflow-wrap:anywhere;word-break:break-word;}"
        "pre{background:var(--surface2);border:1px solid var(--border);border-radius:8px;"
        "padding:12px;overflow-x:auto;font-family:var(--mono);font-size:12px;margin:8px 0;}"
        "ul{margin:8px 0 12px 20px;color:var(--text);font-size:14px;}li{margin-bottom:6px;}"
        "footer{margin-top:34px;padding-top:16px;border-top:1px solid var(--border);"
        "font-size:12px;color:var(--muted);display:flex;justify-content:space-between;"
        "flex-wrap:wrap;gap:8px;}"
    )


def _build_dynamic_report_facts(
    data: dict[str, Any],
    extra: dict[str, Any],
    app_denoms: dict[str, tuple[int, str]],
    methodology: dict[str, Any] | None,
) -> dict[str, Any]:
    s = data["stats"]
    conf = data["conformance"]
    oauth = data["oauth_401"]
    excluded_cnt = max(0, int(s["candidates_total"]) - int(s["total_audited"]))

    proto3 = next((r for r in s["rule_failures"] if r["rule_id"] == "MCP-PROTO-003"), None)
    proto3_cnt = proto3["fail_count"] if proto3 else 0
    proto3_denom = app_denoms.get("MCP-PROTO-003", (s["audited_handshake_ok"], ""))[0]
    proto3_pct = round(100.0 * proto3_cnt / max(proto3_denom, 1), 1)
    proto3_stdio = sum(
        1
        for srv in conf
        if srv.get("ecosystem") in ("npm", "pypi")
        and any(f["rule_id"] == "MCP-PROTO-003" for f in srv.get("failing_rules", []))
    )
    proto3_http = proto3_cnt - proto3_stdio

    proto4 = next((r for r in s["rule_failures"] if r["rule_id"] == "MCP-PROTO-004"), None)
    proto4_cnt = proto4["fail_count"] if proto4 else 0
    proto4_denom = app_denoms.get("MCP-PROTO-004", (s["audited_handshake_ok"], ""))[0]
    proto4_pct = round(100.0 * proto4_cnt / max(proto4_denom, 1), 1)

    proto7 = next((r for r in s["rule_failures"] if r["rule_id"] == "MCP-PROTO-007"), None)
    proto7_cnt = proto7["fail_count"] if proto7 else 0
    proto7_denom = app_denoms.get("MCP-PROTO-007", (s["audited_handshake_ok"], ""))[0]

    author_row = next(
        (srv for srv in conf if srv.get("target") == "@normahub/mcp-server"),
        None,
    )
    author_ci_note = ""
    if author_row:
        without_n = max(len(conf) - 1, 1)
        without_ci = int(s["ci_pass_count"]) - (1 if author_row.get("ci_pass") else 0)
        without_pct = round(100.0 * without_ci / without_n, 1)
        author_ci_note = (
            f" Excluding it shifts Cohort 1 CI pass from "
            f"<code>{s['ci_pass_count']}/{s['audited_handshake_ok']} ({s['ci_pass_rate_pct']}%)</code> to "
            f"<code>{without_ci}/{without_n} ({without_pct}%)</code>."
        )

    sampling_note_html = (
        "<li><strong>Alphabetical Registry slice skew (<code>.a*</code> TLDs):</strong> "
        "Beyond curated flagship servers, public Streamable HTTP endpoints were sampled "
        "chronologically from the front of an alphabetical Registry index. Treat HTTP failure "
        "proportions as empirical properties of this sample rather than an exhaustive internet census.</li>"
    )
    if isinstance(methodology, dict) and methodology.get("sampling_mode") == "stratified_az":
        a_share = methodology.get("a_prefix_share_pct", "0.0")
        seed = methodology.get("seed", "20261207")
        withheld = int(methodology.get("withheld_responsible_disclosure", 0))
        withheld_note = (
            f" {withheld} endpoint(s) were withheld from public listing pending responsible disclosure."
            if withheld > 0
            else ""
        )
        sampling_note_html = (
            "<li><strong>Stratified A–Z Registry &amp; Top-Vendor Sampling:</strong> "
            f"Candidates were selected deterministically (seed <code>{seed}</code>) across the full "
            f"Official MCP Registry A–Z index merged with curated flagship ecosystem vendors "
            f"(<code>a*</code>-prefix share: <code>{a_share}%</code>, eliminating chronological "
            f"alphabetical bias).{withheld_note}</li>"
        )

    incomplete_oauth = [srv["target"] for srv in oauth if not srv.get("oauth_ready")]
    incomplete_str = ", ".join(f"<code>{_esc(t)}</code>" for t in incomplete_oauth[:5]) or "None"

    return {
        "excluded_cnt": excluded_cnt,
        "proto3_cnt": proto3_cnt,
        "proto3_denom": proto3_denom,
        "proto3_pct": proto3_pct,
        "proto3_stdio": proto3_stdio,
        "proto3_http": proto3_http,
        "proto4_cnt": proto4_cnt,
        "proto4_denom": proto4_denom,
        "proto4_pct": proto4_pct,
        "proto7_cnt": proto7_cnt,
        "proto7_denom": proto7_denom,
        "author_ci_note": author_ci_note,
        "has_author_row": author_row is not None,
        "sampling_note_html": sampling_note_html,
        "incomplete_str": incomplete_str,
    }


def _write_state_report_page(
    data: dict[str, Any],
    extra: dict[str, Any],
    app_denoms: dict[str, tuple[int, str]],
    methodology: dict[str, Any] | None,
) -> None:
    s = data["stats"]
    ev = data["evals"]
    ver = data["mcpsheriff_version"]
    gen_at = data["generated_at"]
    canonical = f"{BASE_URL}/state-of-mcp-security-2026/"
    facts = _build_dynamic_report_facts(data, extra, app_denoms, methodology)
    desc = (
        f"Empirical passive MCP conformance & security study of {s['total_audited']} live servers "
        f"({s['audited_handshake_ok']} full-handshake + {s['oauth_401_count']} OAuth 2.1 endpoints): "
        f"{s['ci_pass_rate_pct']}% CI pass rate, per-applicable rule rates, "
        f"stdio vs HTTP latency splits ({extra['stdio_p50_ms']} ms vs {extra['http_p50_ms']} ms), "
        f"and {s['oauth_ready_pct']}% RFC 9728 readiness."
    )
    json_ld = json.dumps(
        {
            "@context": "https://schema.org",
            "@graph": [
                {
                    "@type": "TechArticle",
                    "headline": "State of MCP Server Conformance & Security (2026)",
                    "description": desc,
                    "datePublished": "2026-12-06",
                    "dateModified": gen_at,
                    "author": {"@type": "Organization", "name": "Norma", "url": ORG_URL},
                    "url": canonical,
                    "license": "https://opensource.org/licenses/MIT",
                },
                {
                    "@type": "Dataset",
                    "name": "mcpsheriff 2026 Live MCP Ecosystem Security Dataset",
                    "description": desc,
                    "url": canonical,
                    "sameAs": f"{BASE_URL}/data.json",
                    "creator": {"@type": "Organization", "name": "Norma", "url": ORG_URL},
                    "distribution": [
                        {
                            "@type": "DataDownload",
                            "encodingFormat": "application/json",
                            "contentUrl": f"{BASE_URL}/data.json",
                        }
                    ],
                    "version": ver,
                    "dateModified": gen_at,
                    "license": "https://opensource.org/licenses/MIT",
                },
            ],
        },
        ensure_ascii=False,
    ).replace("</", "<\\/")

    rule_rows_list: list[str] = []
    for r in s["rule_failures"]:
        rid = r["rule_id"]
        denom, scope_label = app_denoms.get(rid, (s["audited_handshake_ok"], "Cohort 1"))
        pct_app = round(100.0 * r["fail_count"] / max(denom, 1), 1)
        rule_rows_list.append(
            f"<tr><td class='mono nowrap'><a href='../rules/#{_esc(rid.lower())}'><strong>{_esc(rid)}</strong></a></td>"
            f"<td class='mono'>{_esc(r['name'])}</td>"
            f"<td class='mono'>{_esc(r['max_severity'])}</td>"
            f"<td class='mono nowrap'>{r['fail_count']}/{denom} ({pct_app}%)</td>"
            f"<td>{_esc(scope_label)}</td>"
            f"<td class='mono'>{r['severity_breakdown']['critical']}/"
            f"{r['severity_breakdown']['high']}/{r['severity_breakdown']['medium']}/"
            f"{r['severity_breakdown']['low']}/{r['severity_breakdown']['error']}</td></tr>"
        )
    rule_rows = "".join(rule_rows_list)

    conf_rows_list: list[str] = []
    for srv in sorted(
        data["conformance"],
        key=lambda x: (-(x.get("score") or 0), x.get("latency_ms") or 99999.0),
    ):
        lat_cell = f"{srv['latency_ms']:.1f} ms" if srv.get("latency_ms") is not None else "—"
        rules_cell = ", ".join(_esc(f["rule_id"]) for f in srv["failing_rules"]) or "PASS"
        note_tag = f" <span class='tag tag-muted'>{_esc(srv['note'])}</span>" if srv.get("note") else ""
        conf_rows_list.append(
            f"<tr id='server-{_esc(srv['slug'])}'><td class='mono'>"
            f"<a href='../#server-{_esc(srv['slug'])}'>{_esc(srv['target'])}</a>{note_tag}</td>"
            f"<td><span class='tag tag-muted'>{_esc(srv['ecosystem'])}</span></td>"
            f"<td class='mono nowrap'>{srv['score']}/100 ({_esc(srv['grade'])})</td>"
            f"<td class='mono'>{srv.get('tools_count', '—')}</td>"
            f"<td class='mono'>{lat_cell}</td>"
            f"<td>{rules_cell}</td></tr>"
        )
    conf_rows = "".join(conf_rows_list)

    ready_badge = "<span class='tag tag-pass'>READY</span>"
    inc_badge = "<span class='tag tag-warn'>INCOMPLETE</span>"
    oauth_rows_list: list[str] = []
    for srv in data["oauth_401"]:
        chk = srv.get("oauth_checks") or {}
        tls_s = _esc(str(chk.get("tls", "skip")).upper())
        ori_s = _esc(str(chk.get("origin", "skip")).upper())
        rfc_s = _esc(str(chk.get("rfc9728", "skip")).upper())
        badge_h = ready_badge if srv.get("oauth_ready") else inc_badge
        oauth_rows_list.append(
            f"<tr id='server-{_esc(srv['slug'])}'><td class='mono'>{_esc(srv['target'])}</td>"
            f"<td class='mono'>{tls_s}</td>"
            f"<td class='mono'>{ori_s}</td>"
            f"<td class='mono'>{rfc_s}</td>"
            f"<td>{badge_h}</td></tr>"
        )
    oauth_rows = "".join(oauth_rows_list)

    author_disclosure_li = ""
    if facts["has_author_row"]:
        author_disclosure_li = (
            "<li><strong>Author Reference Control (<code>@normahub/mcp-server</code>):</strong> "
            "Included as a calibrated reference control (<code>100/100 A+</code>), maintained by the "
            "<code>mcpsheriff</code> authors and audited locally under <code>NORMAHUB_OFFLINE=1</code> "
            f"offline fixture mode.{facts['author_ci_note']}</li>"
        )

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>State of MCP Server Conformance &amp; Security 2026 ({s['total_audited']} Servers) — mcpsheriff</title>
  <link rel="canonical" href="{_esc(canonical)}">
  <link rel="icon" type="image/svg+xml" href="{FAVICON_DATA_URI}">
  <meta name="description" content="{_esc(desc)}">
  <meta property="og:type" content="article">
  <meta property="og:site_name" content="mcpsheriff">
  <meta property="og:url" content="{_esc(canonical)}">
  <meta property="og:title" content="State of MCP Server Conformance &amp; Security (2026)">
  <meta property="og:description" content="{_esc(desc)}">
  <meta property="og:image" content="{BASE_URL}/assets/og-preview.png">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="State of MCP Server Conformance &amp; Security (2026)">
  <meta name="twitter:description" content="{_esc(desc)}">
  <meta name="twitter:image" content="{BASE_URL}/assets/og-preview.png">
  <script type="application/ld+json">{json_ld}</script>
  <style>{_shared_page_css()}</style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <div class="logo">{SHIELD_SVG}</div>
        <div><strong>mcpsheriff</strong> <span class="tag tag-pass">v{_esc(ver)}</span></div>
      </div>
      <nav class="nav">
        <a class="btn" href="../">Interactive Hub</a>
        <a class="btn" href="../check/">Try in Browser</a>
        <a class="btn" href="../rules/">40 Rules</a>
        <a class="btn" href="../reports/state-of-mcp-security-2026.pdf">PDF Whitepaper</a>
        <a class="btn btn-primary" href="{_esc(REPO_URL)}">GitHub</a>
      </nav>
    </header>

    <h1>State of MCP Server Conformance &amp; Security (2026)</h1>
    <p class="sub">Dataset captured <code>{_esc(gen_at)}</code> · Passive audit of <strong>{s['total_audited']}</strong> live MCP servers from {s['candidates_total']} candidates ({facts['excluded_cnt']} unreachable/install-skipped) · Evals: {ev['precision_pct']}% precision / {ev['fpr_pct']}% FPR ({ev['total_cases']} cases).</p>

    <section class="kpis">
      <div class="card"><div class="kl">Live Servers Audited</div>
        <div class="kv">{s['total_audited']}</div>
        <div class="ks">{s['audited_handshake_ok']} full handshake ({s['stdio_count']} stdio + {s['http_count']} HTTP) + {s['oauth_401_count']} OAuth 401</div></div>
      <div class="card"><div class="kl">CI Pass (--fail-on high)</div>
        <div class="kv">{s['ci_pass_rate_pct']}%</div>
        <div class="ks">{s['ci_pass_count']}/{s['audited_handshake_ok']} passing · {s['pass_rate_pct']}% strict ({s['pass_count']}/{s['audited_handshake_ok']})</div></div>
      <div class="card"><div class="kl">Keyless HTTP Strict vs CI</div>
        <div class="kv">{s['http_pass_rate_pct']}% / {s['http_ci_pass_rate_pct']}%</div>
        <div class="ks">{s['http_pass_count']}/{s['http_count']} strict · {s['http_ci_pass_count']}/{s['http_count']} CI pass ({s.get('http_origin_high_critical_count', 0)} published crit/high Origin)</div></div>
      <div class="card"><div class="kl">Enterprise OAuth RFC 9728</div>
        <div class="kv">{s['oauth_ready_pct']}%</div>
        <div class="ks">{s['oauth_ready_count']}/{s['oauth_401_count']} endpoints · {extra['oauth_unique_ready']}/{extra['oauth_unique_total']} unique domains ({extra['oauth_unique_pct']}%)</div></div>
      <div class="card"><div class="kl">Split tools/list p50 Latency</div>
        <div class="kv">{extra['stdio_p50_ms']} / {extra['http_p50_ms']} ms</div>
        <div class="ks">Stdio p50: {extra['stdio_p50_ms']} ms · HTTP p50: {extra['http_p50_ms']} ms (p95 {s['latency_p95_ms']} ms)</div></div>
    </section>

    <h2>1. Methodology &amp; Reproducibility</h2>
    <p>Every server was evaluated strictly passively using deterministic JSON-RPC 2.0 and Streamable HTTP checks (<code>--timeout 15s</code>, never enabling destructive <code>--active-security</code> probes). Stdio servers were pre-installed in isolated temporary virtual environments so measured latencies isolate MCP server response time from package-manager download overhead.</p>
    <pre>git clone {_esc(REPO_URL)} &amp;&amp; cd mcpsheriff
python3 benchmarks/ecosystem-audit-2026/run_audit.py</pre>
    <p class="sub">Machine-readable telemetry: <a href="../data.json">docs/data.json</a> · Full snapshot results: <a href="{_esc(REPO_URL)}/blob/main/benchmarks/ecosystem-audit-2026/results.json">results.json</a> · Printable whitepaper: <a href="../reports/state-of-mcp-security-2026.pdf">PDF</a>.</p>

    <h2>2. Sampling Scope, Deduplication &amp; Conflict-of-Interest Disclosures</h2>
    <div class="callout">
      <ul>
        {facts['sampling_note_html']}
        <li><strong>Cohort 1 vs Cohort 2 domain deduplication:</strong> Cohort 1 covers <code>{s['http_count']}</code> deduplicated keyless HTTP endpoints. Cohort 2 contains <code>{s['oauth_401_count']}</code> OAuth <code>HTTP 401</code> endpoints across <code>{extra['oauth_unique_total']}</code> unique registered vendor domains. We report both endpoint-level (<code>{s['oauth_ready_count']}/{s['oauth_401_count']} = {s['oauth_ready_pct']}%</code>) and vendor-deduplicated (<code>{extra['oauth_unique_ready']}/{extra['oauth_unique_total']} = {extra['oauth_unique_pct']}%</code>) readiness.</li>
        {author_disclosure_li}
      </ul>
    </div>

    <h2>3. Failure Mechanics, Timeout Separation &amp; HTTP/OAuth Findings</h2>
    <ul>
      <li><strong>Unknown tool handling (<code>MCP-PROTO-003</code>, <code>{facts['proto3_cnt']}/{facts['proto3_denom']} = {facts['proto3_pct']}%</code> — <code>{facts['proto3_stdio']}/{s['stdio_count']}</code> stdio, <code>{facts['proto3_http']}/{s['http_count']}</code> HTTP):</strong> Failures come from unhandled JSON-RPC <code>-32603</code> internal errors, <code>-32601</code> MethodNotFound responses, or HTTP <code>4xx</code> transport errors on <code>tools/call</code> instead of spec-compliant <code>-32602</code> or <code>CallToolResult(isError=true)</code>.</li>
      <li><strong>Transport errors &amp; CORS separated from Origin vulnerabilities:</strong> Across <code>{s['http_count']}</code> published keyless HTTP servers on <code>MCP-HTTP-001</code>, <code>{s['http_origin_pass_count']}</code> passed strictly, <strong><code>{s['http_origin_high_critical_count']}</code> published endpoints exhibited critical or high DNS-rebinding/credentialed-CORS flaws</strong>, <code>{s['http_origin_medium_count']}</code> failed medium (Fetch-blocked <code>ACAO: *</code> with <code>ACAC: true</code>), <code>{s['http_origin_low_advisory_count']}</code> emitted low stateless public-CORS advisories, and <code>{s['http_origin_error_count']}</code> encountered POST transport errors.</li>
      <li><strong>Resources vs declared capability (<code>MCP-PROTO-004</code>, <code>{facts['proto4_cnt']}/{facts['proto4_denom']} = {facts['proto4_pct']}%</code> applicable) &amp; error recovery (<code>MCP-PROTO-007</code>, <code>{facts['proto7_cnt']}/{facts['proto7_denom']}</code>):</strong> Only <code>{facts['proto4_denom']}</code> of <code>{s['audited_handshake_ok']}</code> Cohort 1 servers declared the <code>resources</code> capability; the remaining HTTP failures stem from endpoints declaring capability or error recovery that return <code>-32601</code>/timeouts/<code>401</code> on follow-up requests.</li>
      <li><strong>Enterprise OAuth 2.1 maturity (Cohort 2):</strong> <code>{s['oauth_origin_pass']}/{s['oauth_401_count']}</code> rejected spoofed browser <code>Origin</code> headers and <code>{s['oauth_rfc9728_pass']}/{s['oauth_401_count']}</code> served valid RFC 9728 metadata (incomplete targets: {facts['incomplete_str']}).</li>
    </ul>

    <h2>4. Per-Applicable Denominator Breakdown (Cohort 1)</h2>
    <p>HTTP rules apply only to HTTP servers (<code>n={s['http_count']}</code>), <code>stdout</code> hygiene applies only to stdio servers (<code>n={s['stdio_count']}</code>), and <code>resources.list</code> applies only when the <code>resources</code> capability is advertised (<code>n={facts['proto4_denom']}</code>).</p>
    <div class="table-wrap"><table>
      <thead><tr><th>Rule ID</th><th>Check</th><th>Max Severity</th>
        <th>Fail / Applicable</th><th>Applicable Cohort</th><th>Crit/High/Med/Low/Err</th></tr></thead>
      <tbody>{rule_rows}</tbody>
    </table></div>

    <h2>5. Cohort 1: Full-Handshake Servers ({len(data['conformance'])})</h2>
    <div class="table-wrap"><table>
      <thead><tr><th>Server</th><th>Ecosystem</th><th>Score</th>
        <th>Tools</th><th>Latency</th><th>Failing Rules</th></tr></thead>
      <tbody>{conf_rows}</tbody>
    </table></div>

    <h2>6. Cohort 2: Enterprise OAuth 2.1 RFC 9728 Endpoints ({len(data['oauth_401'])})</h2>
    <div class="table-wrap"><table>
      <thead><tr><th>Endpoint</th><th>TLS</th><th>Origin</th>
        <th>RFC 9728</th><th>Status</th></tr></thead>
      <tbody>{oauth_rows}</tbody>
    </table></div>

    <footer>
      <span>Maintained by <a href="{_esc(ORG_URL)}">Norma</a> · MIT License</span>
      <span><a href="../check/">Try in Browser</a> · <a href="../data.json">Raw data.json</a> · <a href="../llms.txt">llms.txt</a> · <a href="../rules/">Rule Catalog</a></span>
    </footer>
  </div>
</body>
</html>
"""
    out_dir = DOCS_DIR / "state-of-mcp-security-2026"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "index.html").write_text(page, encoding="utf-8")


def _write_rules_page(data: dict[str, Any]) -> None:
    ver = data["mcpsheriff_version"]
    gen_at = data["generated_at"]
    canonical = f"{BASE_URL}/rules/"
    desc = (
        f"Complete catalog of all {len(data['rules'])} deterministic mcpsheriff v{ver} security "
        "and conformance rules plus MCP-CFG-000, mapped to OWASP MCP Top 10, MITRE ATLAS, and CWE."
    )
    json_ld = json.dumps(
        {
            "@context": "https://schema.org",
            "@type": "TechArticle",
            "headline": "mcpsheriff 40-Rule & OWASP MCP Top 10 Catalog",
            "description": desc,
            "dateModified": gen_at,
            "author": {"@type": "Organization", "name": "Norma", "url": ORG_URL},
            "url": canonical,
            "license": "https://opensource.org/licenses/MIT",
        },
        ensure_ascii=False,
    ).replace("</", "<\\/")

    cfg_comp = compliance_dict("MCP-CFG-000")
    cfg_zero = {
        "rule_id": "MCP-CFG-000",
        "name": "scan.config_parse",
        "category": "security",
        "severity": "low",
        "title": "Malformed or unparseable MCP client configuration file",
        "help_uri": f"{REPO_URL}/blob/main/docs/rules.md#mcp-cfg-000",
        "owasp_mcp": cfg_comp["owasp_mcp"],
        "mitre_atlas": cfg_comp["mitre_atlas"],
        "cwe": cfg_comp["cwe"],
    }
    all_rules = [*data["rules"], cfg_zero]
    rule_rows = "".join(
        f"<tr id='{_esc(str(r['rule_id']).lower())}'><td class='nowrap'>"
        f"<a class='mono' href='{_esc(str(r['help_uri']).replace('https://github.com/normahubcc/mcpsheriff', REPO_URL))}' target='_blank' "
        f"rel='noopener'><strong>{_esc(r['rule_id'])}</strong></a></td>"
        f"<td class='mono nowrap'>{_esc(r['name'])}</td>"
        f"<td class='nowrap'><span class='tag tag-muted'>{_esc(r['category'])}</span></td>"
        f"<td class='mono nowrap'>{_esc(r['severity'])}</td>"
        f"<td>{_esc(r['title'])}<div>"
        + "".join(
            f"<span class='tag tag-muted'>{_esc(t)}</span>"
            for t in [*r.get("owasp_mcp", []), *r.get("mitre_atlas", []), *r.get("cwe", [])]
        )
        + "</div></td></tr>"
        for r in all_rules
    )
    owasp_rows = "".join(
        f"<tr><td class='mono nowrap'><strong>{_esc(code)}</strong></td>"
        f"<td>{_esc(title)}</td>"
        f"<td class='mono'>{sum(1 for r in all_rules if code in r.get('owasp_mcp', []))}</td></tr>"
        for code, title in OWASP_CONTROLS
    )

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>40 Security Rules &amp; OWASP MCP Top 10 — mcpsheriff v{_esc(ver)}</title>
  <link rel="canonical" href="{_esc(canonical)}">
  <link rel="icon" type="image/svg+xml" href="{FAVICON_DATA_URI}">
  <meta name="description" content="{_esc(desc)}">
  <meta property="og:type" content="article">
  <meta property="og:site_name" content="mcpsheriff">
  <meta property="og:url" content="{_esc(canonical)}">
  <meta property="og:title" content="mcpsheriff 40-Rule &amp; OWASP MCP Top 10 Catalog">
  <meta property="og:description" content="{_esc(desc)}">
  <meta property="og:image" content="{BASE_URL}/assets/og-preview.png">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="mcpsheriff 40-Rule &amp; OWASP MCP Top 10 Catalog">
  <meta name="twitter:description" content="{_esc(desc)}">
  <meta name="twitter:image" content="{BASE_URL}/assets/og-preview.png">
  <script type="application/ld+json">{json_ld}</script>
  <style>{_shared_page_css()}</style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <div class="logo">{SHIELD_SVG}</div>
        <div><strong>mcpsheriff</strong> <span class="tag tag-pass">v{_esc(ver)}</span></div>
      </div>
      <nav class="nav">
        <a class="btn" href="../">Interactive Hub</a>
        <a class="btn" href="../check/">Try in Browser</a>
        <a class="btn" href="../state-of-mcp-security-2026/">2026 Report</a>
        <a class="btn" href="../reports/state-of-mcp-security-2026.pdf">PDF</a>
        <a class="btn btn-primary" href="{_esc(REPO_URL)}">GitHub</a>
      </nav>
    </header>

    <h1>Complete Security &amp; Conformance Rule Catalog
      ({len(data['rules'])} + Parse Diagnostic)</h1>
    <p class="sub">Zero-LLM deterministic rules mapped to OWASP MCP Top 10, MITRE ATLAS (strictly on
      AI/supply-chain attack techniques), and CWE. Run <code>uvx mcpsheriff list-checks</code> locally.</p>

    <h2>OWASP MCP Top 10 Coverage</h2>
    <div class="table-wrap"><table>
      <thead><tr><th>Control</th><th>Title</th><th>Mapped Rules</th></tr></thead>
      <tbody>{owasp_rows}</tbody>
    </table></div>

    <h2>All Rules ({len(all_rules)})</h2>
    <div class="table-wrap"><table>
      <thead><tr><th>Rule ID</th><th>Check Name</th><th>Category</th>
        <th>Severity</th><th>Description &amp; Compliance</th></tr></thead>
      <tbody>{rule_rows}</tbody>
    </table></div>

    <footer>
      <span>Maintained by <a href="{_esc(ORG_URL)}">Norma</a> · MIT License</span>
      <span><a href="../check/">Try in Browser</a> · <a href="../llms.txt">llms.txt</a> ·
        <a href="{_esc(REPO_URL)}/blob/main/docs/rules.md">docs/rules.md</a></span>
    </footer>
  </div>
</body>
</html>
"""
    out_dir = DOCS_DIR / "rules"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "index.html").write_text(page, encoding="utf-8")


def _sync_index_html(data: dict[str, Any], extra: dict[str, Any]) -> None:
    if not INDEX_PATH.is_file():
        return
    s = data["stats"]
    ev = data["evals"]
    ver = data["mcpsheriff_version"]
    text = INDEX_PATH.read_text(encoding="utf-8")

    kpi_html = "\n".join(
        [
            '      <div class="card"><div class="kpi-label">Total Live Servers Audited</div>'
            f'<div class="kpi-val">{s["total_audited"]}</div>'
            f'<div class="kpi-sub">{s["audited_handshake_ok"]} full handshake + '
            f'{s["oauth_401_count"]} OAuth 401 ({extra["oauth_unique_total"]} domains)</div></div>',
            '      <div class="card"><div class="kpi-label">CI Pass Rate (0 Critical/High)</div>'
            f'<div class="kpi-val">{s["ci_pass_rate_pct"]}%</div>'
            f'<div class="kpi-sub">{s["ci_pass_count"]}/{s["audited_handshake_ok"]} passing '
            f'(--fail-on high) · {s["pass_rate_pct"]}% strict</div></div>',
            '      <div class="card"><div class="kpi-label">Keyless HTTP Strict vs CI</div>'
            f'<div class="kpi-val">{s["http_pass_rate_pct"]}% / '
            f'{s["http_ci_pass_rate_pct"]}%</div>'
            f'<div class="kpi-sub">{s["http_pass_count"]}/{s["http_count"]} strict · '
            f'{s["http_ci_pass_count"]}/{s["http_count"]} CI '
            f'({s.get("http_origin_high_critical_count", 0)} published crit/high Origin)</div></div>',
            '      <div class="card"><div class="kpi-label">Enterprise OAuth RFC 9728</div>'
            f'<div class="kpi-val">{s["oauth_ready_pct"]}%</div>'
            f'<div class="kpi-sub">{s["oauth_ready_count"]}/{s["oauth_401_count"]} endpoints · '
            f'{extra["oauth_unique_ready"]}/{extra["oauth_unique_total"]} domains ({extra["oauth_unique_pct"]}%)</div></div>',
            '      <div class="card"><div class="kpi-label">Split tools/list p50 Latency</div>'
            f'<div class="kpi-val">{extra["stdio_p50_ms"]} / {extra["http_p50_ms"]} ms</div>'
            f'<div class="kpi-sub">stdio / HTTP (p95: {s["latency_p95_ms"]} ms · Avg {s["avg_score"]}/100)</div></div>',
        ]
    )

    json_ld = json.dumps(
        {
            "@context": "https://schema.org",
            "@type": ["SoftwareApplication", "SoftwareSourceCode"],
            "name": "mcpsheriff",
            "applicationCategory": "DeveloperApplication",
            "operatingSystem": "Linux, macOS, Windows",
            "softwareVersion": ver,
            "url": f"{BASE_URL}/",
            "codeRepository": REPO_URL,
            "programmingLanguage": "Python",
            "license": "https://opensource.org/licenses/MIT",
            "offers": {
                "@type": "Offer",
                "price": "0",
                "priceCurrency": "USD",
            },
            "description": (
                f"Offline zero-LLM security & conformance auditor for MCP servers, IDE "
                f"configs, AI skills & hooks, OAuth 2.1 RFC 9728, and rug-pull lockfiles "
                f"({ev['precision_pct']}% eval precision, {ev['fpr_pct']}% FPR)."
            ),
            "author": {"@type": "Organization", "name": "Norma", "url": ORG_URL},
        },
        ensure_ascii=False,
    ).replace("</", "<\\/")

    og_desc = (
        f"40 deterministic rules mapped to OWASP MCP Top 10, MITRE ATLAS &amp; CWE; "
        f"{s['total_audited']} live MCP servers audited ({s['audited_handshake_ok']} "
        f"full-handshake + {s['oauth_401_count']} OAuth 401); {ev['fpr_pct']}% CI false-positive rate."
    )

    text = _replace_marker(text, "KPI", kpi_html)
    text = _replace_marker(
        text, "JSONLD", f'  <script type="application/ld+json">{json_ld}</script>'
    )
    text = re.sub(
        r"<title>mcpsheriff v[^<]+</title>",
        f"<title>mcpsheriff v{ver} — Offline MCP, Skills, Hooks &amp; OAuth 2.1 Security Hub</title>",
        text,
    )
    text = re.sub(
        r'<meta property="og:description" content="[^"]*">',
        f'<meta property="og:description" content="{og_desc}">',
        text,
    )
    text = re.sub(
        r'(<span class="pill" id="version-pill">)v[^<]+(</span>)',
        rf"\g<1>v{ver}\2",
        text,
    )
    text = re.sub(r"mcpsheriff@[0-9]+\.[0-9]+\.[0-9]+", f"mcpsheriff@{ver}", text)
    text = re.sub(r'id="cnt-conf">\d+<', f'id="cnt-conf">{s["audited_handshake_ok"]}<', text)
    text = re.sub(r'id="cnt-oauth">\d+<', f'id="cnt-oauth">{s["oauth_401_count"]}<', text)
    text = re.sub(r'id="cnt-rules">\d+<', f'id="cnt-rules">{len(data["rules"])}<', text)
    text = re.sub(r'id="cnt-evals">\d+<', f'id="cnt-evals">{ev["total_cases"]}<', text)
    text = re.sub(
        r'(<span class="sub-audited">)[^<]+(</span>)',
        rf"\g<1>{s['total_audited']} Live Servers Audited\2",
        text,
    )
    INDEX_PATH.write_text(text, encoding="utf-8")


def main() -> None:
    data = json.loads(DATA_PATH.read_text(encoding="utf-8"))
    results_payload, methodology = _load_results_and_methodology()
    app_denoms = _compute_applicable_denominators(data, results_payload)
    extra = _compute_split_metrics(data)
    lastmod = str(data.get("generated_at", "2026-12-06"))[:10]
    _write_robots()
    _write_sitemap(lastmod)
    _write_llms_txt(data, extra)
    _write_state_report_page(data, extra, app_denoms, methodology)
    _write_rules_page(data)
    _sync_index_html(data, extra)
    print(
        f"Built SEO/GEO docs for v{data['mcpsheriff_version']} "
        f"({data['stats']['total_audited']} servers; stdio p50={extra['stdio_p50_ms']}ms, "
        f"http p50={extra['http_p50_ms']}ms)"
    )


if __name__ == "__main__":
    main()
