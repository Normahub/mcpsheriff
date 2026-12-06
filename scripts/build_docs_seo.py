#!/usr/bin/env python3
"""Generate SEO/GEO static assets (robots.txt, sitemap.xml, llms.txt, static HTML) from data."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = REPO_ROOT / "docs"
DATA_PATH = DOCS_DIR / "data.json"
INDEX_PATH = DOCS_DIR / "index.html"
BASE_URL = "https://normahubcc.github.io/mcpsheriff"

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
        (f"{BASE_URL}/state-of-mcp-security-2026/", "0.9", "weekly"),
        (f"{BASE_URL}/rules/", "0.9", "weekly"),
        (f"{BASE_URL}/reports/state-of-mcp-security-2026.pdf", "0.8", "monthly"),
        (f"{BASE_URL}/llms.txt", "0.7", "weekly"),
        (f"{BASE_URL}/data.json", "0.7", "weekly"),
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


def _write_llms_txt(data: dict[str, Any]) -> None:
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
            "- Machine JSON on stdout: `uvx mcpsheriff scan --json -`",
            "- Live stdio server audit: `uvx mcpsheriff run -- python server.py`",
            "- Passive HTTP/OAuth audit: `uvx mcpsheriff run --http https://mcp.example.com/mcp`",
            "- Lock/verify anti-rug-pull: `uvx mcpsheriff lock` / `uvx mcpsheriff verify`",
            "- Homebrew: `brew install normahubcc/tap/mcpsheriff`",
            f"- Container: `docker run --rm ghcr.io/normahubcc/mcpsheriff:{ver} scan`",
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
            f"- Dataset date: `{data['generated_at']}` (`mcpsheriff v{ver}`, passive checks)",
            f"- Total live servers audited: `{s['total_audited']}` "
            f"(`{s['audited_handshake_ok']}` full handshake: `{s['stdio_count']}` stdio + "
            f"`{s['http_count']}` deduplicated HTTP; plus `{s['oauth_401_count']}` OAuth 401)",
            f"- Cohort 1 strict pass rate: `{s['pass_count']}/{s['audited_handshake_ok']} "
            f"({s['pass_rate_pct']}%)`",
            f"- Cohort 1 CI pass rate (`--fail-on high`): `{s['ci_pass_count']}/"
            f"{s['audited_handshake_ok']} ({s['ci_pass_rate_pct']}%)`",
            f"- Streamable HTTP strict / CI pass: `{s['http_pass_count']}/{s['http_count']} "
            f"({s['http_pass_rate_pct']}%)` strict / `{s['http_ci_pass_count']}/"
            f"{s['http_count']} ({s['http_ci_pass_rate_pct']}%)` CI pass",
            f"- `MCP-HTTP-001` severity split across `{s['http_count']}` HTTP servers: "
            f"`{s['http_origin_high_critical_count']}` critical/high, "
            f"`{s['http_origin_medium_count']}` medium Fetch-blocked CORS, "
            f"`{s['http_origin_low_advisory_count']}` low public stateless CORS advisories, "
            f"`{s['http_origin_error_count']}` transport error",
            f"- Enterprise OAuth 2.1 RFC 9728 ready: `{s['oauth_ready_count']}/"
            f"{s['oauth_401_count']} ({s['oauth_ready_pct']}%)`",
            f"- CI eval precision (`evals/run_evals.py`): `{ev['precision_pct']}%` precision, "
            f"`{ev['recall_pct']}%` recall, `{ev['fpr_pct']}%` FPR across `{ev['total_cases']}` "
            "fixtures",
            "",
            "## Canonical Pages",
            "",
            f"- Interactive Hub: {BASE_URL}/",
            f"- 2026 Empirical Benchmark Report: {BASE_URL}/state-of-mcp-security-2026/",
            f"- 40 Rules & OWASP MCP Top 10 Catalog: {BASE_URL}/rules/",
            f"- 2026 PDF Whitepaper: {BASE_URL}/reports/state-of-mcp-security-2026.pdf",
            f"- JSON Dataset: {BASE_URL}/data.json",
            "- GitHub Repository: https://github.com/normahubcc/mcpsheriff",
            "",
        ]
    )
    (DOCS_DIR / "llms.txt").write_text(md, encoding="utf-8")


def _shared_page_css() -> str:
    return (
        ":root{--bg:#0b0e14;--surface:#131822;--surface2:#19202d;--border:#252e3f;"
        "--text:#e6edf3;--muted:#8b949e;--accent:#10b981;--accent2:#06b6d4;--red:#ef4444;"
        "--amber:#f59e0b;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
        "--sans:Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;}"
        "*{box-sizing:border-box;}body{margin:0;background:var(--bg);color:var(--text);"
        "font-family:var(--sans);line-height:1.55;-webkit-font-smoothing:antialiased;}"
        "a{color:#34d399;text-decoration:none;}a:hover{text-decoration:underline;}"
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
        ".btn-primary{background:#059669;border-color:#059669;color:#fff;}"
        "h1{margin:22px 0 8px;font-size:28px;letter-spacing:-0.02em;}"
        "h2{margin:26px 0 10px;font-size:19px;}"
        ".sub{color:var(--muted);font-size:14px;margin:0 0 18px;}"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;"
        "margin:18px 0 24px;}"
        ".card{background:var(--surface);border:1px solid var(--border);border-radius:12px;"
        "padding:15px;margin-bottom:16px;}"
        ".kv{font-family:var(--mono);font-size:24px;font-weight:800;margin:4px 0;}"
        ".kl{font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);}"
        ".ks{font-size:12px;color:var(--muted);}"
        ".table-wrap{background:var(--surface);border:1px solid var(--border);border-radius:12px;"
        "overflow-x:auto;margin-bottom:22px;}"
        "table{width:100%;border-collapse:collapse;font-size:13px;}"
        "th,td{padding:10px 13px;border-bottom:1px solid var(--border);text-align:left;"
        "vertical-align:top;}th{background:var(--surface2);font-size:11px;text-transform:uppercase;"
        "letter-spacing:.04em;color:var(--muted);white-space:nowrap;}"
        ".mono{font-family:var(--mono);font-size:12px;}.nowrap{white-space:nowrap;}"
        ".tag{display:inline-block;font-family:var(--mono);font-size:11px;font-weight:700;"
        "padding:2px 7px;border-radius:6px;margin:1px 2px 1px 0;}"
        ".tag-pass{background:rgba(16,185,129,.16);color:#34d399;}"
        ".tag-warn{background:rgba(245,158,11,.16);color:#fbbf24;}"
        ".tag-fail{background:rgba(239,68,68,.16);color:#f87171;}"
        ".tag-muted{background:var(--surface2);color:var(--muted);border:1px solid var(--border);}"
        "footer{margin-top:34px;padding-top:16px;border-top:1px solid var(--border);"
        "font-size:12px;color:var(--muted);display:flex;justify-content:space-between;"
        "flex-wrap:wrap;gap:8px;}"
    )


def _write_state_report_page(data: dict[str, Any]) -> None:
    s = data["stats"]
    ev = data["evals"]
    ver = data["mcpsheriff_version"]
    gen_at = data["generated_at"]
    canonical = f"{BASE_URL}/state-of-mcp-security-2026/"
    desc = (
        f"Empirical passive MCP security benchmark of {s['total_audited']} live servers "
        f"(mcpsheriff v{ver}): {s['ci_pass_rate_pct']}% CI pass rate, severity-split HTTP Origin "
        f"findings, and {s['oauth_ready_pct']}% OAuth 2.1 RFC 9728 compliance."
    )
    json_ld = json.dumps(
        {
            "@context": "https://schema.org",
            "@graph": [
                {
                    "@type": "TechArticle",
                    "headline": "State of MCP Server Conformance & Security (2026)",
                    "description": desc,
                    "dateModified": gen_at,
                    "author": {"@type": "Organization", "name": "Norma"},
                    "url": canonical,
                    "license": "https://opensource.org/licenses/MIT",
                },
                {
                    "@type": "Dataset",
                    "name": "mcpsheriff 2026 Live MCP Ecosystem Security Dataset",
                    "description": desc,
                    "url": f"{BASE_URL}/data.json",
                    "version": ver,
                    "dateModified": gen_at,
                    "license": "https://opensource.org/licenses/MIT",
                },
            ],
        },
        ensure_ascii=False,
    ).replace("</", "<\\/")

    rule_rows = "".join(
        f"<tr><td class='mono nowrap'><strong>{_esc(r['rule_id'])}</strong></td>"
        f"<td class='mono'>{_esc(r['name'])}</td>"
        f"<td class='mono'>{_esc(r['max_severity'])}</td>"
        f"<td class='mono'>{r['fail_count']} ({r['fail_pct']}%)</td>"
        f"<td class='mono'>{r['severity_breakdown']['critical']}/"
        f"{r['severity_breakdown']['high']}/{r['severity_breakdown']['medium']}/"
        f"{r['severity_breakdown']['low']}/{r['severity_breakdown']['error']}</td></tr>"
        for r in s["rule_failures"]
    )
    conf_rows = "".join(
        f"<tr><td class='mono'>{_esc(srv['target'])}</td>"
        f"<td><span class='tag tag-muted'>{_esc(srv['ecosystem'])}</span></td>"
        f"<td class='mono nowrap'>{srv['score']}/100 ({_esc(srv['grade'])})</td>"
        f"<td class='mono'>{srv.get('tools_count', '—')}</td>"
        f"<td class='mono'>{srv['latency_ms']:.1f} ms</td>"
        f"<td>{', '.join(_esc(f['rule_id']) for f in srv['failing_rules']) or 'PASS'}</td></tr>"
        if srv.get("latency_ms") is not None
        else f"<tr><td class='mono'>{_esc(srv['target'])}</td>"
        f"<td><span class='tag tag-muted'>{_esc(srv['ecosystem'])}</span></td>"
        f"<td class='mono nowrap'>{srv['score']}/100 ({_esc(srv['grade'])})</td>"
        f"<td class='mono'>{srv.get('tools_count', '—')}</td>"
        f"<td class='mono'>—</td>"
        f"<td>{', '.join(_esc(f['rule_id']) for f in srv['failing_rules']) or 'PASS'}</td></tr>"
        for srv in sorted(
            data["conformance"],
            key=lambda x: (-(x.get("score") or 0), x.get("latency_ms") or 99999.0),
        )
    )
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
            f"<tr><td class='mono'>{_esc(srv['target'])}</td>"
            f"<td class='mono'>{tls_s}</td>"
            f"<td class='mono'>{ori_s}</td>"
            f"<td class='mono'>{rfc_s}</td>"
            f"<td>{badge_h}</td></tr>"
        )
    oauth_rows = "".join(oauth_rows_list)

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>State of MCP Server Security 2026 ({s['total_audited']} Servers) — mcpsheriff</title>
  <link rel="canonical" href="{_esc(canonical)}">
  <link rel="icon" type="image/svg+xml" href="{FAVICON_DATA_URI}">
  <meta name="description" content="{_esc(desc)}">
  <meta property="og:type" content="article">
  <meta property="og:url" content="{_esc(canonical)}">
  <meta property="og:title" content="State of MCP Server Conformance &amp; Security (2026)">
  <meta property="og:description" content="{_esc(desc)}">
  <meta property="og:image" content="{BASE_URL}/assets/og-preview.png">
  <meta name="twitter:card" content="summary_large_image">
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
        <a class="btn" href="../rules/">40 Rules</a>
        <a class="btn" href="../reports/state-of-mcp-security-2026.pdf">PDF Report</a>
        <a class="btn btn-primary" href="https://github.com/normahubcc/mcpsheriff">GitHub</a>
      </nav>
    </header>

    <h1>State of MCP Server Conformance &amp; Security (2026)</h1>
    <p class="sub">Generated <code>{_esc(gen_at)}</code> · Passive audit across
      <strong>{s['total_audited']}</strong> live MCP servers (stdio + deduplicated HTTP + OAuth 2.1
      RFC 9728) · CI Evals: {ev['precision_pct']}% precision / {ev['fpr_pct']}% FPR.</p>

    <section class="kpis">
      <div class="card"><div class="kl">Live Servers Audited</div>
        <div class="kv">{s['total_audited']}</div>
        <div class="ks">{s['audited_handshake_ok']} full handshake +
          {s['oauth_401_count']} OAuth 401</div></div>
      <div class="card"><div class="kl">CI Pass (--fail-on high)</div>
        <div class="kv">{s['ci_pass_rate_pct']}%</div>
        <div class="ks">{s['ci_pass_count']}/{s['audited_handshake_ok']} passing ·
          {s['pass_rate_pct']}% strict</div></div>
      <div class="card"><div class="kl">Keyless HTTP Strict / CI</div>
        <div class="kv">{s['http_pass_rate_pct']}% / {s['http_ci_pass_rate_pct']}%</div>
        <div class="ks">{s['http_pass_count']}/{s['http_count']} strict ·
          {s['http_ci_pass_count']}/{s['http_count']} CI pass</div></div>
      <div class="card"><div class="kl">Enterprise OAuth RFC 9728</div>
        <div class="kv">{s['oauth_ready_pct']}%</div>
        <div class="ks">{s['oauth_ready_count']}/{s['oauth_401_count']} compliant ·
          p50 {s['latency_p50_ms']} ms</div></div>
    </section>

    <div class="card">
      <strong>Streamable HTTP Origin &amp; CORS Breakdown
        (<code>MCP-HTTP-001</code>, n={s['http_count']}):</strong>
      <p style="margin:8px 0 0;color:var(--muted);font-size:13.5px;">
        <strong>{s['http_origin_pass_count']}</strong> strict pass ·
        <strong>{s['http_origin_high_critical_count']}</strong> critical/high DNS rebinding ·
        <strong>{s['http_origin_medium_count']}</strong> medium Fetch-blocked
          CORS misconfiguration ·
        <strong>{s['http_origin_low_advisory_count']}</strong> low public stateless
          CORS advisories ·
        <strong>{s['http_origin_error_count']}</strong> transport error.
      </p>
    </div>

    <h2>Top Failing Rules (Cohort 1, n={s['audited_handshake_ok']})</h2>
    <div class="table-wrap"><table>
      <thead><tr><th>Rule ID</th><th>Check</th><th>Max Severity</th>
        <th>Failures</th><th>Crit/High/Med/Low/Err</th></tr></thead>
      <tbody>{rule_rows}</tbody>
    </table></div>

    <h2>Cohort 1: Full-Handshake Servers ({len(data['conformance'])})</h2>
    <div class="table-wrap"><table>
      <thead><tr><th>Server</th><th>Ecosystem</th><th>Score</th>
        <th>Tools</th><th>Latency</th><th>Failing Rules</th></tr></thead>
      <tbody>{conf_rows}</tbody>
    </table></div>

    <h2>Cohort 2: Enterprise OAuth 2.1 RFC 9728 Endpoints ({len(data['oauth_401'])})</h2>
    <div class="table-wrap"><table>
      <thead><tr><th>Endpoint</th><th>TLS</th><th>Origin</th>
        <th>RFC 9728</th><th>Status</th></tr></thead>
      <tbody>{oauth_rows}</tbody>
    </table></div>

    <footer>
      <span>Maintained by <a href="https://github.com/normahubcc">Norma</a> · MIT License</span>
      <span><a href="../data.json">Raw data.json</a> · <a href="../llms.txt">llms.txt</a></span>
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
            "author": {"@type": "Organization", "name": "Norma"},
            "url": canonical,
            "license": "https://opensource.org/licenses/MIT",
        },
        ensure_ascii=False,
    ).replace("</", "<\\/")

    cfg_zero = {
        "rule_id": "MCP-CFG-000",
        "name": "scan.config_parse",
        "category": "security",
        "severity": "low",
        "title": "Malformed or unparseable MCP client configuration file",
        "help_uri": "https://github.com/normahubcc/mcpsheriff/blob/main/docs/rules.md#mcp-cfg-000",
        "owasp_mcp": ["MCP08"],
        "mitre_atlas": [],
        "cwe": ["CWE-20"],
    }
    all_rules = [*data["rules"], cfg_zero]
    rule_rows = "".join(
        f"<tr><td class='nowrap'><a class='mono' href='{_esc(r['help_uri'])}' target='_blank' "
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
  <meta property="og:url" content="{_esc(canonical)}">
  <meta property="og:title" content="mcpsheriff 40-Rule &amp; OWASP MCP Top 10 Catalog">
  <meta property="og:description" content="{_esc(desc)}">
  <meta property="og:image" content="{BASE_URL}/assets/og-preview.png">
  <meta name="twitter:card" content="summary_large_image">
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
        <a class="btn" href="../state-of-mcp-security-2026/">2026 Report</a>
        <a class="btn" href="../reports/state-of-mcp-security-2026.pdf">PDF</a>
        <a class="btn btn-primary" href="https://github.com/normahubcc/mcpsheriff">GitHub</a>
      </nav>
    </header>

    <h1>Complete Security &amp; Conformance Rule Catalog
      ({len(data['rules'])} + Parse Diagnostic)</h1>
    <p class="sub">Zero-LLM deterministic rules mapped to OWASP MCP Top 10, MITRE ATLAS (only on
      attack techniques), and CWE. Run <code>uvx mcpsheriff list-checks</code> locally.</p>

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
      <span>Maintained by <a href="https://github.com/normahubcc">Norma</a> · MIT License</span>
      <span><a href="../llms.txt">llms.txt</a> ·
        <a href="https://github.com/normahubcc/mcpsheriff/blob/main/docs/rules.md">docs/rules.md</a></span>
    </footer>
  </div>
</body>
</html>
"""
    out_dir = DOCS_DIR / "rules"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "index.html").write_text(page, encoding="utf-8")


def _sync_index_html(data: dict[str, Any]) -> None:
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
            f'{s["oauth_401_count"]} OAuth 401</div></div>',
            '      <div class="card"><div class="kpi-label">CI Pass Rate (0 Critical/High)</div>'
            f'<div class="kpi-val">{s["ci_pass_rate_pct"]}%</div>'
            f'<div class="kpi-sub">{s["ci_pass_count"]}/{s["audited_handshake_ok"]} passing '
            f'(--fail-on high) · {s["pass_rate_pct"]}% strict</div></div>',
            '      <div class="card"><div class="kpi-label">Keyless HTTP Strict vs CI</div>'
            f'<div class="kpi-val">{s["http_pass_rate_pct"]}% / '
            f'{s["http_ci_pass_rate_pct"]}%</div>'
            f'<div class="kpi-sub">{s["http_pass_count"]}/{s["http_count"]} strict · '
            f'{s["http_ci_pass_count"]}/{s["http_count"]} CI (0 crit/high Origin)</div></div>',
            '      <div class="card"><div class="kpi-label">Enterprise OAuth RFC 9728</div>'
            f'<div class="kpi-val">{s["oauth_ready_pct"]}%</div>'
            f'<div class="kpi-sub">{s["oauth_ready_count"]}/{s["oauth_401_count"]} HTTP 401 '
            "endpoints compliant</div></div>",
            '      <div class="card"><div class="kpi-label">Median tools/list Latency</div>'
            f'<div class="kpi-val">{s["latency_p50_ms"]} ms</div>'
            f'<div class="kpi-sub">p95: {s["latency_p95_ms"]} ms · Avg Score: '
            f'{s["avg_score"]}/100</div></div>',
        ]
    )

    json_ld = json.dumps(
        {
            "@context": "https://schema.org",
            "@graph": [
                {
                    "@type": "SoftwareApplication",
                    "name": "mcpsheriff",
                    "applicationCategory": "DeveloperApplication",
                    "operatingSystem": "Linux, macOS, Windows",
                    "softwareVersion": ver,
                    "url": f"{BASE_URL}/",
                    "codeRepository": "https://github.com/normahubcc/mcpsheriff",
                    "license": "https://opensource.org/licenses/MIT",
                    "description": (
                        f"Offline zero-LLM security & conformance auditor for MCP servers, IDE "
                        f"configs, AI skills & hooks, OAuth 2.1 RFC 9728, and rug-pull lockfiles "
                        f"({ev['precision_pct']}% eval precision, {ev['fpr_pct']}% FPR)."
                    ),
                    "author": {"@type": "Organization", "name": "Norma"},
                },
                {
                    "@type": "FAQPage",
                    "mainEntity": [
                        {
                            "@type": "Question",
                            "name": (
                                "Does mcpsheriff send source code, skills, or secrets to an LLM?"
                            ),
                            "acceptedAnswer": {
                                "@type": "Answer",
                                "text": (
                                    "No. mcpsheriff runs 100% locally and deterministically with "
                                    "zero LLM API calls."
                                ),
                            },
                        },
                        {
                            "@type": "Question",
                            "name": "Does mcpsheriff scan execute MCP servers by default?",
                            "acceptedAnswer": {
                                "@type": "Answer",
                                "text": (
                                    "No. mcpsheriff scan is static-safe by default and only spawns "
                                    "servers when --live is passed."
                                ),
                            },
                        },
                    ],
                },
            ],
        },
        ensure_ascii=False,
    ).replace("</", "<\\/")

    text = _replace_marker(text, "KPI", kpi_html)
    text = _replace_marker(
        text, "JSONLD", f'  <script type="application/ld+json">{json_ld}</script>'
    )
    text = re.sub(
        r'(<span class="pill" id="version-pill">)v[^<]+(</span>)',
        rf"\g<1>v{ver}\2",
        text,
    )
    text = re.sub(r'id="cnt-conf">\d+<', f'id="cnt-conf">{s["audited_handshake_ok"]}<', text)
    text = re.sub(r'id="cnt-oauth">\d+<', f'id="cnt-oauth">{s["oauth_401_count"]}<', text)
    text = re.sub(r'id="cnt-rules">\d+<', f'id="cnt-rules">{len(data["rules"])}<', text)
    text = re.sub(
        r'(<span class="sub-audited">)[^<]+(</span>)',
        rf"\g<1>{s['total_audited']} Live Servers Audited\2",
        text,
    )
    INDEX_PATH.write_text(text, encoding="utf-8")


def main() -> None:
    data = json.loads(DATA_PATH.read_text(encoding="utf-8"))
    lastmod = str(data.get("generated_at", "2026-12-06"))[:10]
    _write_robots()
    _write_sitemap(lastmod)
    _write_llms_txt(data)
    _write_state_report_page(data)
    _write_rules_page(data)
    _sync_index_html(data)
    print(
        f"Built SEO/GEO docs for v{data['mcpsheriff_version']} "
        f"({data['stats']['total_audited']} servers)"
    )


if __name__ == "__main__":
    main()
