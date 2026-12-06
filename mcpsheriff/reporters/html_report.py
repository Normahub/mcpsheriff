"""Self-contained, offline interactive HTML security report for mcpsheriff run and scan."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from mcpsheriff import __version__
from mcpsheriff.compliance import build_owasp_matrix, compliance_dict
from mcpsheriff.models import RULE_BY_ID, RunReport, rule_help_uri
from mcpsheriff.security.sanitize import SecretRedactor, strip_terminal_escapes

if TYPE_CHECKING:
    from mcpsheriff.scanner import ScanReport


def _esc(val: object) -> str:
    return html.escape(str(val), quote=True)


def _grade_color(grade: str) -> str:
    if grade in ("A+", "A"):
        return "#22c55e"
    if grade in ("B", "C"):
        return "#f59e0b"
    return "#ef4444"


def _build_html_document(
    *,
    title: str,
    subtitle: str,
    score: int,
    grade: str,
    verdict: str,
    kpis: list[tuple[str, str, str]],
    rows: list[dict[str, Any]],
    owasp_rows: list[dict[str, object]],
) -> str:
    grade_col = _grade_color(grade)
    if verdict == "PASS":
        verdict_cls = "badge-pass"
    elif verdict in ("NO TARGETS", "SKIP"):
        verdict_cls = "badge-neutral"
    else:
        verdict_cls = "badge-fail"
    kpi_html = "".join(
        f'<div class="kpi"><div class="kpi-l">{_esc(lbl)}</div>'
        f'<div class="kpi-v">{_esc(val)}</div>'
        f'<div class="kpi-s">{_esc(sub)}</div></div>'
        for lbl, val, sub in kpis
    )
    owasp_html = "".join(
        f"<tr><td class='mono'><strong>{_esc(r['control'])}</strong></td>"
        f"<td>{_esc(r['title'])}</td>"
        f"<td><span class='pill pill-{str(r['status']).lower()}'>{_esc(r['status'])}</span></td>"
        f"<td class='mono'>{_esc(r['failed_count'])}</td></tr>"
        for r in owasp_rows
    )
    rows_json = (
        json.dumps(rows, ensure_ascii=False)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{_esc(title)} — mcpsheriff v{_esc(__version__)}</title>
  <style>
    :root {{
      --bg:#0b0e14; --surface:#131822; --surface2:#1a2230; --border:#263042;
      --text:#e6edf3; --muted:#8b949e; --accent:#7c3aed; --green:#22c55e;
      --amber:#f59e0b; --red:#ef4444; --mono:ui-monospace,SFMono-Regular,Menlo,monospace;
      --sans:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
    }}
    html[data-theme="light"] {{
      --bg:#f8fafc; --surface:#ffffff; --surface2:#f1f5f9; --border:#e2e8f0;
      --text:#0f172a; --muted:#475569;
    }}
    * {{ box-sizing:border-box; margin:0; padding:0; }}
    body {{ background:var(--bg); color:var(--text); font-family:var(--sans); line-height:1.5; }}
    .wrap {{ max-width:1180px; margin:0 auto; padding:28px 20px 64px; }}
    header {{
      display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center;
      gap:16px; border-bottom:1px solid var(--border); padding-bottom:18px; margin-bottom:22px;
    }}
    .brand {{ display:flex; align-items:center; gap:12px; }}
    .logo {{
      width:42px; height:42px; border-radius:11px; display:grid; place-items:center;
      background:linear-gradient(145deg,#0f172a,#111c2d);
      border:1px solid rgba(16,185,129,.42);
    }}
    h1 {{ font-size:22px; font-weight:800; }}
    .sub {{ font-size:13px; color:var(--muted); }}
    .actions {{ display:flex; gap:10px; align-items:center; }}
    .btn {{
      border:1px solid var(--border); background:var(--surface); color:var(--text);
      padding:8px 13px; border-radius:8px; cursor:pointer; font-weight:600; font-size:12.5px;
    }}
    .score-card {{
      display:flex; align-items:center; gap:14px; background:var(--surface);
      border:1px solid var(--border); border-radius:12px; padding:10px 16px;
    }}
    .score-num {{ font-size:26px; font-weight:900; color:{grade_col}; }}
    .badge-pass {{
      background:rgba(34,197,94,.16); color:#4ade80; border:1px solid rgba(34,197,94,.4);
      padding:3px 9px; border-radius:999px; font-size:12px; font-weight:800;
    }}
    .badge-neutral {{
      background:rgba(148,163,184,.16); color:var(--muted); border:1px solid var(--border);
      padding:3px 9px; border-radius:999px; font-size:12px; font-weight:800;
    }}
    .badge-fail {{
      background:rgba(239,68,68,.16); color:#f87171; border:1px solid rgba(239,68,68,.4);
      padding:3px 9px; border-radius:999px; font-size:12px; font-weight:800;
    }}
    html[data-theme="light"] .badge-pass {{
      color:#15803d; border-color:rgba(21,128,61,.35);
    }}
    html[data-theme="light"] .badge-fail {{
      color:#b91c1c; border-color:rgba(185,28,28,.35);
    }}
    .kpis {{
      display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr));
      gap:12px; margin-bottom:22px;
    }}
    .kpi {{
      background:var(--surface); border:1px solid var(--border);
      border-radius:12px; padding:14px 16px;
    }}
    .kpi-l {{
      font-size:11px; text-transform:uppercase; letter-spacing:.06em;
      color:var(--muted); font-weight:700;
    }}
    .kpi-v {{ font-size:24px; font-weight:800; margin:4px 0 2px; }}
    .kpi-s {{ font-size:12px; color:var(--muted); }}
    .toolbar {{ display:flex; flex-wrap:wrap; gap:10px; margin-bottom:14px; }}
    .toolbar input,.toolbar select {{
      background:var(--surface); color:var(--text);
      border:1px solid var(--border); border-radius:8px; padding:8px 12px; font-size:13px;
    }}
    .toolbar input {{ flex:1; min-width:220px; }}
    .card {{
      background:var(--surface); border:1px solid var(--border);
      border-radius:12px; overflow:hidden; margin-bottom:22px;
    }}
    .card-h {{
      padding:14px 18px; border-bottom:1px solid var(--border);
      font-weight:700; font-size:15px;
    }}
    .table-wrap {{ overflow-x:auto; }}
    table {{ width:100%; border-collapse:collapse; font-size:13px; }}
    th,td {{
      text-align:left; padding:10px 14px; border-bottom:1px solid var(--border);
      vertical-align:top;
    }}
    th {{
      background:var(--surface2); font-size:11.5px; text-transform:uppercase;
      letter-spacing:.05em; color:var(--muted);
    }}
    .mono {{ font-family:var(--mono); font-size:12px; }}
    .nowrap {{ white-space:nowrap; }}
    .pill {{
      display:inline-block; padding:2px 8px; border-radius:999px;
      font-size:11px; font-weight:700;
    }}
    .pill-pass {{ background:rgba(34,197,94,.16); color:#22c55e; }}
    .pill-fail,.pill-critical,.pill-error {{ background:rgba(239,68,68,.16); color:#ef4444; }}
    .pill-high,.pill-medium {{ background:rgba(245,158,11,.16); color:#f59e0b; }}
    .pill-low,.pill-skip,.pill-not_evaluated,.pill-info {{
      background:rgba(148,163,184,.16); color:var(--muted);
    }}
    html[data-theme="light"] .pill-pass {{ color:#15803d; }}
    html[data-theme="light"] .pill-fail,
    html[data-theme="light"] .pill-critical,
    html[data-theme="light"] .pill-error {{ color:#b91c1c; }}
    html[data-theme="light"] .pill-high,
    html[data-theme="light"] .pill-medium {{ color:#b45309; }}
    .tags {{ display:flex; flex-wrap:wrap; gap:4px; margin-top:4px; }}
    .tag {{
      font-family:var(--mono); font-size:10.5px; padding:1px 6px; border-radius:4px;
      background:var(--surface2); color:var(--muted); border:1px solid var(--border);
    }}
    footer {{ margin-top:26px; text-align:center; font-size:12px; color:var(--muted); }}
    footer a {{ color:var(--muted); text-decoration:underline; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <div class="logo" aria-hidden="true">
          <svg viewBox="0 0 36 36" width="24" height="24" fill="none">
            <path d="M18 3L5 8.5v9.2c0 8.1 5.5 14.3 13 16.3 7.5-2 13-8.2 13-16.3V8.5L18 3Z"
                  fill="url(#ms-shield)" stroke="#ffffff" stroke-opacity="0.22" stroke-width="1.4"/>
            <path d="M13 18.2l3.4 3.4L23.5 14" stroke="#ffffff" stroke-width="2.6"
                  stroke-linecap="round" stroke-linejoin="round"/>
            <defs>
              <linearGradient id="ms-shield" x1="5" y1="3" x2="31" y2="34"
                              gradientUnits="userSpaceOnUse">
                <stop stop-color="#10b981"/>
                <stop offset="1" stop-color="#06b6d4"/>
              </linearGradient>
            </defs>
          </svg>
        </div>
        <div>
          <h1>{_esc(title)}</h1>
          <div class="sub">{_esc(subtitle)}</div>
        </div>
      </div>
      <div class="actions">
        <div class="score-card">
          <div class="score-num">{score}/100 ({_esc(grade)})</div>
          <span class="{verdict_cls}">VERDICT: {_esc(verdict)}</span>
        </div>
        <button class="btn" id="themeBtn" type="button">Light theme</button>
      </div>
    </header>

    <section class="kpis">{kpi_html}</section>

    <div class="toolbar">
      <input id="q" type="search" placeholder="Filter by rule ID, target, OWASP/CWE, message..." />
      <select id="sev">
        <option value="">All severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
      </select>
      <select id="st">
        <option value="">All statuses</option>
        <option value="fail">Fail / Error</option>
        <option value="pass">Pass</option>
        <option value="skip">Skip</option>
      </select>
    </div>

    <section class="card">
      <div class="card-h">Findings &amp; Rule Checks (<span id="cnt">0</span>)</div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Status</th><th>Rule</th><th>Severity</th>
              <th>Target</th><th>Details &amp; Compliance</th>
            </tr>
          </thead>
          <tbody id="tbody"></tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <div class="card-h">OWASP MCP Top 10 Compliance Matrix</div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Control</th><th>Title</th><th>Status</th><th>Findings</th></tr>
          </thead>
          <tbody>{owasp_html}</tbody>
        </table>
      </div>
    </section>

    <footer>
      Generated offline by
      <a href="https://github.com/normahubcc/mcpsheriff"
         target="_blank" rel="noopener">mcpsheriff</a>
      v{_esc(__version__)}
      (<a href="https://github.com/normahubcc" target="_blank" rel="noopener">Norma</a>)
      · Zero LLM calls · Zero external assets
    </footer>
  </div>
  <script>
    const ROWS = {rows_json};
    const tbody = document.getElementById('tbody');
    const cnt = document.getElementById('cnt');
    const qEl = document.getElementById('q');
    const sevEl = document.getElementById('sev');
    const stEl = document.getElementById('st');
    const ENT = {{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}};
    const esc = (s) => String(s || '').replace(/[&<>"']/g, (c) => ENT[c]);

    function render() {{
      const q = qEl.value.trim().toLowerCase();
      const sev = sevEl.value;
      const st = stEl.value;
      const filtered = ROWS.filter((r) => {{
        if (sev && r.severity !== sev) return false;
        if (st === 'fail' && r.status !== 'fail' && r.status !== 'error') return false;
        if (st && st !== 'fail' && r.status !== st) return false;
        if (q) {{
          const hay = [r.rule_id, r.target, r.message, ...(r.tags || [])].join(' ').toLowerCase();
          if (!hay.includes(q)) return false;
        }}
        return true;
      }});
      cnt.textContent = filtered.length;
      const htmlRows = filtered.map((r) => {{
        const tags = (r.tags || []).map((t) => `<span class="tag">${{esc(t)}}</span>`).join('');
        const stLbl = esc(r.status.toUpperCase());
        const href = /^https:\\/\\//i.test(r.help_uri || '') ? r.help_uri : '';
        const ruleCell = href
          ? `<a href="${{esc(href)}}" target="_blank" rel="noopener" ` +
            `style="color:inherit;text-decoration:underline dotted">` +
            `<strong>${{esc(r.rule_id)}}</strong></a>`
          : `<strong>${{esc(r.rule_id)}}</strong>`;
        return `<tr>
          <td class="nowrap"><span class="pill pill-${{esc(r.status)}}">${{stLbl}}</span></td>
          <td class="mono nowrap">${{ruleCell}}</td>
          <td class="nowrap">
            <span class="pill pill-${{esc(r.severity)}}">${{esc(r.severity)}}</span>
          </td>
          <td class="mono">${{esc(r.target)}}</td>
          <td>${{esc(r.message)}}<div class="tags">${{tags}}</div></td>
        </tr>`;
      }}).join('');
      tbody.innerHTML = htmlRows || '<tr><td colspan="5">No matching items.</td></tr>';
    }}
    qEl.addEventListener('input', render);
    sevEl.addEventListener('change', render);
    stEl.addEventListener('change', render);
    document.getElementById('themeBtn').addEventListener('click', () => {{
      const root = document.documentElement;
      const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      document.getElementById('themeBtn').textContent =
        next === 'dark' ? 'Light theme' : 'Dark theme';
    }});
    render();
  </script>
</body>
</html>
"""


def render_run_html(
    report: RunReport,
    redactor: SecretRedactor,
    *,
    fail_on: Literal["critical", "high", "medium", "low"] | None = None,
) -> str:
    """Renders a self-contained interactive HTML report for a single server run."""
    s = report.summary
    if fail_on is None:
        verdict = "PASS" if (s["failed"] == 0 and s["errors"] == 0) else "FAIL"
    else:
        verdict = "FAIL" if report.should_fail(fail_on) else "PASS"
    rows: list[dict[str, Any]] = []
    failed_ids: list[str] = []
    checked_ids: list[str] = []

    for item in report.results:
        comp = compliance_dict(item.rule_id)
        tags = [*comp["owasp_mcp"], *comp["mitre_atlas"], *comp["cwe"]]
        if item.status != "skip":
            checked_ids.append(item.rule_id)
        if item.status in ("fail", "error"):
            failed_ids.append(item.rule_id)
        help_uri = RULE_BY_ID[item.rule_id].help_uri if item.rule_id in RULE_BY_ID else ""
        rows.append(
            {
                "status": item.status,
                "rule_id": item.rule_id,
                "severity": item.severity,
                "target": strip_terminal_escapes(redactor.redact(item.name)),
                "message": strip_terminal_escapes(redactor.redact(item.message)),
                "tags": tags,
                "help_uri": help_uri,
            }
        )

    owasp_rows = build_owasp_matrix(failed_ids, checked_ids)
    owasp_pass = sum(1 for r in owasp_rows if r["status"] == "PASS")
    owasp_evaluated = sum(1 for r in owasp_rows if r["status"] != "NOT_EVALUATED")
    kpis = [
        (
            "Applicable Passed",
            f"{s['passed']}/{report.applicable_count}",
            f"{s['skipped']} skipped",
        ),
        ("Failed / Errors", f"{s['failed']} / {s['errors']}", f"Transport: {report.transport}"),
        ("Protocol", report.protocol_version or "n/a", f"Duration: {report.duration_ms:.0f} ms"),
        ("OWASP Controls", f"{owasp_pass}/{owasp_evaluated}", "Evaluated pass count"),
    ]
    sub = (
        f"{strip_terminal_escapes(redactor.redact(report.target))} "
        f"({report.transport}, MCP {report.protocol_version or 'n/a'})"
    )
    return _build_html_document(
        title="mcpsheriff Server Audit",
        subtitle=sub,
        score=report.score,
        grade=report.grade,
        verdict=verdict,
        kpis=kpis,
        rows=rows,
        owasp_rows=owasp_rows,
    )


def render_scan_html(
    report: ScanReport,
    *,
    fail_on: Literal["critical", "high", "medium", "low"] = "high",
) -> str:
    """Renders a self-contained interactive HTML report for a local workspace/IDE scan."""
    if not report.has_scanned_targets:
        verdict = "NO TARGETS"
    elif report.should_fail(fail_on) or any(
        r.summary["errors"] > 0 for r in report.live_reports.values()
    ):
        verdict = "FAIL"
    else:
        verdict = "PASS"

    rows: list[dict[str, Any]] = []
    failed_ids: list[str] = []

    for f in report.all_findings:
        comp = compliance_dict(f.rule_id)
        tags = [*comp["owasp_mcp"], *comp["mitre_atlas"], *comp["cwe"]]
        failed_ids.append(f.rule_id)
        rows.append(
            {
                "status": "fail",
                "rule_id": f.rule_id,
                "severity": f.severity,
                "target": strip_terminal_escapes(report.redactor.redact(f"{f.client}/{f.server}")),
                "message": strip_terminal_escapes(report.redactor.redact(f.message)),
                "tags": tags,
                "help_uri": rule_help_uri(f.rule_id),
            }
        )

    for srv_label, live_rep in sorted(report.live_reports.items()):
        for res in live_rep.results:
            if res.status not in ("fail", "error"):
                continue
            comp = compliance_dict(res.rule_id)
            tags = [*comp["owasp_mcp"], *comp["mitre_atlas"], *comp["cwe"]]
            failed_ids.append(res.rule_id)
            help_uri = (
                RULE_BY_ID[res.rule_id].help_uri
                if res.rule_id in RULE_BY_ID
                else rule_help_uri(res.rule_id)
            )
            rows.append(
                {
                    "status": res.status,
                    "rule_id": res.rule_id,
                    "severity": res.severity,
                    "target": strip_terminal_escapes(
                        report.redactor.redact(f"{srv_label}/{res.name}")
                    ),
                    "message": strip_terminal_escapes(report.redactor.redact(res.message)),
                    "tags": tags,
                    "help_uri": help_uri,
                }
            )

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in report.all_findings:
        if f.severity in sev_counts:
            sev_counts[f.severity] += 1
    for live_rep in report.live_reports.values():
        for res in live_rep.results:
            if res.status in ("fail", "error") and res.severity in sev_counts:
                sev_counts[res.severity] += 1

    total_targets = (
        len(report.configs_scanned) + len(report.skills_scanned) + len(report.hooks_scanned)
    )
    mode_lbl = "Mode: live" if report.live_mode else "Mode: static-safe"
    kpis = [
        ("Configs & Skills", str(total_targets), f"{len(report.servers)} MCP server(s)"),
        (
            "Critical / High",
            f"{sev_counts['critical']} / {sev_counts['high']}",
            f"Medium: {sev_counts['medium']} · Low: {sev_counts['low']}",
        ),
        (
            "Suppressed (Baseline)",
            str(report.suppressed_count),
            f"Expired: {report.expired_baseline_count}",
        ),
        ("Scan Duration", f"{report.duration_ms:.0f} ms", mode_lbl),
    ]
    sub = (
        f"Configs: {len(report.configs_scanned)} · Skills/Rules: {len(report.skills_scanned)} · "
        f"Hooks: {len(report.hooks_scanned)} · Servers: {len(report.servers)}"
    )
    return _build_html_document(
        title="mcpsheriff Workspace Security Audit",
        subtitle=sub,
        score=report.score,
        grade=report.grade,
        verdict=verdict,
        kpis=kpis,
        rows=rows,
        owasp_rows=build_owasp_matrix(failed_ids, report.evaluated_rule_ids),
    )


def write_run_html(
    path: Path,
    report: RunReport,
    redactor: SecretRedactor,
    *,
    fail_on: Literal["critical", "high", "medium", "low"] | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_run_html(report, redactor, fail_on=fail_on), encoding="utf-8")


def write_scan_html(
    path: Path,
    report: ScanReport,
    *,
    fail_on: Literal["critical", "high", "medium", "low"] = "high",
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_scan_html(report, fail_on=fail_on), encoding="utf-8")
