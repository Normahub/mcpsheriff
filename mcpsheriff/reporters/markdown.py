"""Markdown PR summary reporter with Markdown-injection escaping."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from mcpsheriff.models import RunReport
from mcpsheriff.security.sanitize import SecretRedactor, escape_markdown, markdown_code_span


def render_markdown(
    report: RunReport,
    redactor: SecretRedactor,
    *,
    fail_on: Literal["critical", "high", "medium", "low"] | None = None,
) -> str:
    s = report.summary
    target = markdown_code_span(redactor.redact(report.target))
    transport = markdown_code_span(report.transport)
    proto = markdown_code_span(redactor.redact(report.protocol_version or "n/a"))
    if fail_on is None:
        verdict = "FAIL" if (s["failed"] > 0 or s["errors"] > 0) else "PASS"
    else:
        verdict = "FAIL" if report.should_fail(fail_on) else "PASS"
    lines = [
        "### mcpsheriff — MCP Conformance Report",
        "",
        f"- **Target:** {target} ({transport}) · **Protocol:** {proto}",
        f"- **Result:** `{verdict}` · **Score:** `{report.score}/100 ({report.grade})` · "
        f"`{s['passed']}/{report.applicable_count} passed`, "
        f"`{s['failed']} failed`, `{s['skipped']} skipped`, `{s['errors']} errors` "
        f"(`{report.duration_ms:.0f}ms`)",
        "",
        "| Status | Rule | Check | Severity | Message |",
        "| --- | --- | --- | --- | --- |",
    ]
    for r in report.results:
        msg = escape_markdown(redactor.redact(r.message))
        status_cell = markdown_code_span(r.status.upper())
        rule_cell = markdown_code_span(r.rule_id)
        name_cell = markdown_code_span(r.name)
        lines.append(
            f"| {status_cell} | {rule_cell} | {name_cell} | {r.severity} | {msg} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_markdown(
    path: Path,
    report: RunReport,
    redactor: SecretRedactor,
    *,
    fail_on: Literal["critical", "high", "medium", "low"] | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown(report, redactor, fail_on=fail_on), encoding="utf-8")
