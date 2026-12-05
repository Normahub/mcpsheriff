"""Markdown PR summary reporter with Markdown-injection escaping."""

from __future__ import annotations

from pathlib import Path

from mcpsheriff.models import RunReport
from mcpsheriff.security.sanitize import SecretRedactor, escape_markdown, markdown_code_span


def render_markdown(report: RunReport, redactor: SecretRedactor) -> str:
    s = report.summary
    target = markdown_code_span(redactor.redact(report.target))
    transport = markdown_code_span(report.transport)
    proto = markdown_code_span(redactor.redact(report.protocol_version or "n/a"))
    lines = [
        "### mcpsheriff Report",
        "",
        f"- **Target:** {target} ({transport})",
        f"- **Protocol:** {proto}",
        f"- **Summary:** {s['passed']}/{s['total']} passed, {s['failed']} failed, "
        f"{s['skipped']} skipped, {s['errors']} errors ({report.duration_ms:.0f}ms)",
        "",
        "| Status | Rule | Check | Severity | Message |",
        "| --- | --- | --- | --- | --- |",
    ]
    for r in report.results:
        msg = escape_markdown(redactor.redact(r.message))
        rule_cell = markdown_code_span(r.rule_id)
        name_cell = markdown_code_span(r.name)
        lines.append(
            f"| {r.status.upper()} | {rule_cell} | {name_cell} | {r.severity} | {msg} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_markdown(path: Path, report: RunReport, redactor: SecretRedactor) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown(report, redactor), encoding="utf-8")
