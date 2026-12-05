"""Markdown PR summary reporter with Markdown-injection escaping."""

from __future__ import annotations

from pathlib import Path

from mcpsheriff.models import RunReport
from mcpsheriff.security.sanitize import SecretRedactor, escape_markdown


def render_markdown(report: RunReport, redactor: SecretRedactor) -> str:
    s = report.summary
    target = escape_markdown(redactor.redact(report.target))
    lines = [
        "### mcpsheriff Report",
        "",
        f"- **Target:** `{target}` (`{report.transport}`)",
        f"- **Protocol:** `{escape_markdown(report.protocol_version or 'n/a')}`",
        f"- **Summary:** {s['passed']}/{s['total']} passed, {s['failed']} failed, "
        f"{s['skipped']} skipped, {s['errors']} errors ({report.duration_ms:.0f}ms)",
        "",
        "| Status | Rule | Check | Severity | Message |",
        "| --- | --- | --- | --- | --- |",
    ]
    for r in report.results:
        msg = escape_markdown(redactor.redact(r.message))
        lines.append(
            f"| {r.status.upper()} | `{r.rule_id}` | `{escape_markdown(r.name)}` | "
            f"{r.severity} | {msg} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_markdown(path: Path, report: RunReport, redactor: SecretRedactor) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown(report, redactor), encoding="utf-8")
