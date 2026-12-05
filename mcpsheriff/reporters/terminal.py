"""Terminal table and summary formatters with ANSI & secret sanitization."""

from __future__ import annotations

from mcpsheriff.models import RunReport
from mcpsheriff.security.sanitize import SecretRedactor, strip_terminal_escapes


def _clean(text: str, redactor: SecretRedactor) -> str:
    return strip_terminal_escapes(redactor.redact(text))


def render_table(report: RunReport, redactor: SecretRedactor) -> str:
    lines: list[str] = [
        (
            f"mcpsheriff -> {_clean(report.target, redactor)} "
            f"({report.transport}, MCP {report.protocol_version or 'n/a'})"
        ),
        "",
        f"{'STATUS':<8} {'RULE':<14} {'CHECK':<24} {'SEV':<9} MESSAGE",
        "-" * 88,
    ]
    for r in report.results:
        status = r.status.upper()
        msg = _clean(r.message, redactor).replace("\n", " ")
        lines.append(f"{status:<8} {r.rule_id:<14} {r.name:<24} {r.severity:<9} {msg}")
    lines.append("")
    lines.append(render_summary_line(report))
    return "\n".join(lines)


def render_summary_line(report: RunReport) -> str:
    s = report.summary
    return (
        f"Summary: {s['passed']}/{s['total']} passed, "
        f"{s['failed']} failed, {s['skipped']} skipped, {s['errors']} errors "
        f"({report.duration_ms:.0f}ms)"
    )
