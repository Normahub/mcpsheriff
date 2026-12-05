"""Terminal table and summary formatters with ANSI & secret sanitization."""

from __future__ import annotations

from mcpsheriff.models import RunReport
from mcpsheriff.security.sanitize import SecretRedactor, strip_terminal_escapes

_RESET = "\x1b[0m"
_BOLD = "\x1b[1m"
_DIM = "\x1b[2m"
_GREEN = "\x1b[32m"
_RED = "\x1b[31m"
_AMBER = "\x1b[33m"
_CYAN = "\x1b[36m"

_STATUS_COLOR = {
    "pass": _GREEN,
    "fail": _RED,
    "error": _RED,
    "skip": _AMBER,
}


def _clean(text: str, redactor: SecretRedactor) -> str:
    return strip_terminal_escapes(redactor.redact(text))


def _style(text: str, code: str, *, color: bool) -> str:
    return f"{code}{text}{_RESET}" if color else text


def render_table(report: RunReport, redactor: SecretRedactor, *, color: bool = False) -> str:
    safe_target = _clean(report.target, redactor)
    safe_transport = _clean(report.transport, redactor)
    safe_proto = _clean(report.protocol_version or "n/a", redactor)

    header_line = (
        f"{_style('mcpsheriff', _BOLD, color=color)} "
        f"{_style('->', _DIM, color=color)} "
        f"{safe_target} "
        f"{_style(f'({safe_transport}, MCP {safe_proto})', _DIM, color=color)}"
    )
    cols = f"{'STATUS':<8} {'RULE':<15} {'CHECK':<24} {'SEV':<9} MESSAGE"
    divider = "─" * 88 if color else "-" * 88

    lines: list[str] = [
        header_line,
        "",
        _style(cols, _DIM, color=color),
        _style(divider, _DIM, color=color),
    ]
    for r in report.results:
        status_raw = f"{r.status.upper():<8}"
        status_color = _STATUS_COLOR.get(r.status, _CYAN)
        status_cell = _style(
            f"{_BOLD}{status_raw}" if color else status_raw,
            status_color,
            color=color,
        )
        rule_cell = _style(f"{r.rule_id:<15}", _DIM, color=color)
        sev_raw = f"{r.severity:<9}"
        sev_cell = (
            _style(sev_raw, _RED if r.severity in {"critical", "high"} else _DIM, color=color)
            if r.status in {"fail", "error"}
            else _style(sev_raw, _DIM, color=color)
        )
        msg = _clean(r.message, redactor).replace("\n", " ")
        lines.append(f"{status_cell} {rule_cell} {r.name:<24} {sev_cell} {msg}")

    lines.append(_style(divider, _DIM, color=color))
    summary = render_summary_line(report)
    s = report.summary
    if color:
        summary_color = _RED if (s["failed"] > 0 or s["errors"] > 0) else _GREEN
        lines.append(_style(summary, f"{_BOLD}{summary_color}", color=color))
    else:
        lines.append(summary)
    return "\n".join(lines)


def render_summary_line(report: RunReport) -> str:
    s = report.summary
    return (
        f"Summary: {s['passed']}/{s['total']} passed, "
        f"{s['failed']} failed, {s['skipped']} skipped, {s['errors']} errors "
        f"({report.duration_ms:.0f}ms)"
    )
