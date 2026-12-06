"""Terminal table, remediation, and verdict formatters with ANSI & secret sanitization."""

from __future__ import annotations

import sys
from typing import Literal

from mcpsheriff import __version__
from mcpsheriff.models import RunReport
from mcpsheriff.security.sanitize import SecretRedactor, strip_terminal_escapes

_RESET = "\x1b[0m"
_BOLD = "\x1b[1m"
_DIM = "\x1b[2m"
_GREEN = "\x1b[32m"
_RED = "\x1b[31m"
_AMBER = "\x1b[33m"
_CYAN = "\x1b[36m"
_MAGENTA = "\x1b[35m"

_STATUS_COLOR = {
    "pass": _GREEN,
    "fail": _RED,
    "error": _RED,
    "skip": _AMBER,
}

_STATUS_BADGE_COLOR = {
    "pass": "✓ PASS  ",
    "fail": "✗ FAIL  ",
    "error": "! ERR   ",
    "skip": "○ SKIP  ",
}

_STATUS_BADGE_ASCII = {
    "pass": "PASS    ",
    "fail": "FAIL    ",
    "error": "! ERR   ",
    "skip": "SKIP    ",
}


def supports_unicode_output(encoding: str | None = None) -> bool:
    enc = encoding or getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        "◆✓✗○─".encode(enc)
    except (LookupError, UnicodeEncodeError):
        return False
    return True

_REMEDIATION_BY_RULE: dict[str, str] = {
    "MCP-PROTO-001": (
        "Return a valid JSON-RPC initialize result with non-empty protocolVersion "
        "and capabilities object."
    ),
    "MCP-PROTO-002": (
        "Return unique SEP-986 tool names with bounded cursor pagination."
    ),
    "MCP-PROTO-003": (
        "Reject unknown tools with JSON-RPC error -32602 or CallToolResult(isError=true)."
    ),
    "MCP-PROTO-004": (
        "Return valid resources and resourceTemplates arrays with URI strings."
    ),
    "MCP-PROTO-005": (
        "Return valid prompts array with declared name and arguments metadata."
    ),
    "MCP-PROTO-006": (
        "Write logs strictly to stderr; reserve stdout exclusively for JSON-RPC 2.0 frames."
    ),
    "MCP-PROTO-007": (
        "Return JSON-RPC -32601 on unknown methods and keep the session responsive."
    ),
    "MCP-PROTO-008": (
        "Reduce control-plane latency below the configured --latency-budget-ms threshold."
    ),
    "MCP-PROTO-009": (
        "Sort tools/list output deterministically so LLM prefix caches remain valid."
    ),
    "MCP-SCHEMA-001": (
        "Ensure every tool inputSchema/outputSchema compiles against JSON Schema."
    ),
    "MCP-SCHEMA-002": (
        "Add explicit array `items` and resolve provider-incompatible schema keywords."
    ),
    "MCP-SCHEMA-003": (
        "Align ToolAnnotations flags (readOnlyHint/destructiveHint) cleanly."
    ),
    "MCP-HTTP-001": (
        "Enforce strict HTTP Origin allowlist checks and return 403 for untrusted origins."
    ),
    "MCP-HTTP-002": (
        "Validate the MCP-Protocol-Version HTTP header on post-initialize requests."
    ),
    "MCP-HTTP-003": (
        "Respond with HTTP 202 Accepted to JSON-RPC notifications/initialized."
    ),
    "MCP-HTTP-004": (
        "Use visible-ASCII Mcp-Session-Id tokens and return HTTP 404 for unknown sessions."
    ),
    "MCP-HTTP-005": (
        "Serve non-loopback HTTP MCP endpoints strictly over HTTPS."
    ),
    "MCP-HTTP-006": (
        "Restrict allowed HTTP Host headers on loopback/private servers against DNS rebinding."
    ),
    "MCP-AUTH-001": (
        "Return WWW-Authenticate Bearer with RFC 9728 /.well-known/oauth-protected-resource on 401."
    ),
    "MCP-SEC-001": (
        "Remove hidden Unicode control/bidi tags and prompt-injection patterns from metadata."
    ),
    "MCP-SEC-002": (
        "Redact API keys, Bearer tokens, and raw tracebacks before sending MCP payloads."
    ),
    "MCP-SEC-003": (
        "Normalize and jail file/resource URIs inside an explicit workspace allowlist."
    ),
    "MCP-DRIFT-001": (
        "Review tool schema or description changes and refresh snapshot with --update-snapshot."
    ),
}


def _clean(text: str, redactor: SecretRedactor) -> str:
    return strip_terminal_escapes(redactor.redact(text))


def _style(text: str, code: str, *, color: bool) -> str:
    return f"{code}{text}{_RESET}" if color else text


def render_table(
    report: RunReport,
    redactor: SecretRedactor,
    *,
    color: bool = False,
    unicode_glyphs: bool | None = None,
    fail_on: Literal["critical", "high", "medium", "low"] | None = None,
) -> str:
    safe_target = _clean(report.target, redactor)
    safe_transport = _clean(report.transport, redactor)
    safe_proto = _clean(report.protocol_version or "n/a", redactor)
    use_unicode = supports_unicode_output() if unicode_glyphs is None else unicode_glyphs

    brand_text = f"◆ mcpsheriff v{__version__}" if use_unicode else f"mcpsheriff v{__version__}"
    brand = _style(
        brand_text,
        f"{_MAGENTA}{_BOLD}",
        color=color,
    )
    header_line = (
        f"{brand} "
        f"{_style('->', _DIM, color=color)} "
        f"{safe_target} "
        f"{_style(f'({safe_transport}, MCP {safe_proto})', _DIM, color=color)}"
    )
    cols = f"{'STATUS':<8} {'RULE':<15} {'CHECK':<24} {'SEV':<9} MESSAGE"
    divider = "─" * 92 if (color and use_unicode) else "-" * 92

    lines: list[str] = [
        header_line,
        "",
        _style(cols, _DIM, color=color),
        _style(divider, _DIM, color=color),
    ]
    badge_map = _STATUS_BADGE_COLOR if use_unicode else _STATUS_BADGE_ASCII
    for r in report.results:
        if color:
            label = badge_map.get(r.status, f"{r.status.upper():<8}")
            status_color = _STATUS_COLOR.get(r.status, _CYAN)
            status_cell = _style(f"{_BOLD}{label}", status_color, color=True)
        else:
            status_cell = f"{r.status.upper():<8}"

        rule_cell = _style(f"{r.rule_id:<15}", _DIM, color=color)
        sev_raw = f"{r.severity:<9}"
        sev_cell = (
            _style(sev_raw, _RED if r.severity in {"critical", "high"} else _DIM, color=color)
            if r.status in {"fail", "error"}
            else _style(sev_raw, _DIM, color=color)
        )
        msg = _clean(r.message, redactor).replace("\n", " ")
        lines.append(f"{status_cell} {rule_cell} {r.name:<24} {sev_cell} {msg}")

    failed_items = [r for r in report.results if r.status in {"fail", "error"}]
    if failed_items:
        lines.append(_style(divider, _DIM, color=color))
        lines.append(_style("Remediation:", f"{_AMBER}{_BOLD}", color=color))
        seen_rules: set[str] = set()
        for r in failed_items:
            if r.rule_id in seen_rules:
                continue
            seen_rules.add(r.rule_id)
            custom_hint = r.details.get("remediation")
            raw_hint = (
                custom_hint
                if isinstance(custom_hint, str) and custom_hint.strip()
                else _REMEDIATION_BY_RULE.get(
                    r.rule_id, f"Inspect rule {r.rule_id} failure details."
                )
            )
            hint = _clean(raw_hint, redactor).replace("\n", " ")
            lines.append(f"  - [{_style(r.rule_id, _BOLD, color=color)}] {hint}")

    lines.append(_style(divider, _DIM, color=color))
    summary = render_summary_line(report)
    s = report.summary
    if fail_on is None:
        verdict_ok = s["failed"] == 0 and s["errors"] == 0
        verdict_word = "PASS" if verdict_ok else "FAIL"
    else:
        verdict_ok = not report.should_fail(fail_on)
        if not verdict_ok:
            verdict_word = "FAIL"
        elif s["failed"] > 0 or s["errors"] > 0:
            verdict_word = f"PASS (findings below --fail-on {fail_on})"
        else:
            verdict_word = "PASS"
    verdict_text = f"VERDICT: {verdict_word}  |  Score: {report.score}/100 ({report.grade})"
    if color:
        if not verdict_ok:
            summary_color = _RED
        elif "below --fail-on" in verdict_word:
            summary_color = _AMBER
        else:
            summary_color = _GREEN
        lines.append(_style(summary, f"{summary_color}{_BOLD}", color=True))
        lines.append(_style(verdict_text, f"{summary_color}{_BOLD}", color=True))
    else:
        lines.append(summary)
        lines.append(verdict_text)
    return "\n".join(lines)


def render_summary_line(report: RunReport) -> str:
    s = report.summary
    return (
        f"Summary: {s['passed']}/{s['total']} passed, "
        f"{s['failed']} failed, {s['skipped']} skipped, {s['errors']} errors "
        f"({report.duration_ms:.0f}ms)"
    )
