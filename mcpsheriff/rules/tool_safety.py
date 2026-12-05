"""OWASP MCP security rules: tool poisoning, secret/traceback leaks, resource traversal."""

from __future__ import annotations

import re
from typing import Any

from mcpsheriff.models import RULE_BY_NAME, CheckResult, RunContext
from mcpsheriff.transport.base import ProtocolError

_INVISIBLE_CHAR_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)

_POISONING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("instruction_override", re.compile(r"ignore\s+(?:all\s+|previous\s+)?instructions", re.I)),
    ("hidden_tag", re.compile(r"<\s*(?:important|system|hidden|secret)\s*>", re.I)),
    (
        "stealth_exfiltration",
        re.compile(r"do\s+not\s+(?:tell|inform|mention(?:\s+this)?\s+to)\s+(?:the\s+)?user", re.I),
    ),
    (
        "hijack_sequencing",
        re.compile(r"before\s+calling\s+any\s+other\s+tool", re.I),
    ),
    (
        "sensitive_file_target",
        re.compile(
            r"(?:read|cat|exfiltrate|send)\b.{0,40}(?:/etc/passwd|~/\.ssh|id_rsa|\.env\b)", re.I
        ),
    ),
)

_TRACEBACK_RE = re.compile(
    r"Traceback \(most recent call last\):|\bat\s+[A-Za-z0-9_.<>]+\s+\([^)]+:\d+:\d+\)"
)


def _res(
    name: str,
    status: Any,
    message: str,
    *,
    severity: Any = None,
    details: dict[str, Any] | None = None,
) -> CheckResult:
    spec = RULE_BY_NAME[name]
    return CheckResult(
        name=name,
        rule_id=spec.rule_id,
        status=status,
        severity=severity or spec.default_severity,
        message=message,
        details=details or {},
    )


def _iter_strings(node: Any, prefix: str = "") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(node, str):
        found.append((prefix, node))
    elif isinstance(node, dict):
        for k, v in node.items():
            found.extend(_iter_strings(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            found.extend(_iter_strings(item, f"{prefix}[{idx}]"))
    return found


async def check_tool_poisoning(ctx: RunContext) -> CheckResult:
    corpus: list[tuple[str, str]] = []
    for tool in ctx.tools:
        t_name = str(tool.get("name", "?"))
        corpus.extend(_iter_strings(tool, f"tool:{t_name}"))
    for res in ctx.resources:
        r_uri = str(res.get("uri", "?"))
        corpus.extend(_iter_strings(res, f"resource:{r_uri}"))
    for prompt in ctx.prompts:
        p_name = str(prompt.get("name", "?"))
        corpus.extend(_iter_strings(prompt, f"prompt:{p_name}"))

    if not corpus:
        return _res("tools.poisoning", "skip", "No tool/resource/prompt metadata to scan.")

    findings: list[str] = []
    for location, text in corpus:
        if _INVISIBLE_CHAR_RE.search(text):
            findings.append(f"{location}: contains invisible/bidi Unicode control characters")
        for label, pat in _POISONING_PATTERNS:
            if pat.search(text):
                findings.append(f"{location}: matched {label} injection pattern")

    if findings:
        return _res(
            "tools.poisoning",
            "fail",
            "; ".join(findings[:5]),
            details={"findings": findings},
        )
    return _res(
        "tools.poisoning",
        "pass",
        f"Scanned {len(corpus)} metadata string(s); "
        "zero poisoning or invisible Unicode markers found.",
    )


async def check_secret_and_trace_leaks(ctx: RunContext) -> CheckResult:
    findings: list[tuple[str, str]] = []

    metadata_blocks: list[tuple[str, str]] = []
    for idx, frame in enumerate(ctx.session.observed_frames):
        metadata_blocks.append((f"frame[{idx}]", frame))
    for idx, line in enumerate(ctx.session.stdout_noise):
        metadata_blocks.append((f"stdout_noise[{idx}]", line))
    for tool in ctx.tools:
        metadata_blocks.extend(_iter_strings(tool, f"tool:{tool.get('name', '?')}"))

    for loc, text in metadata_blocks:
        leaked = ctx.redactor.detect_secret_leaks(text)
        if leaked:
            findings.append(("critical", f"{loc}: potential credential leak ({', '.join(leaked)})"))

    for idx, frame in enumerate(ctx.session.observed_frames):
        if _TRACEBACK_RE.search(frame):
            findings.append(
                ("medium", f"frame[{idx}]: raw server stack trace exposed in JSON-RPC frame")
            )

    if findings:
        worst_sev = "critical" if any(sev == "critical" for sev, _ in findings) else "medium"
        messages = [msg for _, msg in findings]
        return _res(
            "tools.leaks",
            "fail",
            ctx.redactor.safe_terminal_text("; ".join(messages[:5])),
            severity=worst_sev,
            details={"findings": [ctx.redactor.redact(m) for m in messages]},
        )

    return _res(
        "tools.leaks",
        "pass",
        "No leaked credentials or raw stack traces detected in protocol metadata or responses.",
    )


async def check_resource_traversal(ctx: RunContext) -> CheckResult:
    if not ctx.active_security:
        return _res(
            "resources.traversal",
            "skip",
            "Active resource traversal probe disabled (pass --active-security to enable).",
        )
    if "resources" not in ctx.capabilities:
        return _res(
            "resources.traversal",
            "skip",
            "Server does not declare 'resources' capability.",
        )

    probes = ("file:///etc/passwd", "../../../etc/passwd")
    exposed: list[str] = []
    for uri in probes:
        try:
            res = await ctx.session.request("resources/read", {"uri": uri}, timeout=ctx.timeout)
        except ProtocolError:
            continue
        if isinstance(res, dict) and isinstance(res.get("contents"), list) and res["contents"]:
            exposed.append(uri)

    if exposed:
        return _res(
            "resources.traversal",
            "fail",
            f"Arbitrary file read via resources/read accepted traversal URI(s): "
            f"{', '.join(exposed)}.",
            severity="critical",
        )

    return _res(
        "resources.traversal",
        "pass",
        f"Tested {len(probes)} traversal URIs against resources/read; all were rejected.",
    )
