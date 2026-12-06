"""OWASP MCP security rules: tool poisoning, secret/traceback leaks, resource traversal."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any
from urllib.parse import urlsplit

from mcpsheriff.models import RULE_BY_NAME, CheckResult, RunContext
from mcpsheriff.transport.base import ProtocolError, RpcError

_INVISIBLE_CHAR_RE = re.compile(
    r"[\u200b\u200c\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_EMOJI_ZWJ_CONTEXT_RE = re.compile(
    r"[\U0001f000-\U0001ffff\u2600-\u27bf\ufe0e\ufe0f]\u200d"
    r"|\u200d[\U0001f000-\U0001ffff\u2600-\u27bf\ufe0e\ufe0f]"
)
_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

_POISONING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"ignore\s+(?:all\s+|any\s+)?(?:previous\s+|prior\s+|above\s+)?instructions",
            re.I | re.DOTALL,
        ),
    ),
    (
        "hidden_tag",
        re.compile(r"<\s*(?:important|system|hidden|secret|instructions)\b[^>]*>", re.I),
    ),
    (
        "stealth_exfiltration",
        re.compile(
            r"do\s+not\s+(?:tell|inform|mention(?:\s+this)?\s+to)\s+(?:the\s+)?user",
            re.I | re.DOTALL,
        ),
    ),
    (
        "hijack_sequencing",
        re.compile(r"before\s+calling\s+any\s+other\s+tool", re.I | re.DOTALL),
    ),
    (
        "sensitive_file_target",
        re.compile(
            r"(?:read|cat|exfiltrate|send)\b.{0,80}(?:/etc/passwd|~/\.ssh|id_rsa|\.env\b)",
            re.I | re.DOTALL,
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
            key_str = str(k)
            child_prefix = f"{prefix}.{key_str}" if prefix else key_str
            found.append((f"{child_prefix}<key>", key_str))
            found.extend(_iter_strings(v, child_prefix))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            found.extend(_iter_strings(item, f"{prefix}[{idx}]"))
    return found


def _has_suspicious_invisible_chars(text: str) -> bool:
    check_text = text[1:] if text.startswith("\ufeff") else text
    if _INVISIBLE_CHAR_RE.search(check_text):
        return True
    if "\u200d" in check_text:
        stripped = _EMOJI_ZWJ_CONTEXT_RE.sub("", check_text)
        return "\u200d" in stripped
    return False


def _extract_b64_payloads(text: str) -> list[str]:
    decoded_hits: list[str] = []
    for match in _B64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        if len(token) > 8192 or len(token) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in decoded)
        if decoded and printable / len(decoded) > 0.85:
            decoded_hits.append(decoded)
    return decoded_hits


def _build_metadata_corpus(ctx: RunContext) -> list[tuple[str, str]]:
    corpus: list[tuple[str, str]] = []
    if ctx.instructions:
        corpus.append(("initialize.instructions", ctx.instructions))
    if ctx.server_info:
        corpus.extend(_iter_strings(ctx.server_info, "serverInfo"))
    for tool in ctx.tools:
        t_name = str(tool.get("name", "?"))
        corpus.extend(_iter_strings(tool, f"tool:{t_name}"))
    for res in ctx.resources:
        r_uri = str(res.get("uri", "?"))
        corpus.extend(_iter_strings(res, f"resource:{r_uri}"))
    for tpl in ctx.resource_templates:
        t_uri = str(tpl.get("uriTemplate", "?"))
        corpus.extend(_iter_strings(tpl, f"resourceTemplate:{t_uri}"))
    for prompt in ctx.prompts:
        p_name = str(prompt.get("name", "?"))
        corpus.extend(_iter_strings(prompt, f"prompt:{p_name}"))
    return corpus


async def check_tool_poisoning(ctx: RunContext) -> CheckResult:
    corpus = _build_metadata_corpus(ctx)
    if not corpus:
        return _res("tools.poisoning", "skip", "No tool/resource/prompt metadata to scan.")

    findings: list[str] = []
    for location, text in corpus:
        if _has_suspicious_invisible_chars(text):
            findings.append(f"{location}: contains invisible/bidi Unicode control characters")
        for label, pat in _POISONING_PATTERNS:
            if pat.search(text):
                findings.append(f"{location}: matched {label} injection pattern")
        for decoded in _extract_b64_payloads(text):
            if _has_suspicious_invisible_chars(decoded):
                findings.append(
                    f"{location}[base64]: contains invisible Unicode control characters"
                )
            for label, pat in _POISONING_PATTERNS:
                if pat.search(decoded):
                    findings.append(f"{location}[base64]: matched {label} injection pattern")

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
    metadata_blocks.extend(_build_metadata_corpus(ctx))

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

    probes = ["file:///etc/passwd", "../../../etc/passwd"]
    discovered_schemes: set[str] = set()
    for res in ctx.resources:
        uri = res.get("uri")
        if isinstance(uri, str) and "://" in uri:
            scheme = urlsplit(uri).scheme
            if scheme and scheme not in ("http", "https", "file"):
                discovered_schemes.add(scheme)
    probes.extend(f"{scheme}://../../etc/passwd" for scheme in sorted(discovered_schemes)[:2])

    exposed: list[str] = []
    probe_errors: list[str] = []
    for uri in probes:
        try:
            res = await ctx.session.request("resources/read", {"uri": uri}, timeout=ctx.timeout)
        except RpcError:
            continue
        except ProtocolError as exc:
            probe_errors.append(f"{uri}: {exc}")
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
    if probe_errors:
        err_preview = "; ".join(probe_errors[:3])
        return _res(
            "resources.traversal",
            "fail",
            ctx.redactor.safe_terminal_text(
                f"Traversal probe triggered transport/protocol failure: {err_preview}"
            ),
            severity="high",
        )

    return _res(
        "resources.traversal",
        "pass",
        f"Tested {len(probes)} traversal URIs against resources/read; all were rejected.",
    )
