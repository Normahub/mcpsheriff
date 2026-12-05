"""Streamable HTTP security rules (MCP-HTTP-001..005)."""

from __future__ import annotations

import ipaddress
import json
import string
from collections.abc import Mapping
from urllib.parse import urlsplit

from mcpsheriff.models import RULE_BY_NAME, CheckResult, RunContext
from mcpsheriff.transport.base import ProtocolError

_PRINTABLE_ASCII_NO_WS = frozenset(ch for ch in string.printable if not ch.isspace())


def _merge_headers(base: Mapping[str, str], overrides: Mapping[str, str]) -> dict[str, str]:
    merged: dict[str, str] = {}
    canonical_keys: dict[str, str] = {}
    for k, v in base.items():
        lk = k.lower()
        canonical_keys[lk] = k
        merged[k] = v
    for k, v in overrides.items():
        lk = k.lower()
        existing_key = canonical_keys.get(lk)
        if existing_key and existing_key != k:
            merged.pop(existing_key, None)
        canonical_keys[lk] = k
        merged[k] = v
    return merged


def _res(
    name: str,
    status: str,
    message: str,
    *,
    severity: str | None = None,
    details: dict[str, object] | None = None,
) -> CheckResult:
    spec = RULE_BY_NAME[name]
    return CheckResult(
        name=name,
        rule_id=spec.rule_id,
        status=status,  # type: ignore[arg-type]
        severity=severity or spec.default_severity,  # type: ignore[arg-type]
        message=message,
        details=details or {},
    )


async def check_http_origin(ctx: RunContext) -> CheckResult:
    if ctx.session.transport_kind != "http":
        return _res("http.origin", "skip", "HTTP Origin check applies only to HTTP transport.")

    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 9901,
            "method": "initialize",
            "params": {
                "protocolVersion": ctx.requested_protocol_version,
                "capabilities": {},
                "clientInfo": {"name": "mcpsheriff-origin-probe", "version": "1.0.0"},
            },
        }
    ).encode("utf-8")

    headers = _merge_headers(
        ctx.extra_headers,
        {
            "Origin": "https://evil.mcpsheriff.invalid",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    try:
        resp = await ctx.session.raw_probe("POST", headers=headers, body=body, timeout=ctx.timeout)
    except ProtocolError as exc:
        return _res(
            "http.origin",
            "fail",
            ctx.redactor.safe_terminal_text(f"Untrusted Origin probe failed: {exc}"),
        )

    acao = resp.headers.get("access-control-allow-origin", "").strip()
    if acao == "*" or "evil.mcpsheriff.invalid" in acao:
        return _res(
            "http.origin",
            "fail",
            f"CORS vulnerability: Access-Control-Allow-Origin={acao!r} "
            "permits arbitrary browser origins.",
            severity="critical",
        )

    if resp.status_code in (200, 202, 204):
        return _res(
            "http.origin",
            "fail",
            f"Server accepted untrusted Origin header with HTTP {resp.status_code} "
            "(expected 403 Forbidden).",
            severity="high",
        )

    return _res(
        "http.origin",
        "pass",
        f"Untrusted Origin rejected safely with HTTP {resp.status_code}.",
    )


async def check_http_protocol_version(ctx: RunContext) -> CheckResult:
    if ctx.session.transport_kind != "http":
        return _res(
            "http.protocol_version",
            "skip",
            "HTTP protocol version check applies only to HTTP transport.",
        )

    overrides: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "1999-01-01",
    }
    if ctx.session.session_id:
        overrides["Mcp-Session-Id"] = ctx.session.session_id
    hdrs = _merge_headers(ctx.extra_headers, overrides)

    body = json.dumps({"jsonrpc": "2.0", "id": 9902, "method": "ping"}).encode("utf-8")
    try:
        resp = await ctx.session.raw_probe("POST", headers=hdrs, body=body, timeout=ctx.timeout)
    except ProtocolError as exc:
        return _res(
            "http.protocol_version",
            "fail",
            ctx.redactor.safe_terminal_text(f"MCP-Protocol-Version probe failed: {exc}"),
        )

    if resp.status_code in (400, 403):
        return _res(
            "http.protocol_version",
            "pass",
            f"Unsupported MCP-Protocol-Version '1999-01-01' rejected with HTTP {resp.status_code}.",
        )

    return _res(
        "http.protocol_version",
        "fail",
        f"Server accepted bogus MCP-Protocol-Version '1999-01-01' "
        f"with HTTP {resp.status_code} (expected 400).",
    )


async def check_http_notifications(ctx: RunContext) -> CheckResult:
    if ctx.session.transport_kind != "http":
        return _res(
            "http.notifications",
            "skip",
            "HTTP notification status check applies only to HTTP transport.",
        )

    status = ctx.init_notification_status
    if status == 202:
        return _res(
            "http.notifications",
            "pass",
            "notifications/initialized returned HTTP 202 Accepted.",
        )

    return _res(
        "http.notifications",
        "fail",
        f"notifications/initialized returned HTTP {status} "
        "(MCP Streamable HTTP requires 202 Accepted).",
    )


async def check_http_session(ctx: RunContext) -> CheckResult:
    if ctx.session.transport_kind != "http":
        return _res("http.session", "skip", "HTTP session check applies only to HTTP transport.")

    sid = ctx.session.session_id
    if not sid:
        return _res(
            "http.session",
            "pass",
            "Server runs in stateless HTTP mode (no Mcp-Session-Id issued).",
        )

    if len(sid) < 16 or any(ch not in _PRINTABLE_ASCII_NO_WS for ch in sid):
        return _res(
            "http.session",
            "fail",
            f"Weak or invalid Mcp-Session-Id format (length={len(sid)}).",
        )

    overrides: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Mcp-Session-Id": "mcpsheriff-bogus-session-00000000",
    }
    if ctx.protocol_version:
        overrides["MCP-Protocol-Version"] = ctx.protocol_version
    hdrs = _merge_headers(ctx.extra_headers, overrides)

    body = json.dumps({"jsonrpc": "2.0", "id": 9903, "method": "ping"}).encode("utf-8")
    try:
        resp = await ctx.session.raw_probe("POST", headers=hdrs, body=body, timeout=ctx.timeout)
    except ProtocolError as exc:
        return _res("http.session", "fail", f"Session probe failed: {exc}")

    if resp.status_code in (400, 404):
        return _res(
            "http.session",
            "pass",
            f"Valid Mcp-Session-Id format and unknown session rejected "
            f"with HTTP {resp.status_code}.",
        )

    return _res(
        "http.session",
        "fail",
        f"Unknown Mcp-Session-Id returned HTTP {resp.status_code} (expected 404 Not Found).",
    )


def _is_loopback_host(host: str) -> bool:
    clean = host.strip("[]").rstrip(".").lower()
    if clean == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(clean)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped.is_loopback
        return ip.is_loopback
    except ValueError:
        return False


async def check_http_tls(ctx: RunContext) -> CheckResult:
    if ctx.session.transport_kind != "http":
        return _res("http.tls", "skip", "TLS check applies only to HTTP transport.")

    parsed = urlsplit(ctx.session.target_label)
    host = (parsed.hostname or "").strip("[]").lower()
    if parsed.scheme == "https":
        return _res("http.tls", "pass", "HTTP endpoint uses HTTPS.")
    if _is_loopback_host(host):
        return _res("http.tls", "pass", f"Local loopback HTTP endpoint ({host}) permitted.")

    return _res(
        "http.tls",
        "fail",
        f"Remote MCP endpoint {ctx.session.target_label!r} uses cleartext http:// instead of https://.",
        severity="high",
    )
