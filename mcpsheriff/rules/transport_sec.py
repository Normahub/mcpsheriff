"""Streamable HTTP security and OAuth RFC 9728 rules (MCP-HTTP-001..006, MCP-AUTH-001)."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import string
from collections.abc import Mapping
from urllib.parse import urlsplit

from mcpsheriff.models import RULE_BY_NAME, CheckResult, RunContext
from mcpsheriff.transport.base import ProtocolError
from mcpsheriff.transport.http import validate_http_url

_PRINTABLE_ASCII_NO_WS = frozenset(ch for ch in string.printable if not ch.isspace())
_RESOURCE_METADATA_RE = re.compile(r'resource_metadata="([^"]+)"', re.IGNORECASE)
_BEARER_SCHEME_RE = re.compile(r"(?:^|[,\s])bearer(?:\s|$|=|,)", re.IGNORECASE)
_AUTH_HEADER_KEYS = frozenset({"authorization", "cookie", "x-api-key", "api-key"})
_NAT64_WELL_KNOWN_NET = ipaddress.IPv6Network("64:ff9b::/96")
_NON_PUBLIC_V4_EXTRA = (
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("169.254.0.0/16"),
)
_ALIBABA_IMDS = ipaddress.IPv4Address("100.100.100.200")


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


def _unwrap_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip in _NAT64_WELL_KNOWN_NET:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def _is_non_global_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    unwrapped = _unwrap_ip(ip)
    if isinstance(unwrapped, ipaddress.IPv4Address):
        if unwrapped == _ALIBABA_IMDS or any(unwrapped in net for net in _NON_PUBLIC_V4_EXTRA):
            return True
    return not unwrapped.is_global


def is_loopback_host(host: str) -> bool:
    clean = host.strip("[]").rstrip(".").lower()
    if clean == "localhost":
        return True
    try:
        ip = _unwrap_ip(ipaddress.ip_address(clean))
        return ip.is_loopback
    except ValueError:
        return False


def is_local_or_private_host(host: str) -> bool:
    clean = host.strip("[]").rstrip(".").lower()
    if not clean:
        return False
    if is_loopback_host(clean) or clean.endswith((".local", ".localhost", ".internal")):
        return True
    try:
        ip = ipaddress.ip_address(clean)
        return _is_non_global_ip(ip)
    except ValueError:
        return False


def _is_cloud_metadata_host(host: str) -> bool:
    clean = host.strip("[]").rstrip(".").lower()
    if clean in {"metadata", "metadata.google.internal", "metadata.azure.internal"}:
        return True
    try:
        ip = _unwrap_ip(ipaddress.ip_address(clean))
        return (
            ip.is_link_local
            or str(ip) == "fd00:ec2::254"
            or (isinstance(ip, ipaddress.IPv4Address) and ip == _ALIBABA_IMDS)
        )
    except ValueError:
        return False


def _resolves_to_non_public_ip(
    host: str,
    *,
    link_local_only: bool = False,
    fail_closed_on_dns_error: bool = True,
) -> bool:
    clean = host.strip("[]").rstrip(".").lower()
    if not clean:
        return True
    try:
        infos = socket.getaddrinfo(clean, None)
    except (socket.gaierror, OSError):
        return fail_closed_on_dns_error
    for info in infos:
        addr = str(info[4][0]).split("%", 1)[0]
        try:
            ip = _unwrap_ip(ipaddress.ip_address(addr))
        except ValueError:
            continue
        if link_local_only:
            if (
                ip.is_link_local
                or str(ip) == "fd00:ec2::254"
                or (isinstance(ip, ipaddress.IPv4Address) and ip == _ALIBABA_IMDS)
            ):
                return True
        elif _is_non_global_ip(ip):
            return True
    return False


def _has_auth_context(ctx: RunContext) -> bool:
    if ctx.auth_required:
        return True
    return any(k.lower() in _AUTH_HEADER_KEYS for k in ctx.extra_headers)


async def check_http_origin(ctx: RunContext) -> CheckResult:
    if ctx.session.transport_kind != "http":
        return _res("http.origin", "skip", "HTTP Origin check applies only to HTTP transport.")

    parsed = urlsplit(ctx.session.target_label)
    host = (parsed.hostname or "").strip("[]").lower()
    is_local = is_local_or_private_host(host)
    has_auth = _has_auth_context(ctx)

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
            "error",
            ctx.redactor.safe_terminal_text(f"Untrusted Origin probe failed: {exc}"),
        )

    acao = resp.headers.get("access-control-allow-origin", "").strip()
    acac = resp.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
    reflected_evil = "evil.mcpsheriff.invalid" in acao
    wildcard_acao = acao == "*"
    wildcard_or_reflected = wildcard_acao or reflected_evil
    accepted_status = resp.status_code in (200, 202, 204)

    if (acac and reflected_evil) or (
        is_local and (wildcard_or_reflected or accepted_status)
    ):
        context_note = (
            "local/private server (DNS-rebinding exposure)"
            if is_local
            else "Access-Control-Allow-Credentials: true with reflected Origin"
        )
        return _res(
            "http.origin",
            "fail",
            f"CORS/Origin vulnerability on {context_note}: status={resp.status_code}, "
            f"Access-Control-Allow-Origin={acao or 'none'!r}.",
            severity="critical",
        )

    if acac and wildcard_acao:
        return _res(
            "http.origin",
            "fail",
            f"Broken CORS misconfiguration (Access-Control-Allow-Origin: '*' with "
            f"Access-Control-Allow-Credentials: true; browsers block credentialed "
            f"wildcards per the Fetch spec, HTTP {resp.status_code}).",
            severity="medium",
        )

    if has_auth and accepted_status and wildcard_or_reflected:
        return _res(
            "http.origin",
            "fail",
            f"Authenticated MCP server permits arbitrary Origin "
            f"(Access-Control-Allow-Origin={acao!r}).",
            severity="critical",
        )

    if has_auth and accepted_status:
        return _res(
            "http.origin",
            "fail",
            f"Authenticated MCP server accepted untrusted Origin header with HTTP "
            f"{resp.status_code} (expected 403 Forbidden).",
            severity="high",
        )

    if reflected_evil and accepted_status:
        return _res(
            "http.origin",
            "fail",
            f"Server dynamically reflected untrusted Origin header "
            f"(Access-Control-Allow-Origin={acao!r}).",
            severity="high",
        )

    if accepted_status:
        return _res(
            "http.origin",
            "fail",
            f"Public unauthenticated endpoint allows arbitrary Origin / wildcard CORS "
            f"(HTTP {resp.status_code}, ACAO={acao or 'none'!r}, no credentials); "
            "acceptable only if intentionally public and stateless.",
            severity="low",
            details={"public_unauthenticated_cors": True},
        )

    return _res(
        "http.origin",
        "pass",
        f"Untrusted Origin did not gain access (rejected with HTTP {resp.status_code}).",
    )


async def check_http_host_header(ctx: RunContext) -> CheckResult:
    if ctx.session.transport_kind != "http":
        return _res(
            "http.host_header",
            "skip",
            "Host header DNS-rebinding check applies only to HTTP transport.",
        )

    host = (urlsplit(ctx.session.target_label).hostname or "").strip("[]").lower()
    if not is_local_or_private_host(host):
        return _res(
            "http.host_header",
            "skip",
            "Host header DNS-rebinding probe applies to loopback/private HTTP servers.",
        )

    body = json.dumps({"jsonrpc": "2.0", "id": 9904, "method": "ping"}).encode("utf-8")
    overrides: dict[str, str] = {
        "Host": "evil.mcpsheriff.invalid",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if ctx.session.session_id:
        overrides["Mcp-Session-Id"] = ctx.session.session_id
    if ctx.protocol_version:
        overrides["MCP-Protocol-Version"] = ctx.protocol_version
    hdrs = _merge_headers(ctx.extra_headers, overrides)

    try:
        resp = await ctx.session.raw_probe("POST", headers=hdrs, body=body, timeout=ctx.timeout)
    except ProtocolError:
        return _res(
            "http.host_header",
            "pass",
            "Spoofed Host header connection was rejected at the transport layer.",
        )

    if resp.status_code in (200, 202, 204):
        return _res(
            "http.host_header",
            "fail",
            f"Loopback/private server accepted spoofed Host header with HTTP {resp.status_code}; "
            "enforce Host allowlist to prevent DNS rebinding.",
            severity="high",
        )

    return _res(
        "http.host_header",
        "pass",
        f"Spoofed Host header rejected safely with HTTP {resp.status_code}.",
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
        return _res(
            "http.session",
            "fail",
            ctx.redactor.safe_terminal_text(f"Session probe failed: {exc}"),
        )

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


async def check_http_tls(ctx: RunContext) -> CheckResult:
    if ctx.session.transport_kind != "http":
        return _res("http.tls", "skip", "TLS check applies only to HTTP transport.")

    parsed = urlsplit(ctx.session.target_label)
    host = (parsed.hostname or "").strip("[]").lower()
    if parsed.scheme == "https":
        return _res("http.tls", "pass", "HTTP endpoint uses HTTPS.")
    if is_loopback_host(host):
        return _res("http.tls", "pass", f"Local loopback HTTP endpoint ({host}) permitted.")

    return _res(
        "http.tls",
        "fail",
        f"Remote MCP endpoint {ctx.redactor.safe_terminal_text(ctx.session.target_label)!r} "
        "uses cleartext http:// instead of https://.",
        severity="high",
    )


async def check_http_oauth_metadata(ctx: RunContext) -> CheckResult:
    if ctx.session.transport_kind != "http":
        return _res(
            "http.oauth_metadata",
            "skip",
            "OAuth 2.1 RFC 9728 check applies only to HTTP transport.",
        )

    if not ctx.auth_required:
        return _res(
            "http.oauth_metadata",
            "skip",
            "Endpoint did not return HTTP 401; OAuth 2.1 RFC 9728 check not triggered.",
        )

    www_auth = ctx.auth_headers.get("www-authenticate", "").strip()
    has_bearer = bool(www_auth and _BEARER_SCHEME_RE.search(www_auth))

    parsed_target = urlsplit(ctx.session.target_label)
    match = _RESOURCE_METADATA_RE.search(www_auth)
    explicit_meta_url = match.group(1).strip() if match else ""
    base_origin = f"{parsed_target.scheme}://{parsed_target.netloc}"
    root_meta_url = f"{base_origin}/.well-known/oauth-protected-resource"
    clean_path = parsed_target.path.rstrip("/")
    candidate_urls: list[str] = []
    if explicit_meta_url:
        candidate_urls.append(explicit_meta_url)
    if clean_path and clean_path != "/":
        path_meta_url = f"{base_origin}/.well-known/oauth-protected-resource{clean_path}"
        if path_meta_url not in candidate_urls:
            candidate_urls.append(path_meta_url)
    if root_meta_url not in candidate_urls:
        candidate_urls.append(root_meta_url)

    meta_url = candidate_urls[0]
    meta_valid = False
    meta_error = ""
    auth_servers: list[str] = []

    target_host = (parsed_target.hostname or "").strip("[]").lower()
    target_is_local = is_local_or_private_host(target_host)
    fail_closed_dns = getattr(ctx.session, "_custom_transport", None) is None

    for cand_url in candidate_urls:
        try:
            clean_meta_url = validate_http_url(cand_url)
            meta_parts = urlsplit(clean_meta_url)
            meta_host = (meta_parts.hostname or "").strip("[]").lower()
            if _is_cloud_metadata_host(meta_host) or _resolves_to_non_public_ip(
                meta_host,
                link_local_only=True,
                fail_closed_on_dns_error=fail_closed_dns,
            ):
                meta_error = (
                    "Refusing link-local/cloud metadata RFC 9728 URL (SSRF guard): "
                    f"{clean_meta_url!r}"
                )
                continue
            if not target_is_local:
                if meta_parts.scheme != "https":
                    meta_error = (
                        f"RFC 9728 metadata URL must use https:// (got {clean_meta_url!r})"
                    )
                    continue
                if is_local_or_private_host(meta_host) or _resolves_to_non_public_ip(
                    meta_host,
                    fail_closed_on_dns_error=fail_closed_dns,
                ):
                    meta_error = (
                        f"Refusing non-public/private RFC 9728 metadata host (SSRF guard): "
                        f"{meta_host!r}"
                    )
                    continue
            else:
                if (
                    meta_parts.scheme,
                    meta_host,
                    meta_parts.port,
                ) != (
                    parsed_target.scheme,
                    target_host,
                    parsed_target.port,
                ):
                    meta_error = (
                        "Refusing cross-origin/cross-port RFC 9728 URL from local target "
                        f"(SSRF guard): {clean_meta_url!r}"
                    )
                    continue
                if meta_parts.scheme != "https" and not is_loopback_host(meta_host):
                    meta_error = (
                        f"RFC 9728 metadata URL must use https:// (got {clean_meta_url!r})"
                    )
                    continue
            resp = await ctx.session.raw_probe_url(
                "GET",
                clean_meta_url,
                headers={"Accept": "application/json"},
                timeout=ctx.timeout,
            )
            if resp.status_code != 200:
                meta_error = f"{clean_meta_url} returned HTTP {resp.status_code}"
                continue
            parsed_json = json.loads(resp.body.decode("utf-8", errors="replace"))
            if (
                isinstance(parsed_json, dict)
                and isinstance(parsed_json.get("resource"), str)
                and parsed_json["resource"].strip()
                and isinstance(parsed_json.get("authorization_servers"), list)
                and parsed_json["authorization_servers"]
                and all(
                    isinstance(s, str) and s.strip()
                    for s in parsed_json["authorization_servers"]
                )
            ):
                meta_valid = True
                meta_url = clean_meta_url
                auth_servers = [str(s) for s in parsed_json["authorization_servers"]]
                break
            meta_error = (
                f"{clean_meta_url} missing required RFC 9728 "
                "'resource' / 'authorization_servers' fields"
            )
        except (ValueError, ProtocolError, json.JSONDecodeError) as exc:
            meta_error = ctx.redactor.safe_terminal_text(str(exc))

    if has_bearer and meta_valid:
        return _res(
            "http.oauth_metadata",
            "pass",
            f"HTTP 401 advertises Bearer auth and valid RFC 9728 metadata at {meta_url}.",
            details={"metadata_url": meta_url, "authorization_servers": auth_servers},
        )

    if not has_bearer and not meta_valid:
        return _res(
            "http.oauth_metadata",
            "fail",
            f"HTTP 401 omitted WWW-Authenticate Bearer header and RFC 9728 metadata "
            f"({meta_error}).",
            severity="high",
            details={"www_authenticate": www_auth, "metadata_url": meta_url},
        )

    reason = (
        f"missing WWW-Authenticate Bearer challenge (metadata OK at {meta_url})"
        if not has_bearer
        else f"WWW-Authenticate Bearer present, but RFC 9728 discovery failed ({meta_error})"
    )
    return _res(
        "http.oauth_metadata",
        "fail",
        f"Incomplete OAuth 2.1 RFC 9728 discovery on HTTP 401: {reason}.",
        severity="medium",
        details={"www_authenticate": www_auth, "metadata_url": meta_url},
    )
