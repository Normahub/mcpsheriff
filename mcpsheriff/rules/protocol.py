"""Core MCP protocol conformance rules (MCP-PROTO-001..008)."""

from __future__ import annotations

import re
import time
from typing import Any

from mcpsheriff import __version__
from mcpsheriff.models import RULE_BY_NAME, CheckResult, RunContext
from mcpsheriff.transport.base import HttpAuthRequiredError, ProtocolError, RpcError

# MCP SEP-986 (2025-11-25): 1..128 characters from A-Z, a-z, 0-9, _, ., -, /
TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-/]{1,128}\Z")
MAX_PAGES = 20


def _result(
    name: str,
    status: Any,
    message: str,
    duration_ms: float = 0.0,
    details: dict[str, Any] | None = None,
    severity: Any = None,
) -> CheckResult:
    spec = RULE_BY_NAME[name]
    return CheckResult(
        name=name,
        rule_id=spec.rule_id,
        status=status,
        severity=severity or spec.default_severity,
        message=message,
        duration_ms=duration_ms,
        details=details or {},
    )


async def run_handshake(ctx: RunContext) -> CheckResult:
    t0 = time.perf_counter()
    try:
        resp = await ctx.session.request(
            "initialize",
            {
                "protocolVersion": ctx.requested_protocol_version,
                "capabilities": {},
                "clientInfo": {"name": "mcpsheriff", "version": __version__},
            },
            timeout=ctx.timeout,
        )
    except HttpAuthRequiredError as exc:
        elapsed = (time.perf_counter() - t0) * 1000
        ctx.auth_required = True
        ctx.auth_status_code = exc.status_code
        ctx.auth_headers = dict(exc.headers)
        return _result(
            "handshake",
            "fail",
            ctx.redactor.safe_terminal_text(
                f"initialize requires authentication (HTTP {exc.status_code}): {exc.snippet}"
            ),
            elapsed,
            details={"auth_required": True, "status_code": exc.status_code},
        )
    except ProtocolError as exc:
        elapsed = (time.perf_counter() - t0) * 1000
        return _result(
            "handshake",
            "fail",
            ctx.redactor.safe_terminal_text(f"initialize handshake failed: {exc}"),
            elapsed,
        )

    if not isinstance(resp, dict):
        elapsed = (time.perf_counter() - t0) * 1000
        return _result(
            "handshake",
            "fail",
            f"initialize result must be an object, got {type(resp).__name__}.",
            elapsed,
        )

    pv = resp.get("protocolVersion")
    if not isinstance(pv, str) or not pv.strip():
        elapsed = (time.perf_counter() - t0) * 1000
        return _result(
            "handshake",
            "fail",
            "initialize result missing non-empty string 'protocolVersion'.",
            elapsed,
        )

    if "capabilities" not in resp or not isinstance(resp["capabilities"], dict):
        elapsed = (time.perf_counter() - t0) * 1000
        cap_type = type(resp.get("capabilities")).__name__
        return _result(
            "handshake",
            "fail",
            f"initialize result 'capabilities' must be an object, got {cap_type}.",
            elapsed,
        )

    server_info = resp.get("serverInfo")
    if (
        not isinstance(server_info, dict)
        or not isinstance(server_info.get("name"), str)
        or not server_info["name"].strip()
    ):
        elapsed = (time.perf_counter() - t0) * 1000
        return _result(
            "handshake",
            "fail",
            "initialize result 'serverInfo' must be an object with non-empty string 'name'.",
            elapsed,
        )

    advisories: list[str] = []
    if "version" in server_info:
        raw_ver = server_info["version"]
        if raw_ver is not None and not isinstance(raw_ver, str):
            elapsed = (time.perf_counter() - t0) * 1000
            return _result(
                "handshake",
                "fail",
                "initialize result 'serverInfo.version' must be a string when present.",
                elapsed,
            )
        if raw_ver is None or not raw_ver.strip():
            advisories.append("empty serverInfo.version")

    if (
        "instructions" in resp
        and resp["instructions"] is not None
        and not isinstance(resp["instructions"], str)
    ):
        elapsed = (time.perf_counter() - t0) * 1000
        return _result(
            "handshake",
            "fail",
            "initialize result 'instructions' must be a string when present.",
            elapsed,
        )

    ctx.protocol_version = pv.strip()
    ctx.capabilities = dict(resp["capabilities"])
    ctx.server_info = dict(server_info)
    raw_instructions = resp.get("instructions")
    ctx.instructions = raw_instructions if isinstance(raw_instructions, str) else ""
    ctx.session.set_protocol_version(ctx.protocol_version)

    try:
        ctx.init_notification_status = await ctx.session.notify(
            "notifications/initialized",
            timeout=ctx.timeout,
        )
    except ProtocolError as exc:
        elapsed = (time.perf_counter() - t0) * 1000
        return _result(
            "handshake",
            "fail",
            ctx.redactor.safe_terminal_text(f"notifications/initialized failed: {exc}"),
            elapsed,
        )

    elapsed = (time.perf_counter() - t0) * 1000
    server_name = ctx.redactor.safe_terminal_text(str(server_info.get("name", "unknown")))
    raw_ver_val = server_info.get("version")
    server_ver = (
        ctx.redactor.safe_terminal_text(raw_ver_val.strip())
        if isinstance(raw_ver_val, str) and raw_ver_val.strip()
        else "unspecified"
    )
    adv_note = f" (advisory: {', '.join(advisories)})" if advisories else ""
    details: dict[str, Any] = {"capabilities": sorted(ctx.capabilities.keys())}
    if advisories:
        details["advisories"] = advisories
    return _result(
        "handshake",
        "pass",
        f"Negotiated MCP {ctx.redactor.safe_terminal_text(ctx.protocol_version)} "
        f"with {server_name} {server_ver}{adv_note}.",
        elapsed,
        details=details,
    )


async def _paginate_list(
    ctx: RunContext,
    method: str,
    key: str,
) -> list[Any]:
    items: list[Any] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()

    for _ in range(MAX_PAGES):
        params = {"cursor": cursor} if cursor is not None else None
        resp = await ctx.session.request(method, params, timeout=ctx.timeout)
        if not isinstance(resp, dict):
            raise ProtocolError(f"{method} result must be an object, got {type(resp).__name__}")
        batch = resp.get(key)
        if not isinstance(batch, list):
            raise ProtocolError(f"{method} result '{key}' must be an array")
        items.extend(batch)

        next_cursor = resp.get("nextCursor")
        if next_cursor is None:
            break
        if not isinstance(next_cursor, str) or not next_cursor:
            raise ProtocolError(f"{method} nextCursor must be a non-empty string when present")
        if next_cursor in seen_cursors:
            raise ProtocolError(f"{method} pagination loop detected on cursor {next_cursor!r}")
        seen_cursors.add(next_cursor)
        cursor = next_cursor
    else:
        raise ProtocolError(f"{method} exceeded pagination cap of {MAX_PAGES} pages")

    return items


async def check_tools_list(ctx: RunContext) -> CheckResult:
    if "tools" not in ctx.capabilities:
        return _result("tools.list", "skip", "Server does not declare 'tools' capability.")

    t0 = time.perf_counter()
    try:
        raw_tools = await _paginate_list(ctx, "tools/list", "tools")
    except ProtocolError as exc:
        elapsed = (time.perf_counter() - t0) * 1000
        return _result("tools.list", "fail", ctx.redactor.safe_terminal_text(str(exc)), elapsed)

    seen_names: set[str] = set()
    parsed: list[dict[str, Any]] = []
    errors: list[str] = []
    missing_descriptions: list[str] = []

    for idx, entry in enumerate(raw_tools):
        if not isinstance(entry, dict):
            errors.append(f"tools[{idx}] must be an object")
            continue
        parsed.append(entry)
        name = entry.get("name")
        if not isinstance(name, str) or not TOOL_NAME_RE.match(name):
            errors.append(
                f"tools[{idx}] invalid name {name!r} "
                "(expected SEP-986 ^[A-Za-z0-9_.\\-/]{1,128}$)"
            )
            continue
        if name in seen_names:
            errors.append(f"duplicate tool name {name!r}")
            continue
        seen_names.add(name)

        if "inputSchema" not in entry or not isinstance(entry["inputSchema"], dict):
            errors.append(f"tool {name!r} missing object inputSchema")

        desc = entry.get("description")
        if not isinstance(desc, str) or not desc.strip():
            missing_descriptions.append(name)

    ctx.tools = parsed
    elapsed = (time.perf_counter() - t0) * 1000

    if errors:
        return _result("tools.list", "fail", "; ".join(errors[:5]), elapsed, {"errors": errors})

    if not parsed:
        tools_cap = ctx.capabilities.get("tools")
        list_changed = isinstance(tools_cap, dict) and tools_cap.get("listChanged") is True
        if not list_changed:
            return _result(
                "tools.list",
                "fail",
                "Server declared static 'tools' capability without listChanged "
                "but returned 0 tools.",
                elapsed,
                severity="medium",
            )
        return _result(
            "tools.list",
            "pass",
            "0 initial tools (listChanged enabled for dynamic registration).",
            elapsed,
        )

    note = (
        f" (advisory: {len(missing_descriptions)} missing optional description)"
        if missing_descriptions
        else ""
    )
    return _result(
        "tools.list",
        "pass",
        f"Validated {len(parsed)} tool(s){note}.",
        elapsed,
        details={"count": len(parsed), "missing_description": missing_descriptions},
    )


async def check_tools_determinism(ctx: RunContext) -> CheckResult:
    if "tools" not in ctx.capabilities or len(ctx.tools) < 2:
        return _result(
            "tools.determinism",
            "skip",
            "Requires >= 2 registered tools to check deterministic ordering.",
        )

    first_names = [str(item.get("name", "")) for item in ctx.tools]
    t0 = time.perf_counter()
    try:
        second_raw = await _paginate_list(ctx, "tools/list", "tools")
    except ProtocolError as exc:
        elapsed = (time.perf_counter() - t0) * 1000
        return _result(
            "tools.determinism",
            "fail",
            ctx.redactor.safe_terminal_text(f"tools/list determinism probe failed: {exc}"),
            elapsed,
        )

    elapsed = (time.perf_counter() - t0) * 1000
    second_names = [
        str(item.get("name", "")) for item in second_raw if isinstance(item, dict)
    ]
    if first_names != second_names:
        return _result(
            "tools.determinism",
            "fail",
            "tools/list returned non-deterministic ordering across consecutive calls "
            "(2026-07-28 prefix-cache hazard).",
            elapsed,
            details={"first": first_names[:10], "second": second_names[:10]},
        )

    return _result(
        "tools.determinism",
        "pass",
        f"tools/list order is deterministic across repeated calls ({len(first_names)} tools).",
        elapsed,
    )


async def check_tools_unknown(ctx: RunContext) -> CheckResult:
    if "tools" not in ctx.capabilities:
        return _result("tools.unknown", "skip", "Server does not declare 'tools' capability.")

    t0 = time.perf_counter()
    try:
        res = await ctx.session.request(
            "tools/call",
            {"name": "__mcpsheriff_nonexistent_tool__", "arguments": {}},
            timeout=ctx.timeout,
        )
    except RpcError as exc:
        elapsed = (time.perf_counter() - t0) * 1000
        if exc.code == -32602:
            return _result(
                "tools.unknown",
                "pass",
                "Unknown tool rejected with JSON-RPC -32602 InvalidParams.",
                elapsed,
            )
        return _result(
            "tools.unknown",
            "fail",
            f"Unknown tool returned unexpected JSON-RPC error code {exc.code} "
            "(expected -32602 or CallToolResult isError=true).",
            elapsed,
        )
    except ProtocolError as exc:
        elapsed = (time.perf_counter() - t0) * 1000
        return _result(
            "tools.unknown",
            "fail",
            ctx.redactor.safe_terminal_text(f"Transport error on unknown tool check: {exc}"),
            elapsed,
        )

    elapsed = (time.perf_counter() - t0) * 1000
    if not isinstance(res, dict) or res.get("isError") is not True:
        return _result(
            "tools.unknown",
            "fail",
            "Unknown tool succeeded without setting CallToolResult isError=true.",
            elapsed,
        )

    content = res.get("content")
    if (
        not isinstance(content, list)
        or not content
        or not all(
            isinstance(item, dict) and isinstance(item.get("type"), str) and item["type"]
            for item in content
        )
    ):
        return _result(
            "tools.unknown",
            "fail",
            "Unknown tool returned isError=true with invalid CallToolResult 'content' array.",
            elapsed,
        )

    return _result(
        "tools.unknown",
        "pass",
        "Unknown tool returned valid CallToolResult with isError=true.",
        elapsed,
    )


async def check_resources_list(ctx: RunContext) -> CheckResult:
    if "resources" not in ctx.capabilities:
        return _result("resources.list", "skip", "Server does not declare 'resources' capability.")

    t0 = time.perf_counter()
    try:
        raw_resources = await _paginate_list(ctx, "resources/list", "resources")
    except ProtocolError as exc:
        elapsed = (time.perf_counter() - t0) * 1000
        return _result("resources.list", "fail", ctx.redactor.safe_terminal_text(str(exc)), elapsed)

    seen_uris: set[str] = set()
    parsed: list[dict[str, Any]] = []
    errors: list[str] = []
    for idx, entry in enumerate(raw_resources):
        if not isinstance(entry, dict):
            errors.append(f"resources[{idx}] must be an object")
            continue
        uri = entry.get("uri")
        name = entry.get("name")
        if not isinstance(uri, str) or not uri.strip():
            errors.append(f"resources[{idx}] missing non-empty uri")
            continue
        if uri in seen_uris:
            errors.append(f"duplicate resource uri {uri!r}")
            continue
        seen_uris.add(uri)
        if not isinstance(name, str) or not name.strip():
            errors.append(f"resource {uri!r} missing non-empty name")
        parsed.append(entry)

    ctx.resources = parsed

    # Also check templates once if available (without double-fetching resources/list).
    templates: list[dict[str, Any]] = []
    try:
        raw_templates = await _paginate_list(ctx, "resources/templates/list", "resourceTemplates")
        seen_tpl_uris: set[str] = set()
        seen_tpl_names: set[str] = set()
        for tidx, item in enumerate(raw_templates):
            if not isinstance(item, dict):
                errors.append(f"resourceTemplates[{tidx}] must be an object")
                continue
            uri_tpl = item.get("uriTemplate")
            tpl_name = item.get("name")
            if not isinstance(uri_tpl, str) or not uri_tpl.strip():
                errors.append(f"resourceTemplates[{tidx}] missing non-empty uriTemplate")
                continue
            if uri_tpl in seen_tpl_uris:
                errors.append(f"duplicate resourceTemplate uriTemplate {uri_tpl!r}")
                continue
            seen_tpl_uris.add(uri_tpl)
            if not isinstance(tpl_name, str) or not tpl_name.strip():
                errors.append(f"resourceTemplate {uri_tpl!r} missing non-empty name")
            elif tpl_name in seen_tpl_names:
                errors.append(f"duplicate resourceTemplate name {tpl_name!r}")
                continue
            else:
                seen_tpl_names.add(tpl_name)
            templates.append(item)
    except RpcError as exc:
        if exc.code != -32601:
            errors.append(
                ctx.redactor.safe_terminal_text(
                    f"resources/templates/list failed with JSON-RPC {exc.code}: {exc.rpc_message}"
                )
            )
    except ProtocolError as exc:
        errors.append(
            ctx.redactor.safe_terminal_text(f"resources/templates/list failed: {exc}")
        )
    ctx.resource_templates = templates

    elapsed = (time.perf_counter() - t0) * 1000
    if errors:
        return _result("resources.list", "fail", "; ".join(errors[:5]), elapsed)

    return _result(
        "resources.list",
        "pass",
        f"Validated {len(parsed)} resource(s) and {len(templates)} resource template(s).",
        elapsed,
    )


async def check_prompts_list(ctx: RunContext) -> CheckResult:
    if "prompts" not in ctx.capabilities:
        return _result("prompts.list", "skip", "Server does not declare 'prompts' capability.")

    t0 = time.perf_counter()
    try:
        raw_prompts = await _paginate_list(ctx, "prompts/list", "prompts")
    except ProtocolError as exc:
        elapsed = (time.perf_counter() - t0) * 1000
        return _result("prompts.list", "fail", ctx.redactor.safe_terminal_text(str(exc)), elapsed)

    seen_names: set[str] = set()
    parsed: list[dict[str, Any]] = []
    errors: list[str] = []

    for idx, entry in enumerate(raw_prompts):
        if not isinstance(entry, dict):
            errors.append(f"prompts[{idx}] must be an object")
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"prompts[{idx}] missing non-empty name")
            continue
        if name in seen_names:
            errors.append(f"duplicate prompt name {name!r}")
            continue
        seen_names.add(name)
        args = entry.get("arguments")
        if args is not None and (
            not isinstance(args, list)
            or not all(isinstance(a, dict) and isinstance(a.get("name"), str) for a in args)
        ):
            errors.append(f"prompt {name!r} has malformed arguments list")
        parsed.append(entry)

    ctx.prompts = parsed
    elapsed = (time.perf_counter() - t0) * 1000
    if errors:
        return _result("prompts.list", "fail", "; ".join(errors[:5]), elapsed)

    return _result("prompts.list", "pass", f"Validated {len(parsed)} prompt(s).", elapsed)


async def check_stdout_hygiene(ctx: RunContext) -> CheckResult:
    if ctx.session.transport_kind != "stdio":
        return _result(
            "stdout.hygiene",
            "skip",
            "stdout hygiene applies only to stdio transport.",
        )

    noise = ctx.session.stdout_noise
    if noise:
        preview = "; ".join(ctx.redactor.safe_terminal_text(line) for line in noise[:3])
        return _result(
            "stdout.hygiene",
            "fail",
            f"Server emitted {len(noise)} non-JSON-RPC line(s) on stdout: {preview}",
            details={"count": len(noise)},
        )

    return _result("stdout.hygiene", "pass", "stdout emitted strict JSON-RPC 2.0 frames only.")


async def check_errors_recovery(ctx: RunContext) -> CheckResult:
    t0 = time.perf_counter()
    try:
        await ctx.session.request("mcpsheriff/unknown_method_probe", timeout=ctx.timeout)
    except RpcError as exc:
        if exc.code != -32601:
            elapsed = (time.perf_counter() - t0) * 1000
            return _result(
                "errors.recovery",
                "fail",
                f"Unknown method returned JSON-RPC {exc.code} instead of -32601 MethodNotFound.",
                elapsed,
            )
    except ProtocolError as exc:
        elapsed = (time.perf_counter() - t0) * 1000
        return _result(
            "errors.recovery",
            "fail",
            ctx.redactor.safe_terminal_text(f"Server failed on unknown method probe: {exc}"),
            elapsed,
        )
    else:
        elapsed = (time.perf_counter() - t0) * 1000
        return _result(
            "errors.recovery",
            "fail",
            "Server returned a success result on nonexistent method "
            "'mcpsheriff/unknown_method_probe' (expected -32601).",
            elapsed,
        )

    try:
        await ctx.session.request("ping", timeout=ctx.timeout)
    except ProtocolError as exc:
        elapsed = (time.perf_counter() - t0) * 1000
        return _result(
            "errors.recovery",
            "fail",
            ctx.redactor.safe_terminal_text(f"Server did not recover for ping after error: {exc}"),
            elapsed,
        )

    elapsed = (time.perf_counter() - t0) * 1000
    return _result(
        "errors.recovery",
        "pass",
        "Unknown method returned -32601 and server recovered cleanly on ping.",
        elapsed,
    )


async def check_latency(ctx: RunContext) -> CheckResult:
    method = "tools/list" if "tools" in ctx.capabilities else "ping"
    t0 = time.perf_counter()
    try:
        await ctx.session.request(method, timeout=ctx.timeout)
    except ProtocolError as exc:
        elapsed = (time.perf_counter() - t0) * 1000
        return _result(
            "latency",
            "fail",
            ctx.redactor.safe_terminal_text(f"Latency probe ({method}) failed: {exc}"),
            elapsed,
        )

    elapsed = (time.perf_counter() - t0) * 1000
    if elapsed > ctx.latency_budget_ms:
        return _result(
            "latency",
            "fail",
            f"{method} took {elapsed:.1f}ms, exceeding budget of {ctx.latency_budget_ms}ms.",
            elapsed,
        )

    return _result(
        "latency",
        "pass",
        f"{method} responded in {elapsed:.1f}ms (budget {ctx.latency_budget_ms}ms).",
        elapsed,
    )
