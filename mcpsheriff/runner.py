"""Async orchestration engine for mcpsheriff rules and transports."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from pathlib import Path

from mcpsheriff import DEFAULT_PROTOCOL_VERSION
from mcpsheriff.models import (
    RULE_BY_NAME,
    CheckResult,
    RunContext,
    RunReport,
    resolve_selected_checks,
)
from mcpsheriff.rules import (
    check_annotations_consistency,
    check_errors_recovery,
    check_http_host_header,
    check_http_notifications,
    check_http_oauth_metadata,
    check_http_origin,
    check_http_protocol_version,
    check_http_session,
    check_http_tls,
    check_latency,
    check_prompts_list,
    check_provider_compat,
    check_resource_traversal,
    check_resources_list,
    check_secret_and_trace_leaks,
    check_snapshot,
    check_stdout_hygiene,
    check_tool_poisoning,
    check_tools_determinism,
    check_tools_list,
    check_tools_schema,
    check_tools_unknown,
    run_handshake,
)
from mcpsheriff.security.sanitize import SecretRedactor
from mcpsheriff.transport.base import AsyncMcpSession, ProtocolError

RuleFn = Callable[[RunContext], Awaitable[CheckResult]]

_RULE_HANDLERS: dict[str, RuleFn] = {
    "tools.list": check_tools_list,
    "tools.determinism": check_tools_determinism,
    "tools.schema": check_tools_schema,
    "tools.provider_compat": check_provider_compat,
    "tools.annotations": check_annotations_consistency,
    "tools.unknown": check_tools_unknown,
    "resources.list": check_resources_list,
    "prompts.list": check_prompts_list,
    "stdout.hygiene": check_stdout_hygiene,
    "errors.recovery": check_errors_recovery,
    "latency": check_latency,
    "http.origin": check_http_origin,
    "http.host_header": check_http_host_header,
    "http.protocol_version": check_http_protocol_version,
    "http.notifications": check_http_notifications,
    "http.session": check_http_session,
    "http.tls": check_http_tls,
    "http.oauth_metadata": check_http_oauth_metadata,
    "tools.poisoning": check_tool_poisoning,
    "tools.leaks": check_secret_and_trace_leaks,
    "resources.traversal": check_resource_traversal,
}

_AUTH_INDEPENDENT_CHECKS = frozenset(
    {"http.tls", "http.origin", "http.host_header", "http.oauth_metadata"}
)


async def run_suite(
    session: AsyncMcpSession,
    *,
    timeout: float = 30.0,
    latency_budget_ms: int = 5000,
    protocol_version: str = DEFAULT_PROTOCOL_VERSION,
    only: list[str] | None = None,
    ignore: list[str] | None = None,
    snapshot_path: Path | None = None,
    update_snapshot: bool = False,
    active_security: bool = False,
    extra_headers: dict[str, str] | None = None,
    redactor: SecretRedactor | None = None,
) -> RunReport:
    t0 = time.perf_counter()
    active_redactor = redactor or SecretRedactor((extra_headers or {}).values())
    selected, is_partial = resolve_selected_checks(
        only,
        ignore,
        snapshot_enabled=snapshot_path is not None,
    )

    ctx = RunContext(
        session=session,
        timeout=timeout,
        latency_budget_ms=latency_budget_ms,
        redactor=active_redactor,
        extra_headers=dict(extra_headers or {}),
        active_security=active_security,
        requested_protocol_version=protocol_version,
    )

    results: list[CheckResult] = []
    try:
        try:
            await session.start()
        except ProtocolError as exc:
            hs_spec = RULE_BY_NAME["handshake"]
            results.append(
                CheckResult(
                    name=hs_spec.name,
                    rule_id=hs_spec.rule_id,
                    status="error",
                    severity="critical",
                    message=active_redactor.safe_terminal_text(f"Failed to start transport: {exc}"),
                    duration_ms=(time.perf_counter() - t0) * 1000,
                )
            )
            return RunReport(
                target=session.target_label,
                transport=session.transport_kind,
                protocol_version="",
                server_info={},
                capabilities={},
                results=results,
                duration_ms=(time.perf_counter() - t0) * 1000,
            )

        handshake_res = await run_handshake(ctx)
        results.append(handshake_res)

        if handshake_res.status != "pass":
            for name in selected:
                if name == "handshake":
                    continue
                if ctx.auth_required and name in _AUTH_INDEPENDENT_CHECKS:
                    results.append(await _RULE_HANDLERS[name](ctx))
                    continue
                spec = RULE_BY_NAME[name]
                skip_msg = (
                    "Skipped because initialize returned HTTP 401 (authentication required)."
                    if ctx.auth_required
                    else "Skipped because initialize handshake failed."
                )
                results.append(
                    CheckResult(
                        name=spec.name,
                        rule_id=spec.rule_id,
                        status="skip",
                        severity=spec.default_severity,
                        message=skip_msg,
                    )
                )
            return RunReport(
                target=session.target_label,
                transport=session.transport_kind,
                protocol_version=ctx.protocol_version,
                server_info=ctx.server_info,
                capabilities=ctx.capabilities,
                results=results,
                duration_ms=(time.perf_counter() - t0) * 1000,
            )

        for name in selected:
            if name == "handshake":
                continue
            if name == "schema.snapshot":
                if snapshot_path is not None:
                    results.append(
                        check_snapshot(
                            ctx,
                            snapshot_path,
                            update=update_snapshot,
                            partial_run=is_partial,
                        )
                    )
                continue

            handler = _RULE_HANDLERS[name]
            check_res = await handler(ctx)
            results.append(check_res)
    finally:
        await session.close()

    return RunReport(
        target=session.target_label,
        transport=session.transport_kind,
        protocol_version=ctx.protocol_version,
        server_info=ctx.server_info,
        capabilities=ctx.capabilities,
        results=results,
        duration_ms=(time.perf_counter() - t0) * 1000,
        discovered_tools=[
            {
                "name": str(t.get("name", "")),
                "description": str(t.get("description") or ""),
            }
            for t in ctx.tools
            if isinstance(t, dict) and isinstance(t.get("name"), str)
        ],
    )
