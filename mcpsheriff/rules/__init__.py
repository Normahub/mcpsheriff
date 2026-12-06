"""Rule suites for mcpsheriff."""

from mcpsheriff.rules.drift import build_snapshot, check_snapshot
from mcpsheriff.rules.protocol import (
    check_errors_recovery,
    check_latency,
    check_prompts_list,
    check_resources_list,
    check_stdout_hygiene,
    check_tools_determinism,
    check_tools_list,
    check_tools_unknown,
    run_handshake,
)
from mcpsheriff.rules.schema import (
    check_annotations_consistency,
    check_provider_compat,
    check_tools_schema,
)
from mcpsheriff.rules.tool_safety import (
    check_resource_traversal,
    check_secret_and_trace_leaks,
    check_tool_poisoning,
)
from mcpsheriff.rules.transport_sec import (
    check_http_host_header,
    check_http_notifications,
    check_http_oauth_metadata,
    check_http_origin,
    check_http_protocol_version,
    check_http_session,
    check_http_tls,
)

__all__ = [
    "build_snapshot",
    "check_annotations_consistency",
    "check_errors_recovery",
    "check_http_host_header",
    "check_http_notifications",
    "check_http_oauth_metadata",
    "check_http_origin",
    "check_http_protocol_version",
    "check_http_session",
    "check_http_tls",
    "check_latency",
    "check_prompts_list",
    "check_provider_compat",
    "check_resource_traversal",
    "check_resources_list",
    "check_secret_and_trace_leaks",
    "check_snapshot",
    "check_stdout_hygiene",
    "check_tool_poisoning",
    "check_tools_determinism",
    "check_tools_list",
    "check_tools_schema",
    "check_tools_unknown",
    "run_handshake",
]
