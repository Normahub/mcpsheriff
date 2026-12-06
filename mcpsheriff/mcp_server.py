"""Built-in stdio MCP server (`mcpsheriff mcp-serve`) for Claude Code, Cursor, and OpenCode.

Implements clean JSON-RPC 2.0 stdio framing (stdout strictly reserved for protocol frames),
MCP 2025-11-25 & 2026-07-28 negotiation, deterministic tool ordering, strict JSON Schemas,
and read-only ToolAnnotations so `mcp-serve` passes `mcpsheriff run` at 100/100 (A+).
"""

from __future__ import annotations

import asyncio
import json
import math
import signal
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from mcpsheriff import DEFAULT_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS, __version__
from mcpsheriff.compliance import OWASP_MCP_CONTROLS, compliance_dict
from mcpsheriff.models import RULE_SPECS
from mcpsheriff.policy import POLICY_RULES
from mcpsheriff.rules.transport_sec import (
    _is_cloud_metadata_host,
    _resolves_to_non_public_ip,
    is_local_or_private_host,
)
from mcpsheriff.runner import run_suite
from mcpsheriff.scanner import SCAN_RULES, run_config_scan
from mcpsheriff.security.sanitize import SecretRedactor, strip_terminal_escapes
from mcpsheriff.skills_scanner import SKILL_AND_HOOK_RULES, audit_skill_file
from mcpsheriff.supply_chain import SUPPLY_CHAIN_RULES
from mcpsheriff.transport.http import HttpSession, validate_http_url
from mcpsheriff.transport.stdio import StdioSession

SERVER_INFO: dict[str, str] = {
    "name": "mcpsheriff",
    "version": __version__,
}

SERVER_INSTRUCTIONS = (
    "Use mcpsheriff tools to safely audit local MCP client configs, AI agent skills/hooks, "
    "and live MCP servers offline without LLM calls."
)

def _tool_definitions(*, allow_exec: bool = False) -> list[dict[str, Any]]:
    audit_server_props: dict[str, Any] = {
        "http_url": {
            "type": "string",
            "description": (
                "Public HTTPS Streamable HTTP MCP URL to probe "
                "(local/private HTTP requires --allow-private-http)."
            ),
        },
        "timeout": {
            "type": "number",
            "description": "Per-request timeout in seconds (default: 15).",
        },
    }
    if allow_exec:
        audit_server_props["command"] = {
            "type": "array",
            "items": {"type": "string"},
            "description": (
                "Stdio command argv list (spawns subprocess; enabled via --allow-exec, "
                "mutually exclusive with http_url)."
            ),
        }

    return [
        {
            "name": "audit_local_configs",
            "description": (
                "Static-safe offline security audit of workspace IDE MCP configs, agent skills, "
                "and hooks inside the workspace root (executes zero third-party server code)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional explicit config/skill paths within workspace.",
                    },
                    "include_global": {
                        "type": "boolean",
                        "description": (
                            "Include global home directory configs/skills "
                            "(requires --allow-global; default: false)."
                        ),
                    },
                    "include_skills": {
                        "type": "boolean",
                        "description": "Include agent skills and IDE hooks checks (default: true).",
                    },
                },
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Audit Local MCP Configs & Skills",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "audit_mcp_server",
            "description": (
                "Run passive mcpsheriff wire-protocol, JSON Schema, HTTP Origin/OAuth RFC 9728, "
                "and OWASP tool-safety checks against a Streamable HTTP URL"
                + (" or opt-in stdio command." if allow_exec else ".")
            ),
            "inputSchema": {
                "type": "object",
                "properties": audit_server_props,
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Audit Live MCP Server",
                "readOnlyHint": not allow_exec,
                "destructiveHint": allow_exec,
                "idempotentHint": not allow_exec,
                "openWorldHint": True,
            },
        },
        {
            "name": "audit_skill_file",
            "description": (
                "Statically audit a single SKILL.md, .cursorrules, CLAUDE.md, or skill script "
                "inside the workspace root for prompt injection, pipe-to-shell, and secrets."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_path": {
                        "type": "string",
                        "description": "Path to the skill/rule file inside the workspace root.",
                    },
                },
                "required": ["file_path"],
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Audit Single Agent Skill File",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "list_security_rules",
            "description": (
                "List all deterministic mcpsheriff rules with severity, category, "
                "and OWASP/MITRE/CWE mapping."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "description": (
                            "Optional category filter (protocol, schema, http, auth, "
                            "security, drift, skills, hooks, supply-chain, policy)."
                        ),
                    },
                },
                "additionalProperties": False,
            },
            "annotations": {
                "title": "List mcpsheriff Security Rules",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
    ]


TOOLS: list[dict[str, Any]] = _tool_definitions(allow_exec=False)

RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "mcpsheriff://rules",
        "name": "mcpsheriff-rules",
        "title": "All mcpsheriff Deterministic Rules",
        "description": "JSON catalog of protocol, HTTP, config, skill, hook, and policy rules.",
        "mimeType": "application/json",
    },
    {
        "uri": "mcpsheriff://compliance/owasp-mcp",
        "name": "owasp-mcp-top-10",
        "title": "OWASP MCP Top 10 Controls",
        "description": "OWASP MCP Top 10 control catalog mapped to mcpsheriff rules.",
        "mimeType": "application/json",
    },
]

RESOURCE_TEMPLATES: list[dict[str, Any]] = [
    {
        "uriTemplate": "mcpsheriff://rules/{rule_id}",
        "name": "rule-by-id",
        "title": "Single Rule Metadata",
        "description": "Lookup compliance mapping and metadata for a specific MCP-* rule ID.",
        "mimeType": "application/json",
    }
]

PROMPTS: list[dict[str, Any]] = [
    {
        "name": "audit_mcp_workspace",
        "description": "Guide an AI agent through auditing local MCP configs, skills, and hooks.",
        "arguments": [
            {
                "name": "workspace_path",
                "description": "Target workspace directory to review.",
                "required": False,
            }
        ],
    }
]


def _all_catalog_specs() -> list[dict[str, Any]]:
    all_specs = [
        *RULE_SPECS,
        *SCAN_RULES,
        *SKILL_AND_HOOK_RULES,
        *SUPPLY_CHAIN_RULES,
        *POLICY_RULES,
    ]
    return [
        {
            "rule_id": s.rule_id,
            "name": s.name,
            "category": s.category,
            "severity": s.default_severity,
            "title": s.title,
            "help_uri": s.help_uri,
            "compliance": compliance_dict(s.rule_id),
        }
        for s in all_specs
    ]


def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _err(req_id: Any, code: int, message: str) -> dict[str, Any]:
    clean_msg = SecretRedactor().safe_terminal_text(message)
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": clean_msg}}


def _resolve_within_workspace(raw_path: str, workspace_root: Path) -> Path:
    root = workspace_root.resolve()
    raw = Path(raw_path).expanduser()
    candidate = raw.resolve() if raw.is_absolute() else (root / raw).resolve()
    if not candidate.is_relative_to(root):
        raise ValueError(f"Path {raw_path!r} escapes allowed workspace root '{root}'.")
    return candidate


def _parse_timeout_arg(raw: Any, *, default: float = 15.0) -> float:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError("timeout must be a number in seconds (between 0.5 and 120).")
    val = float(raw)
    if not math.isfinite(val) or not (0.5 <= val <= 120.0):
        raise ValueError("timeout must be a finite number between 0.5 and 120 seconds.")
    return val


def _validate_mcp_server_http_target(url: str, *, allow_private_http: bool) -> str:
    clean = validate_http_url(url)
    parsed = urlsplit(clean)
    host = (parsed.hostname or "").strip("[]").rstrip(".").lower()
    if _is_cloud_metadata_host(host) or _resolves_to_non_public_ip(host, link_local_only=True):
        raise ValueError(
            f"Refusing link-local or cloud metadata URL {clean!r} in mcp-serve (SSRF guard)."
        )
    if not allow_private_http:
        if parsed.scheme != "https":
            raise ValueError(
                "Cleartext http:// URLs are disabled by default in mcp-serve; "
                "restart with --allow-private-http to allow local HTTP dev servers."
            )
        if is_local_or_private_host(host) or _resolves_to_non_public_ip(host):
            raise ValueError(
                f"Non-public/internal host {host!r} blocked by SSRF guard in mcp-serve; "
                "restart with --allow-private-http to allow local targets."
            )
    return clean


async def _call_tool(
    name: str,
    args: dict[str, Any],
    *,
    allow_exec: bool = False,
    allow_private_http: bool = False,
    allow_global: bool = False,
    workspace_root: Path | None = None,
) -> dict[str, Any]:
    root = (workspace_root or Path.cwd()).resolve()

    if name == "list_security_rules":
        cat = str(args.get("category", "")).strip().lower()
        catalog = _all_catalog_specs()
        if cat:
            catalog = [r for r in catalog if r["category"] == cat]
        body = json.dumps({"count": len(catalog), "rules": catalog}, indent=2)
        return {"content": [{"type": "text", "text": body}], "isError": False}

    if name == "audit_skill_file":
        raw_path = str(args.get("file_path", "")).strip()
        if not raw_path:
            return {"content": [{"type": "text", "text": "file_path is required"}], "isError": True}
        redactor = SecretRedactor()
        try:
            p = _resolve_within_workspace(raw_path, root)
        except (ValueError, OSError) as exc:
            return {
                "content": [{"type": "text", "text": redactor.safe_terminal_text(str(exc))}],
                "isError": True,
            }
        if not p.is_file():
            return {
                "content": [
                    {"type": "text", "text": strip_terminal_escapes(f"File not found: {raw_path}")}
                ],
                "isError": True,
            }
        findings, _ = audit_skill_file("MCP Tool Audit", p)
        payload = redactor.scrub_obj(
            {
                "file": str(p),
                "findings_count": len(findings),
                "findings": [
                    {
                        "rule_id": f.rule_id,
                        "severity": f.severity,
                        "line": f.line,
                        "message": f.message,
                        "compliance": compliance_dict(f.rule_id),
                    }
                    for f in findings
                ],
            }
        )
        return {
            "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
            "isError": False,
        }

    if name == "audit_local_configs":
        raw_paths = args.get("paths")
        if raw_paths is not None and not isinstance(raw_paths, list):
            return {
                "content": [{"type": "text", "text": "paths must be an array of strings."}],
                "isError": True,
            }
        raw_list = [str(p) for p in (raw_paths or []) if isinstance(p, str)]
        if raw_paths is not None and len(raw_list) != len(raw_paths):
            return {
                "content": [{"type": "text", "text": "paths entries must all be strings."}],
                "isError": True,
            }
        include_global = bool(args.get("include_global", False))
        include_skills = bool(args.get("include_skills", True))
        if include_global and not allow_global:
            return {
                "content": [
                    {
                        "type": "text",
                        "text": (
                            "Scanning global home IDE directories is disabled by default; "
                            "restart mcpsheriff mcp-serve with --allow-global to enable it."
                        ),
                    }
                ],
                "isError": True,
            }
        redactor = SecretRedactor()
        try:
            safe_paths = [
                str(_resolve_within_workspace(item, root)) for item in raw_list if item.strip()
            ]
            effective_global = include_global and allow_global
            report = await run_config_scan(
                safe_paths,
                cwd=root,
                include_global=effective_global,
                include_skills=include_skills,
                live=False,
                restrict_root=None if effective_global else root,
            )
        except (ValueError, OSError) as exc:
            return {
                "content": [{"type": "text", "text": redactor.safe_terminal_text(str(exc))}],
                "isError": True,
            }
        scrubbed_report = report.redactor.scrub_obj(report.to_dict())
        return {
            "content": [{"type": "text", "text": json.dumps(scrubbed_report, indent=2)}],
            "isError": False,
        }

    if name == "audit_mcp_server":
        http_url = str(args.get("http_url", "")).strip()
        cmd = args.get("command")
        redactor = SecretRedactor([])
        try:
            timeout = _parse_timeout_arg(args.get("timeout"), default=15.0)
        except ValueError as exc:
            return {
                "content": [{"type": "text", "text": str(exc)}],
                "isError": True,
            }
        if cmd is not None and not allow_exec:
            return {
                "content": [
                    {
                        "type": "text",
                        "text": (
                            "Local stdio command execution is disabled by default; start "
                            "`mcpsheriff mcp-serve --allow-exec` to opt in."
                        ),
                    }
                ],
                "isError": True,
            }
        if bool(http_url) == bool(cmd):
            return {
                "content": [
                    {
                        "type": "text",
                        "text": (
                            "Provide exactly one of http_url or command."
                            if allow_exec
                            else "Provide http_url."
                        ),
                    }
                ],
                "isError": True,
            }
        try:
            if http_url:
                safe_url = _validate_mcp_server_http_target(
                    http_url, allow_private_http=allow_private_http
                )
                session: Any = HttpSession(safe_url, timeout=timeout, redactor=redactor)
            else:
                if not isinstance(cmd, list) or not all(isinstance(x, str) for x in cmd):
                    return {
                        "content": [{"type": "text", "text": "command must be a list of strings."}],
                        "isError": True,
                    }
                session = StdioSession(cmd, timeout=timeout, redactor=redactor)
            rep = await run_suite(session, timeout=timeout, redactor=redactor)
        except Exception as exc:  # noqa: BLE001
            return {
                "content": [
                    {"type": "text", "text": redactor.safe_terminal_text(f"Audit error: {exc}")}
                ],
                "isError": True,
            }
        scrubbed = json.dumps(redactor.scrub_obj(rep.to_dict()), indent=2)
        return {
            "content": [{"type": "text", "text": scrubbed}],
            "isError": False,
        }

    raise KeyError(name)


async def handle_jsonrpc_message(
    msg: dict[str, Any],
    *,
    allow_exec: bool = False,
    allow_private_http: bool = False,
    allow_global: bool = False,
    workspace_root: Path | None = None,
) -> dict[str, Any] | None:
    """Handles a single JSON-RPC 2.0 request/notification frame."""
    method = msg.get("method")
    req_id = msg.get("id")
    raw_params = msg.get("params")
    params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}

    # Notifications have no "id" member -> no response frame
    if "id" not in msg and method:
        return None

    if not isinstance(method, str):
        return _err(req_id, -32600, "Invalid Request: method must be a string")

    if method == "initialize":
        client_ver = str(params.get("protocolVersion", DEFAULT_PROTOCOL_VERSION))
        negotiated = (
            client_ver if client_ver in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
        )
        return _ok(
            req_id,
            {
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": SERVER_INFO,
                "instructions": SERVER_INSTRUCTIONS,
            },
        )

    if method == "ping":
        return _ok(req_id, {})

    if method == "tools/list":
        return _ok(req_id, {"tools": _tool_definitions(allow_exec=allow_exec)})

    if method == "tools/call":
        tname = params.get("name")
        targs = params.get("arguments")
        if not isinstance(tname, str) or not tname:
            return _err(req_id, -32602, "Invalid params: missing tool name")
        if targs is None:
            targs = {}
        if not isinstance(targs, dict):
            return _err(req_id, -32602, "Invalid params: arguments must be an object")
        try:
            res = await _call_tool(
                tname,
                targs,
                allow_exec=allow_exec,
                allow_private_http=allow_private_http,
                allow_global=allow_global,
                workspace_root=workspace_root,
            )
        except KeyError:
            return _err(req_id, -32602, f"Unknown tool: {tname}")
        return _ok(req_id, res)

    if method == "resources/list":
        return _ok(req_id, {"resources": RESOURCES})

    if method == "resources/templates/list":
        return _ok(req_id, {"resourceTemplates": RESOURCE_TEMPLATES})

    if method == "resources/read":
        uri = str(params.get("uri", ""))
        if uri == "mcpsheriff://rules":
            return _ok(
                req_id,
                {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": json.dumps(_all_catalog_specs(), indent=2),
                        }
                    ]
                },
            )
        if uri == "mcpsheriff://compliance/owasp-mcp":
            return _ok(
                req_id,
                {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": json.dumps(OWASP_MCP_CONTROLS, indent=2),
                        }
                    ]
                },
            )
        if uri.startswith("mcpsheriff://rules/"):
            rid = uri.split("mcpsheriff://rules/", 1)[1].strip().upper()
            for item in _all_catalog_specs():
                if item["rule_id"] == rid:
                    return _ok(
                        req_id,
                        {
                            "contents": [
                                {
                                    "uri": uri,
                                    "mimeType": "application/json",
                                    "text": json.dumps(item, indent=2),
                                }
                            ]
                        },
                    )
        return _err(req_id, -32002, f"Resource not found: {uri}")

    if method == "prompts/list":
        return _ok(req_id, {"prompts": PROMPTS})

    if method == "prompts/get":
        pname = str(params.get("name", ""))
        if pname != "audit_mcp_workspace":
            return _err(req_id, -32602, f"Unknown prompt: {pname}")
        raw_pargs = params.get("arguments")
        pargs: dict[str, Any] = raw_pargs if isinstance(raw_pargs, dict) else {}
        ws = str(pargs.get("workspace_path", ".")).strip() or "."
        return _ok(
            req_id,
            {
                "description": "Zero-LLM security audit of local MCP configs and skills.",
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": (
                                f"Run audit_local_configs on '{ws}', summarize critical/high "
                                "findings mapped to OWASP MCP Top 10, and propose minimal fixes."
                            ),
                        },
                    }
                ],
            },
        )

    return _err(req_id, -32601, f"Method not found: {method}")


def _write_frame(payload: dict[str, Any]) -> bool:
    try:
        sys.stdout.write(json.dumps(payload) + "\n")
        sys.stdout.flush()
    except BrokenPipeError:
        return False
    return True


async def _serve_stdio_async(
    *,
    allow_exec: bool = False,
    allow_private_http: bool = False,
    allow_global: bool = False,
    workspace_root: Path | None = None,
) -> int:
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig_name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except (NotImplementedError, RuntimeError):
                pass

    while not stop_event.is_set():
        raw_line = await asyncio.to_thread(sys.stdin.readline)
        if raw_line == "" or stop_event.is_set():
            break
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            if not _write_frame(_err(None, -32700, "Parse error: invalid JSON")):
                break
            continue

        if not isinstance(msg, dict):
            if not _write_frame(_err(None, -32600, "Invalid Request: expected JSON object")):
                break
            continue

        try:
            out = await handle_jsonrpc_message(
                msg,
                allow_exec=allow_exec,
                allow_private_http=allow_private_http,
                allow_global=allow_global,
                workspace_root=workspace_root,
            )
        except Exception as exc:  # noqa: BLE001
            if "id" not in msg:
                continue
            out = _err(msg.get("id"), -32603, f"Internal error: {exc}")

        if out is not None and not _write_frame(out):
            break
    return 0


def serve_stdio(
    *,
    allow_exec: bool = False,
    allow_private_http: bool = False,
    allow_global: bool = False,
    workspace_root: Path | None = None,
) -> int:
    """Runs the newline-delimited JSON-RPC 2.0 MCP server on one asyncio event loop."""
    return asyncio.run(
        _serve_stdio_async(
            allow_exec=allow_exec,
            allow_private_http=allow_private_http,
            allow_global=allow_global,
            workspace_root=workspace_root,
        )
    )
