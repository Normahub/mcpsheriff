"""Built-in stdio MCP server (`mcpsheriff mcp-serve`) for Claude Code, Cursor, and OpenCode.

Implements clean JSON-RPC 2.0 stdio framing (stdout strictly reserved for protocol frames),
MCP 2025-11-25 & 2026-07-28 negotiation, deterministic tool ordering, strict JSON Schemas,
and read-only ToolAnnotations so `mcp-serve` passes `mcpsheriff run` at 100/100 (A+).
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from mcpsheriff import DEFAULT_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS, __version__
from mcpsheriff.compliance import OWASP_MCP_CONTROLS, compliance_dict
from mcpsheriff.models import RULE_SPECS
from mcpsheriff.policy import POLICY_RULES
from mcpsheriff.runner import run_suite
from mcpsheriff.scanner import SCAN_RULES, run_config_scan
from mcpsheriff.security.sanitize import SecretRedactor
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

TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_local_configs",
        "description": (
            "Static-safe offline security audit of local IDE MCP configs, agent skills, and hooks "
            "(executes zero third-party server code)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional explicit config/skill paths to scan.",
                },
                "include_global": {
                    "type": "boolean",
                    "description": "Include global home directory configs/skills (default: false).",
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
            "and OWASP tool-safety checks against a live stdio command or Streamable HTTP URL."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "http_url": {
                    "type": "string",
                    "description": "Streamable HTTP MCP URL (mutually exclusive with command).",
                },
                "command": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Stdio command argv list (mutually exclusive with http_url).",
                },
                "timeout": {
                    "type": "number",
                    "description": "Per-request timeout in seconds (default: 15).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Audit Live MCP Server",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
    {
        "name": "audit_skill_file",
        "description": (
            "Statically audit a single SKILL.md, .cursorrules, CLAUDE.md, or skill script file "
            "for prompt injection, pipe-to-shell, exfiltration, and secrets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Absolute or workspace-relative path to the skill/rule file.",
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
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


async def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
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
        p = Path(raw_path).expanduser().resolve()
        if not p.is_file():
            return {
                "content": [{"type": "text", "text": f"File not found: {raw_path}"}],
                "isError": True,
            }
        findings, _ = audit_skill_file("MCP Tool Audit", p)
        payload = {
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
        return {
            "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
            "isError": False,
        }

    if name == "audit_local_configs":
        raw_paths = args.get("paths") or []
        paths = [str(p) for p in raw_paths] if isinstance(raw_paths, list) else []
        include_global = bool(args.get("include_global", False))
        include_skills = bool(args.get("include_skills", True))
        report = await run_config_scan(
            paths,
            include_global=include_global,
            include_skills=include_skills,
            live=False,
        )
        return {
            "content": [{"type": "text", "text": json.dumps(report.to_dict(), indent=2)}],
            "isError": False,
        }

    if name == "audit_mcp_server":
        http_url = str(args.get("http_url", "")).strip()
        cmd = args.get("command")
        timeout = float(args.get("timeout", 15.0))
        redactor = SecretRedactor([])
        if bool(http_url) == bool(cmd):
            return {
                "content": [
                    {"type": "text", "text": "Provide exactly one of http_url or command."}
                ],
                "isError": True,
            }
        try:
            if http_url:
                validate_http_url(http_url)
                session: Any = HttpSession(http_url, timeout=timeout, redactor=redactor)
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
                "content": [{"type": "text", "text": f"Audit error: {exc}"}],
                "isError": True,
            }
        return {
            "content": [{"type": "text", "text": json.dumps(rep.to_dict(), indent=2)}],
            "isError": False,
        }

    raise KeyError(name)


async def handle_jsonrpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Handles a single JSON-RPC 2.0 request/notification frame."""
    method = msg.get("method")
    req_id = msg.get("id")
    raw_params = msg.get("params")
    params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}

    # Notifications have no id -> no response frame
    if req_id is None and method:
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
        return _ok(req_id, {"tools": TOOLS})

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
            res = await _call_tool(tname, targs)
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


def serve_stdio() -> int:
    """Runs the newline-delimited JSON-RPC 2.0 MCP server loop over stdin/stdout."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp = _err(None, -32700, "Parse error: invalid JSON")
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        if not isinstance(msg, dict):
            resp = _err(None, -32600, "Invalid Request: expected JSON object")
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        out = asyncio.run(handle_jsonrpc_message(msg))
        if out is not None:
            sys.stdout.write(json.dumps(out) + "\n")
            sys.stdout.flush()
    return 0
