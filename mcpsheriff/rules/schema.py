"""JSON Schema, provider compatibility, and ToolAnnotations consistency checks."""

from __future__ import annotations

from typing import Any

from jsonschema import Draft7Validator, Draft202012Validator
from jsonschema.exceptions import SchemaError

from mcpsheriff.models import RULE_BY_NAME, CheckResult, RunContext

MUTATING_TOOL_PREFIXES = (
    "delete_",
    "remove_",
    "drop_",
    "destroy_",
    "write_",
    "create_",
    "update_",
    "exec_",
    "run_",
    "kill_",
    "delete-",
    "remove-",
    "write-",
    "exec-",
)


def _res(
    name: str, status: Any, message: str, details: dict[str, Any] | None = None
) -> CheckResult:
    spec = RULE_BY_NAME[name]
    return CheckResult(
        name=name,
        rule_id=spec.rule_id,
        status=status,
        severity=spec.default_severity,
        message=message,
        details=details or {},
    )


def _decode_pointer_segment(segment: str) -> str:
    return segment.replace("~1", "/").replace("~0", "~")


def _resolve_local_ref(root: dict[str, Any], ref: str) -> bool:
    if ref == "#":
        return True
    if not ref.startswith("#/"):
        return False
    current: Any = root
    for raw_part in ref[2:].split("/"):
        part = _decode_pointer_segment(raw_part)
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return False
    return True


def _collect_local_refs(node: Any, out: list[str]) -> None:
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#"):
            out.append(ref)
        for val in node.values():
            _collect_local_refs(val, out)
    elif isinstance(node, list):
        for item in node:
            _collect_local_refs(item, out)


def _validate_single_schema(tool_name: str, field: str, schema: Any) -> list[str]:
    issues: list[str] = []
    if not isinstance(schema, dict):
        return [f"{tool_name}.{field} must be an object"]

    schema_uri = str(schema.get("$schema", ""))
    validator_cls = Draft7Validator if "draft-07" in schema_uri else Draft202012Validator
    try:
        validator_cls.check_schema(schema)
    except SchemaError as exc:
        issues.append(f"{tool_name}.{field} invalid JSON Schema: {exc.message}")
        return issues

    schema_type = schema.get("type")
    if schema_type != "object":
        if isinstance(schema_type, list) and "object" in schema_type:
            pass
        elif "type" in schema:
            issues.append(f"{tool_name}.{field} root type must be 'object', got {schema_type!r}")
        elif not any(
            k in schema for k in ("properties", "additionalProperties", "$schema", "allOf")
        ):
            # Bare {} is allowed in some SDKs; enforce object check only when type is set.
            pass

    local_refs: list[str] = []
    _collect_local_refs(schema, local_refs)
    issues.extend(
        f"{tool_name}.{field} unresolved local $ref {ref!r}"
        for ref in local_refs
        if not _resolve_local_ref(schema, ref)
    )

    return issues


async def check_tools_schema(ctx: RunContext) -> CheckResult:
    if "tools" not in ctx.capabilities or not ctx.tools:
        return _res("tools.schema", "skip", "No tools registered to validate schemas.")

    issues: list[str] = []
    validated = 0
    for tool in ctx.tools:
        name = str(tool.get("name", "?"))
        validated += 1
        issues.extend(_validate_single_schema(name, "inputSchema", tool.get("inputSchema")))
        if "outputSchema" in tool and tool["outputSchema"] is not None:
            issues.extend(_validate_single_schema(name, "outputSchema", tool.get("outputSchema")))

    if issues:
        return _res(
            "tools.schema",
            "fail",
            "; ".join(issues[:5]),
            details={"issues": issues},
        )
    return _res(
        "tools.schema",
        "pass",
        f"Validated JSON Schema for {validated} tool inputSchema/outputSchema definitions.",
    )


def _walk_provider_compat(tool_name: str, node: Any, path: str, issues: list[str]) -> None:
    if isinstance(node, dict):
        node_type = node.get("type")
        is_array = node_type == "array" or (isinstance(node_type, list) and "array" in node_type)
        if is_array and "items" not in node:
            issues.append(
                f"{tool_name}{path}: array schema missing 'items' "
                "(rejected by OpenAI/Anthropic/Gemini)"
            )
        for key, val in node.items():
            if isinstance(val, (dict, list)):
                _walk_provider_compat(tool_name, val, f"{path}.{key}", issues)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _walk_provider_compat(tool_name, item, f"{path}[{idx}]", issues)


async def check_provider_compat(ctx: RunContext) -> CheckResult:
    if "tools" not in ctx.capabilities or not ctx.tools:
        return _res(
            "tools.provider_compat", "skip", "No tools registered to check provider compatibility."
        )

    issues: list[str] = []
    for tool in ctx.tools:
        name = str(tool.get("name", "?"))
        schema = tool.get("inputSchema")
        if not isinstance(schema, dict):
            continue
        issues.extend(
            f"{name}: top-level {combinator!r} in inputSchema may be rejected by "
            "strict tool-calling APIs"
            for combinator in ("oneOf", "anyOf", "allOf")
            if combinator in schema
        )
        _walk_provider_compat(name, schema, ".inputSchema", issues)

    if issues:
        return _res(
            "tools.provider_compat",
            "fail",
            "; ".join(issues[:5]),
            details={"issues": issues},
        )
    return _res(
        "tools.provider_compat",
        "pass",
        f"All {len(ctx.tools)} tool schemas satisfy LLM provider JSON Schema subsets.",
    )


async def check_annotations_consistency(ctx: RunContext) -> CheckResult:
    if "tools" not in ctx.capabilities or not ctx.tools:
        return _res("tools.annotations", "skip", "No tools registered to check ToolAnnotations.")

    issues: list[str] = []
    annotated = 0
    for tool in ctx.tools:
        name = str(tool.get("name", "?"))
        ann = tool.get("annotations")
        if ann is None:
            continue
        annotated += 1
        if not isinstance(ann, dict):
            issues.append(f"{name}.annotations must be an object, got {type(ann).__name__}")
            continue
        issues.extend(
            f"{name}.annotations.{flag} must be boolean"
            for flag in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
            if flag in ann and ann[flag] is not None and not isinstance(ann[flag], bool)
        )

        if ann.get("readOnlyHint") is True and ann.get("destructiveHint") is True:
            issues.append(f"{name}: contradictory readOnlyHint=true and destructiveHint=true")
        elif ann.get("readOnlyHint") is True and name.lower().startswith(MUTATING_TOOL_PREFIXES):
            issues.append(f"{name}: mutating tool name marked readOnlyHint=true")

    if issues:
        return _res("tools.annotations", "fail", "; ".join(issues[:5]), details={"issues": issues})
    return _result_pass_annotations(len(ctx.tools), annotated)


def _result_pass_annotations(total_tools: int, annotated: int) -> CheckResult:
    return _res(
        "tools.annotations",
        "pass",
        f"Checked ToolAnnotations consistency ({annotated}/{total_tools} tools annotated).",
    )
