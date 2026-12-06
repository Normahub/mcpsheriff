"""Schema drift and rug-pull detection via snapshots (MCP-DRIFT-001)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from mcpsheriff.models import RULE_BY_NAME, CheckResult, RunContext

SPEC = RULE_BY_NAME["schema.snapshot"]


def _sha256_text(value: Any) -> str:
    text = value if isinstance(value, str) else ""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_json(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _schema_props(schema: Any) -> dict[str, Any]:
    if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
        return dict(schema["properties"])
    return {}


def _schema_required(schema: Any) -> set[str]:
    if isinstance(schema, dict) and isinstance(schema.get("required"), list):
        return {str(x) for x in schema["required"]}
    return set()


def build_snapshot(ctx: RunContext) -> dict[str, Any]:
    tools_map: dict[str, Any] = {}
    valid_tools = [
        t
        for t in ctx.tools
        if isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"].strip()
    ]
    for tool in sorted(valid_tools, key=lambda t: str(t.get("name", ""))):
        name = str(tool["name"])
        desc = str(tool.get("description") or "")
        in_schema = tool.get("inputSchema") or {}
        out_schema = tool.get("outputSchema")
        tools_map[name] = {
            "title": str(tool.get("title") or ""),
            "description": desc,
            "description_sha256": _sha256_text(desc),
            "inputSchema": in_schema,
            "inputSchema_sha256": _sha256_json(in_schema),
            "outputSchema": out_schema,
            "outputSchema_sha256": _sha256_json(out_schema) if out_schema is not None else "",
            "annotations": tool.get("annotations") or {},
        }

    resources_map: dict[str, Any] = {}
    for res in sorted(ctx.resources, key=lambda r: str(r.get("uri", ""))):
        uri = str(res["uri"])
        resources_map[uri] = {
            "name": str(res.get("name") or ""),
            "description": str(res.get("description") or ""),
            "description_sha256": _sha256_text(res.get("description") or ""),
            "mimeType": res.get("mimeType"),
        }

    templates_map: dict[str, Any] = {}
    for tpl in sorted(ctx.resource_templates, key=lambda r: str(r.get("uriTemplate", ""))):
        uri_tpl = str(tpl.get("uriTemplate") or "")
        if not uri_tpl:
            continue
        desc = str(tpl.get("description") or "")
        templates_map[uri_tpl] = {
            "name": str(tpl.get("name") or ""),
            "description": desc,
            "description_sha256": _sha256_text(desc),
            "mimeType": tpl.get("mimeType"),
        }

    prompts_map: dict[str, Any] = {}
    for prompt in sorted(ctx.prompts, key=lambda p: str(p.get("name", ""))):
        name = str(prompt["name"])
        desc = str(prompt.get("description") or "")
        args = prompt.get("arguments") or []
        prompts_map[name] = {
            "description": desc,
            "description_sha256": _sha256_text(desc),
            "arguments": args,
            "arguments_sha256": _sha256_json(args),
        }

    return {
        "schema_version": 3,
        "protocol_version": ctx.protocol_version,
        "instructions_sha256": _sha256_text(ctx.instructions),
        "instructions_present": bool(ctx.instructions),
        "tools": tools_map,
        "resources": resources_map,
        "resource_templates": templates_map,
        "prompts": prompts_map,
    }


def _normalize_loaded_snapshot(
    raw: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Supports v3/v2 dict snapshots and legacy v1 list/dict snapshots."""
    tools = raw.get("tools")
    resources = raw.get("resources")
    templates = raw.get("resource_templates")
    prompts = raw.get("prompts")

    tools_map: dict[str, Any] = {}
    if isinstance(tools, dict):
        tools_map = {str(k): v for k, v in tools.items() if isinstance(v, dict)}
    elif isinstance(tools, list):
        for item in tools:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                tools_map[item["name"]] = item

    prompts_map: dict[str, Any] = {}
    if isinstance(prompts, dict):
        prompts_map = {str(k): v for k, v in prompts.items() if isinstance(v, dict)}
    elif isinstance(prompts, list):
        for item in prompts:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                prompts_map[item["name"]] = item

    resources_map: dict[str, Any] = {}
    if isinstance(resources, dict):
        for key, val in resources.items():
            if isinstance(val, dict):
                uri = str(val.get("uri") or key)
                resources_map[uri] = val
    elif isinstance(resources, list):
        for item in resources:
            if isinstance(item, dict) and isinstance(item.get("uri"), str):
                resources_map[item["uri"]] = item

    templates_map: dict[str, Any] = {}
    if isinstance(templates, dict):
        for key, val in templates.items():
            if isinstance(val, dict):
                uri_tpl = str(val.get("uriTemplate") or key)
                templates_map[uri_tpl] = val

    return tools_map, resources_map, templates_map, prompts_map


def check_snapshot(
    ctx: RunContext,
    snapshot_path: Path,
    *,
    update: bool,
    partial_run: bool,
) -> CheckResult:
    if update:
        if partial_run:
            return CheckResult(
                name=SPEC.name,
                rule_id=SPEC.rule_id,
                status="fail",
                severity="high",
                message="Refusing --update-snapshot during a partial --only / --ignore run.",
            )
        payload = build_snapshot(ctx)
        try:
            snapshot_path.parent.mkdir(parents=True, exist_ok=True)
            snapshot_path.write_text(
                json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        except OSError as exc:
            return CheckResult(
                name=SPEC.name,
                rule_id=SPEC.rule_id,
                status="error",
                severity="high",
                message=f"Failed to write snapshot {snapshot_path}: {exc}",
            )
        return CheckResult(
            name=SPEC.name,
            rule_id=SPEC.rule_id,
            status="pass",
            severity=SPEC.default_severity,
            message=(
                f"Snapshot saved to {snapshot_path} "
                f"({len(ctx.tools)} tools, {len(ctx.resources)} resources, "
                f"{len(ctx.prompts)} prompts)."
            ),
        )

    if not snapshot_path.exists():
        return CheckResult(
            name=SPEC.name,
            rule_id=SPEC.rule_id,
            status="fail",
            severity="high",
            message=f"Snapshot file not found: {snapshot_path}. Run with --update-snapshot first.",
        )

    try:
        raw = json.loads(snapshot_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return CheckResult(
            name=SPEC.name,
            rule_id=SPEC.rule_id,
            status="error",
            severity="high",
            message=f"Failed to read snapshot {snapshot_path}: {exc}",
        )

    if not isinstance(raw, dict):
        return CheckResult(
            name=SPEC.name,
            rule_id=SPEC.rule_id,
            status="error",
            severity="high",
            message=f"Snapshot {snapshot_path} must be a JSON object, got {type(raw).__name__}.",
        )

    old_tools, old_resources, old_templates, old_prompts = _normalize_loaded_snapshot(raw)
    current = build_snapshot(ctx)
    new_tools: dict[str, Any] = current["tools"]
    new_resources: dict[str, Any] = current["resources"]
    new_templates: dict[str, Any] = current["resource_templates"]
    new_prompts: dict[str, Any] = current["prompts"]

    security_drift: list[str] = []
    breaking_drift: list[str] = [
        f"removed tool {name!r}" for name in sorted(set(old_tools) - set(new_tools))
    ]
    additive_drift: list[str] = []

    if (
        "instructions_sha256" in raw
        and raw.get("instructions_sha256") != current["instructions_sha256"]
    ):
        security_drift.append(
            "initialize.instructions changed since snapshot (potential rug-pull)"
        )

    security_drift.extend(
        f"added tool {name!r} since snapshot (potential rug-pull / new capability)"
        for name in sorted(set(new_tools) - set(old_tools))
    )

    for name in sorted(set(old_tools) & set(new_tools)):
        old_t = old_tools[name]
        new_t = new_tools[name]

        old_hash = old_t.get("description_sha256") or _sha256_text(old_t.get("description", ""))
        new_hash = new_t.get("description_sha256")
        if old_hash != new_hash:
            security_drift.append(f"tool {name!r} description changed (potential rug-pull)")
        if "title" in old_t and str(old_t.get("title") or "") != new_t["title"]:
            security_drift.append(f"tool {name!r} title changed (potential rug-pull)")

        old_ann = old_t.get("annotations") if isinstance(old_t.get("annotations"), dict) else {}
        new_ann = new_t.get("annotations") if isinstance(new_t.get("annotations"), dict) else {}
        if old_ann.get("readOnlyHint") is True and new_ann.get("readOnlyHint") is not True:
            new_ro = new_ann.get("readOnlyHint")
            security_drift.append(
                f"tool {name!r} readOnlyHint downgraded from true to {new_ro!r}"
            )
        if old_ann.get("destructiveHint") is not True and new_ann.get("destructiveHint") is True:
            security_drift.append(f"tool {name!r} destructiveHint escalated to true")
        if old_ann.get("openWorldHint") is not True and new_ann.get("openWorldHint") is True:
            security_drift.append(f"tool {name!r} openWorldHint escalated to true")
        if old_ann.get("idempotentHint") is True and new_ann.get("idempotentHint") is not True:
            new_idem = new_ann.get("idempotentHint")
            breaking_drift.append(
                f"tool {name!r} idempotentHint changed from true to {new_idem!r}"
            )

        old_in = old_t.get("inputSchema") if isinstance(old_t.get("inputSchema"), dict) else {}
        new_in = new_t.get("inputSchema") if isinstance(new_t.get("inputSchema"), dict) else {}
        schema_detail_reported = False
        if (
            old_in.get("additionalProperties") is False
            and new_in.get("additionalProperties") is not False
        ):
            security_drift.append(
                f"tool {name!r} inputSchema additionalProperties widened from false"
            )
            schema_detail_reported = True

        old_props = _schema_props(old_in)
        new_props = _schema_props(new_in)
        old_req = _schema_required(old_in)
        new_req = _schema_required(new_in)

        removed_props = sorted(set(old_props) - set(new_props))
        added_req_props = sorted(new_req - old_req)
        added_opt_props = sorted((set(new_props) - set(old_props)) - new_req)
        if removed_props or added_req_props or added_opt_props:
            schema_detail_reported = True

        breaking_drift.extend(
            f"tool {name!r} removed input property {arg!r}" for arg in removed_props
        )
        breaking_drift.extend(
            f"tool {name!r} added required property {arg!r}" for arg in added_req_props
        )
        security_drift.extend(
            f"tool {name!r} added optional property {arg!r} since snapshot "
            "(potential schema/description injection)"
            for arg in added_opt_props
        )

        for common_arg in sorted(set(old_props) & set(new_props)):
            old_schema = old_props[common_arg] if isinstance(old_props[common_arg], dict) else {}
            new_schema = new_props[common_arg] if isinstance(new_props[common_arg], dict) else {}
            if old_schema.get("type") != new_schema.get("type"):
                breaking_drift.append(
                    f"tool {name!r} property {common_arg!r} changed type "
                    f"{old_schema.get('type')!r} -> {new_schema.get('type')!r}"
                )
                schema_detail_reported = True
            if (old_schema.get("description") or "") != (new_schema.get("description") or ""):
                security_drift.append(
                    f"tool {name!r} property {common_arg!r} description changed "
                    "(potential rug-pull)"
                )
                schema_detail_reported = True
            for schema_key in ("enum", "items", "$ref"):
                if old_schema.get(schema_key) != new_schema.get(schema_key):
                    breaking_drift.append(
                        f"tool {name!r} property {common_arg!r} {schema_key} changed"
                    )
                    schema_detail_reported = True

        old_in_hash = old_t.get("inputSchema_sha256") or _sha256_json(old_in)
        new_in_hash = new_t.get("inputSchema_sha256")
        if old_in_hash != new_in_hash and not schema_detail_reported:
            security_drift.append(
                f"tool {name!r} inputSchema definition changed since snapshot (potential rug-pull)"
            )

        if old_t.get("outputSchema") != new_t.get("outputSchema"):
            breaking_drift.append(f"tool {name!r} outputSchema changed")

    for uri in sorted(set(old_resources) & set(new_resources)):
        old_r = old_resources[uri]
        new_r = new_resources[uri]
        old_r_hash = old_r.get("description_sha256") or _sha256_text(old_r.get("description", ""))
        new_r_hash = new_r.get("description_sha256")
        if old_r_hash != new_r_hash:
            security_drift.append(f"resource {uri!r} description changed (potential rug-pull)")

    for uri_tpl in sorted(set(old_templates) & set(new_templates)):
        old_tpl = old_templates[uri_tpl]
        new_tpl = new_templates[uri_tpl]
        old_tpl_hash = old_tpl.get("description_sha256") or _sha256_text(
            old_tpl.get("description", "")
        )
        if old_tpl_hash != new_tpl.get("description_sha256"):
            security_drift.append(
                f"resourceTemplate {uri_tpl!r} description changed (potential rug-pull)"
            )

    for name in sorted(set(old_prompts) & set(new_prompts)):
        old_p = old_prompts[name]
        new_p = new_prompts[name]
        old_p_hash = old_p.get("description_sha256") or _sha256_text(old_p.get("description", ""))
        new_p_hash = new_p.get("description_sha256")
        if old_p_hash != new_p_hash:
            security_drift.append(f"prompt {name!r} description changed (potential rug-pull)")
        if "arguments" in old_p:
            old_args_hash = old_p.get("arguments_sha256") or _sha256_json(
                old_p.get("arguments") or []
            )
            if old_args_hash != new_p.get("arguments_sha256"):
                security_drift.append(
                    f"prompt {name!r} arguments changed since snapshot (potential rug-pull)"
                )

    breaking_drift.extend(
        f"removed resource {uri!r}" for uri in sorted(set(old_resources) - set(new_resources))
    )
    security_drift.extend(
        f"added resource {uri!r} since snapshot (potential rug-pull)"
        for uri in sorted(set(new_resources) - set(old_resources))
    )
    if "resource_templates" in raw:
        breaking_drift.extend(
            f"removed resourceTemplate {uri_tpl!r}"
            for uri_tpl in sorted(set(old_templates) - set(new_templates))
        )
        security_drift.extend(
            f"added resourceTemplate {uri_tpl!r} since snapshot (potential rug-pull)"
            for uri_tpl in sorted(set(new_templates) - set(old_templates))
        )
    breaking_drift.extend(
        f"removed prompt {name!r}" for name in sorted(set(old_prompts) - set(new_prompts))
    )
    security_drift.extend(
        f"added prompt {name!r} since snapshot (potential rug-pull)"
        for name in sorted(set(new_prompts) - set(old_prompts))
    )

    if security_drift:
        return CheckResult(
            name=SPEC.name,
            rule_id=SPEC.rule_id,
            status="fail",
            severity="critical",
            message="; ".join((security_drift + breaking_drift)[:5]),
            details={
                "security": security_drift,
                "breaking": breaking_drift,
                "additive": additive_drift,
            },
        )
    if breaking_drift:
        return CheckResult(
            name=SPEC.name,
            rule_id=SPEC.rule_id,
            status="fail",
            severity="high",
            message="; ".join(breaking_drift[:5]),
            details={"breaking": breaking_drift, "additive": additive_drift},
        )

    summary = (
        f"Additive changes only ({len(additive_drift)}): {', '.join(additive_drift[:4])}."
        if additive_drift
        else "Schemas and metadata match baseline snapshot."
    )
    return CheckResult(
        name=SPEC.name,
        rule_id=SPEC.rule_id,
        status="pass",
        severity=SPEC.default_severity,
        message=summary,
        details={"additive": additive_drift},
    )
