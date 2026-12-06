"""SARIF 2.1.0 reporter for GitHub Code Scanning integration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcpsheriff import __version__
from mcpsheriff.compliance import compliance_dict, sarif_tags_for_rule
from mcpsheriff.models import RULE_SPECS, RunReport, Severity
from mcpsheriff.policy import POLICY_RULES
from mcpsheriff.security.sanitize import SecretRedactor, strip_terminal_escapes

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"


def _sarif_level(severity: Severity) -> str:
    if severity in ("critical", "high"):
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def render_sarif(report: RunReport, redactor: SecretRedactor) -> dict[str, Any]:
    rules = [
        {
            "id": spec.rule_id,
            "name": spec.name,
            "shortDescription": {"text": spec.title},
            "helpUri": spec.help_uri,
            "defaultConfiguration": {"level": _sarif_level(spec.default_severity)},
            "properties": {
                "category": spec.category,
                "tags": sarif_tags_for_rule(spec.rule_id),
                "compliance": compliance_dict(spec.rule_id),
                "security-severity": (
                    "9.0"
                    if spec.default_severity == "critical"
                    else "7.5"
                    if spec.default_severity == "high"
                    else "5.0"
                ),
            },
        }
        for spec in (*RULE_SPECS, *POLICY_RULES)
    ]

    sarif_results: list[dict[str, Any]] = []
    for item in report.results:
        if item.status not in ("fail", "error"):
            continue
        clean_msg = strip_terminal_escapes(redactor.redact(item.message))
        sarif_results.append(
            {
                "ruleId": item.rule_id,
                "level": "error" if item.status == "error" else _sarif_level(item.severity),
                "message": {"text": f"[{item.name}] {clean_msg}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": "mcp-server",
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "check": item.name,
                    "severity": item.severity,
                    "status": item.status,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcpsheriff",
                        "version": __version__,
                        "informationUri": "https://github.com/normahubcc/mcpsheriff",
                        "rules": rules,
                    }
                },
                "originalUriBaseIds": {
                    "%SRCROOT%": {"uri": "file:///./"},
                },
                "results": sarif_results,
            }
        ],
    }


def write_sarif(path: Path, report: RunReport, redactor: SecretRedactor) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = render_sarif(report, redactor)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
