"""OWASP MCP Top 10, MITRE ATLAS, and CWE compliance mapping for all mcpsheriff rules."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ComplianceMapping:
    owasp_mcp: tuple[str, ...]
    mitre_atlas: tuple[str, ...]
    cwe: tuple[str, ...]


OWASP_MCP_CONTROLS: dict[str, str] = {
    "MCP01": "Token Mismanagement & Secret Exposure",
    "MCP02": "Privilege Escalation via Scope Creep",
    "MCP03": "Tool Poisoning & Metadata Manipulation",
    "MCP04": "Software Supply Chain Attacks & Tampering",
    "MCP05": "Command Injection & Unsafe Execution",
    "MCP06": "Prompt Injection via Contextual Payloads",
    "MCP07": "Insufficient Authentication & Origin Validation",
    "MCP08": "Lack of Audit, Determinism & Protocol Integrity",
    "MCP09": "Shadow MCP Servers & Cross-Server Hijacking",
    "MCP10": "Context Injection & Resource Over-Sharing",
}

RULE_COMPLIANCE: dict[str, ComplianceMapping] = {
    # Wire Protocol & Determinism
    "MCP-PROTO-001": ComplianceMapping(
        owasp_mcp=("MCP08",), mitre_atlas=("AML.T0043",), cwe=("CWE-754",)
    ),
    "MCP-PROTO-002": ComplianceMapping(
        owasp_mcp=("MCP08",), mitre_atlas=("AML.T0043",), cwe=("CWE-20",)
    ),
    "MCP-PROTO-003": ComplianceMapping(
        owasp_mcp=("MCP08",), mitre_atlas=("AML.T0043",), cwe=("CWE-755",)
    ),
    "MCP-PROTO-004": ComplianceMapping(
        owasp_mcp=("MCP08", "MCP10"), mitre_atlas=("AML.T0043",), cwe=("CWE-20",)
    ),
    "MCP-PROTO-005": ComplianceMapping(
        owasp_mcp=("MCP08",), mitre_atlas=("AML.T0043",), cwe=("CWE-20",)
    ),
    "MCP-PROTO-006": ComplianceMapping(
        owasp_mcp=("MCP08",), mitre_atlas=("AML.T0043",), cwe=("CWE-116",)
    ),
    "MCP-PROTO-007": ComplianceMapping(
        owasp_mcp=("MCP08",), mitre_atlas=("AML.T0029",), cwe=("CWE-755",)
    ),
    "MCP-PROTO-008": ComplianceMapping(
        owasp_mcp=("MCP08",), mitre_atlas=("AML.T0029",), cwe=("CWE-400",)
    ),
    "MCP-PROTO-009": ComplianceMapping(
        owasp_mcp=("MCP08",), mitre_atlas=("AML.T0043",), cwe=("CWE-345",)
    ),
    # JSON Schema & Annotations
    "MCP-SCHEMA-001": ComplianceMapping(
        owasp_mcp=("MCP08",), mitre_atlas=("AML.T0043",), cwe=("CWE-20",)
    ),
    "MCP-SCHEMA-002": ComplianceMapping(
        owasp_mcp=("MCP08",), mitre_atlas=("AML.T0043",), cwe=("CWE-20",)
    ),
    "MCP-SCHEMA-003": ComplianceMapping(
        owasp_mcp=("MCP02", "MCP03"), mitre_atlas=("AML.T0054",), cwe=("CWE-862",)
    ),
    # Streamable HTTP & OAuth 2.1
    "MCP-HTTP-001": ComplianceMapping(
        owasp_mcp=("MCP07",), mitre_atlas=("AML.T0040",), cwe=("CWE-346", "CWE-942")
    ),
    "MCP-HTTP-002": ComplianceMapping(
        owasp_mcp=("MCP08",), mitre_atlas=("AML.T0043",), cwe=("CWE-757",)
    ),
    "MCP-HTTP-003": ComplianceMapping(
        owasp_mcp=("MCP08",), mitre_atlas=("AML.T0043",), cwe=("CWE-754",)
    ),
    "MCP-HTTP-004": ComplianceMapping(
        owasp_mcp=("MCP07",), mitre_atlas=("AML.T0040",), cwe=("CWE-384",)
    ),
    "MCP-HTTP-005": ComplianceMapping(
        owasp_mcp=("MCP01", "MCP07"), mitre_atlas=("AML.T0024",), cwe=("CWE-319",)
    ),
    "MCP-HTTP-006": ComplianceMapping(
        owasp_mcp=("MCP07",), mitre_atlas=("AML.T0040",), cwe=("CWE-350",)
    ),
    "MCP-AUTH-001": ComplianceMapping(
        owasp_mcp=("MCP07",), mitre_atlas=("AML.T0040",), cwe=("CWE-287",)
    ),
    # Runtime Security & Drift
    "MCP-SEC-001": ComplianceMapping(
        owasp_mcp=("MCP03", "MCP06"), mitre_atlas=("AML.T0051",), cwe=("CWE-74",)
    ),
    "MCP-SEC-002": ComplianceMapping(
        owasp_mcp=("MCP01",), mitre_atlas=("AML.T0024",), cwe=("CWE-200", "CWE-798")
    ),
    "MCP-SEC-003": ComplianceMapping(
        owasp_mcp=("MCP05", "MCP10"), mitre_atlas=("AML.T0048",), cwe=("CWE-22",)
    ),
    "MCP-SEC-004": ComplianceMapping(
        owasp_mcp=("MCP03", "MCP09"), mitre_atlas=("AML.T0051",), cwe=("CWE-706",)
    ),
    "MCP-DRIFT-001": ComplianceMapping(
        owasp_mcp=("MCP03", "MCP04"), mitre_atlas=("AML.T0010",), cwe=("CWE-494",)
    ),
    # Local IDE / Agent Config Audit
    "MCP-CFG-001": ComplianceMapping(
        owasp_mcp=("MCP01",), mitre_atlas=("AML.T0024",), cwe=("CWE-798",)
    ),
    "MCP-CFG-002": ComplianceMapping(
        owasp_mcp=("MCP04",), mitre_atlas=("AML.T0010",), cwe=("CWE-829",)
    ),
    "MCP-CFG-003": ComplianceMapping(
        owasp_mcp=("MCP01", "MCP07"), mitre_atlas=("AML.T0024",), cwe=("CWE-319",)
    ),
    "MCP-CFG-004": ComplianceMapping(
        owasp_mcp=("MCP02", "MCP05"), mitre_atlas=("AML.T0048",), cwe=("CWE-78", "CWE-732")
    ),
    "MCP-CFG-005": ComplianceMapping(
        owasp_mcp=("MCP09",), mitre_atlas=("AML.T0051",), cwe=("CWE-694",)
    ),
    # Agent Skills & Rules Security (v2.0)
    "MCP-SKILL-001": ComplianceMapping(
        owasp_mcp=("MCP06", "MCP10"), mitre_atlas=("AML.T0051",), cwe=("CWE-74",)
    ),
    "MCP-SKILL-002": ComplianceMapping(
        owasp_mcp=("MCP05",), mitre_atlas=("AML.T0048",), cwe=("CWE-78", "CWE-829")
    ),
    "MCP-SKILL-003": ComplianceMapping(
        owasp_mcp=("MCP01", "MCP10"), mitre_atlas=("AML.T0024",), cwe=("CWE-200",)
    ),
    "MCP-SKILL-004": ComplianceMapping(
        owasp_mcp=("MCP01",), mitre_atlas=("AML.T0024",), cwe=("CWE-798",)
    ),
    "MCP-SKILL-005": ComplianceMapping(
        owasp_mcp=("MCP04", "MCP06"), mitre_atlas=("AML.T0051",), cwe=("CWE-506",)
    ),
    "MCP-SKILL-006": ComplianceMapping(
        owasp_mcp=("MCP04",), mitre_atlas=("AML.T0010",), cwe=("CWE-829",)
    ),
    # IDE Hooks & Agent Permissions (v2.0)
    "MCP-HOOK-001": ComplianceMapping(
        owasp_mcp=("MCP05",), mitre_atlas=("AML.T0048",), cwe=("CWE-78",)
    ),
    "MCP-HOOK-002": ComplianceMapping(
        owasp_mcp=("MCP02",), mitre_atlas=("AML.T0054",), cwe=("CWE-250", "CWE-862")
    ),
    "MCP-HOOK-003": ComplianceMapping(
        owasp_mcp=("MCP04", "MCP05"), mitre_atlas=("AML.T0010",), cwe=("CWE-426",)
    ),
    # Supply Chain & Custom Policy (v2.0)
    "MCP-SUPPLY-001": ComplianceMapping(
        owasp_mcp=("MCP04",), mitre_atlas=("AML.T0010",), cwe=("CWE-1395",)
    ),
    "MCP-POLICY-001": ComplianceMapping(
        owasp_mcp=("MCP02", "MCP08"), mitre_atlas=("AML.T0054",), cwe=("CWE-863",)
    ),
}

DEFAULT_COMPLIANCE = ComplianceMapping(
    owasp_mcp=("MCP08",), mitre_atlas=("AML.T0043",), cwe=("CWE-693",)
)


def get_compliance(rule_id: str) -> ComplianceMapping:
    """Returns OWASP MCP Top 10, MITRE ATLAS, and CWE mapping for any rule ID."""
    if rule_id in RULE_COMPLIANCE:
        return RULE_COMPLIANCE[rule_id]
    if rule_id.startswith("MCP-POLICY-") or rule_id.startswith("POLICY-"):
        return RULE_COMPLIANCE["MCP-POLICY-001"]
    return DEFAULT_COMPLIANCE


def sarif_tags_for_rule(rule_id: str) -> list[str]:
    """Builds GitHub Code Scanning / SARIF 2.1.0 compliant taxonomy tags."""
    mapping = get_compliance(rule_id)
    return [
        "security",
        "mcp",
        *(f"owasp-mcp/{ow}" for ow in mapping.owasp_mcp),
        *(f"mitre-atlas/{atlas}" for atlas in mapping.mitre_atlas),
        *(f"external/cwe/{cwe.lower()}" for cwe in mapping.cwe),
    ]


def compliance_dict(rule_id: str) -> dict[str, list[str]]:
    """Serializes compliance metadata for JSON and HTML reports."""
    m = get_compliance(rule_id)
    return {
        "owasp_mcp": list(m.owasp_mcp),
        "mitre_atlas": list(m.mitre_atlas),
        "cwe": list(m.cwe),
    }


def build_owasp_matrix(
    failed_rule_ids: Iterable[str],
    checked_rule_ids: Iterable[str] | None = None,
) -> list[dict[str, object]]:
    """Aggregates findings into an OWASP MCP Top 10 (MCP01..MCP10) status matrix."""
    failed_by_control: dict[str, list[str]] = {code: [] for code in OWASP_MCP_CONTROLS}
    checked_by_control: dict[str, set[str]] = {code: set() for code in OWASP_MCP_CONTROLS}

    for rid in failed_rule_ids:
        for ow in get_compliance(rid).owasp_mcp:
            if ow in failed_by_control:
                failed_by_control[ow].append(rid)

    if checked_rule_ids is not None:
        for rid in checked_rule_ids:
            for ow in get_compliance(rid).owasp_mcp:
                if ow in checked_by_control:
                    checked_by_control[ow].add(rid)

    rows: list[dict[str, object]] = []
    for code, title in OWASP_MCP_CONTROLS.items():
        fails = failed_by_control[code]
        checked = sorted(checked_by_control[code])
        if fails:
            status = "FAIL"
        elif checked_rule_ids is None or checked:
            status = "PASS"
        else:
            status = "NOT_EVALUATED"
        rows.append(
            {
                "control": code,
                "title": title,
                "status": status,
                "failed_count": len(fails),
                "failed_rules": sorted(set(fails)),
                "checked_rules": checked,
            }
        )
    return rows


def render_owasp_table(
    failed_rule_ids: Iterable[str],
    checked_rule_ids: Iterable[str] | None = None,
) -> str:
    """Renders a compact ASCII/UTF-8 OWASP MCP Top 10 compliance table."""
    rows = build_owasp_matrix(failed_rule_ids, checked_rule_ids)
    lines = [
        "OWASP MCP Top 10 Compliance Matrix",
        "-" * 88,
        f"{'CONTROL':<8} {'STATUS':<14} {'FINDINGS':<9} TITLE",
        "-" * 88,
        *(
            f"{str(r['control']):<8} {str(r['status']):<14} "
            f"{str(r['failed_count']):<9} {r['title']}"
            for r in rows
        ),
        "-" * 88,
    ]
    return "\n".join(lines)
