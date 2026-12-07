"""OWASP MCP Top 10, MITRE ATLAS, CWE, and NIST AI RMF compliance mapping for MCP rules."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ComplianceMapping:
    owasp_mcp: tuple[str, ...]
    mitre_atlas: tuple[str, ...]
    cwe: tuple[str, ...]
    nist_ai_rmf: tuple[str, ...] = ()


OWASP_MCP_CONTROLS: dict[str, str] = {
    "MCP01": "Token Mismanagement & Secret Exposure",
    "MCP02": "Privilege Escalation via Scope Creep",
    "MCP03": "Tool Poisoning & Metadata Manipulation",
    "MCP04": "Software Supply Chain Attacks & Tampering",
    "MCP05": "Command Injection & Unsafe Execution",
    "MCP06": "Prompt Injection via Contextual Payloads",
    "MCP07": "Insufficient Authentication & Origin Validation",
    "MCP08": "Lack of Audit and Telemetry",
    "MCP09": "Shadow MCP Servers & Cross-Server Hijacking",
    "MCP10": "Context Injection & Resource Over-Sharing",
}

NIST_AI_RMF_SUBCATEGORIES: dict[str, str] = {
    "GOVERN 1.2": (
        "Trustworthy AI characteristics are integrated into policies, processes, and procedures"
    ),
    "GOVERN 1.4": (
        "The risk management process and its outcomes are established through transparent "
        "policies, procedures, and other controls"
    ),
    "GOVERN 1.5": (
        "Ongoing monitoring and periodic review of the risk management process and its outcomes "
        "are planned"
    ),
    "GOVERN 6.1": (
        "Policies and procedures are in place to address AI risks and benefits arising from "
        "third-party software and data"
    ),
    "GOVERN 6.2": (
        "Contingency processes are in place to handle failures or incidents in third-party data "
        "or AI systems"
    ),
    "MAP 1.5": "Organizational risk tolerances are determined and documented",
    "MAP 2.1": (
        "Roles and responsibilities and lines of communication related to mapping, measuring, "
        "and managing AI risks are documented"
    ),
    "MAP 5.1": (
        "Likely impacts of the AI system on individuals, groups, communities, organizations, "
        "and society are identified and documented"
    ),
    "MEASURE 2.6": "The AI system is evaluated regularly for safety risks",
    "MEASURE 2.7": "The AI system's security and resilience are evaluated and documented",
    "MEASURE 2.10": "Privacy risk of the AI system is examined and documented",
    "MEASURE 3.1": "Approaches for tracking identified AI risks over time are in place",
    "MANAGE 1.3": "Responses to high-priority risks are planned, prepared, and documented",
    "MANAGE 2.2": "Mechanisms are in place and applied to sustain the value of deployed AI systems",
    "MANAGE 2.3": (
        "Procedures are followed to respond to and recover from a previously unknown risk or "
        "incident"
    ),
    "MANAGE 4.1": (
        "Post-deployment AI system monitoring plans are implemented, including mechanisms for "
        "capturing and evaluating input from users and other relevant stakeholders"
    ),
}

RULE_COMPLIANCE: dict[str, ComplianceMapping] = {
    # Wire Protocol & Determinism (conformance rules — no fabricated OWASP/ATLAS mappings)
    "MCP-PROTO-001": ComplianceMapping(
        owasp_mcp=(),
        mitre_atlas=(),
        cwe=("CWE-754",),
        nist_ai_rmf=("MEASURE 2.6", "MEASURE 2.7"),
    ),
    "MCP-PROTO-002": ComplianceMapping(
        owasp_mcp=(),
        mitre_atlas=(),
        cwe=("CWE-20",),
        nist_ai_rmf=("MEASURE 2.6", "MEASURE 2.7"),
    ),
    "MCP-PROTO-003": ComplianceMapping(
        owasp_mcp=(),
        mitre_atlas=(),
        cwe=("CWE-755",),
        nist_ai_rmf=("MEASURE 2.7",),
    ),
    "MCP-PROTO-004": ComplianceMapping(
        owasp_mcp=("MCP10",),
        mitre_atlas=(),
        cwe=("CWE-20",),
        nist_ai_rmf=("MEASURE 2.6", "MEASURE 2.10"),
    ),
    "MCP-PROTO-005": ComplianceMapping(
        owasp_mcp=(),
        mitre_atlas=(),
        cwe=("CWE-20",),
        nist_ai_rmf=("MEASURE 2.6",),
    ),
    "MCP-PROTO-006": ComplianceMapping(
        owasp_mcp=(),
        mitre_atlas=(),
        cwe=("CWE-116",),
        nist_ai_rmf=("MEASURE 2.7",),
    ),
    "MCP-PROTO-007": ComplianceMapping(
        owasp_mcp=(),
        mitre_atlas=(),
        cwe=("CWE-755",),
        nist_ai_rmf=("MEASURE 2.6", "MEASURE 2.7"),
    ),
    "MCP-PROTO-008": ComplianceMapping(
        owasp_mcp=(),
        mitre_atlas=(),
        cwe=("CWE-400",),
        nist_ai_rmf=("MEASURE 2.6",),
    ),
    "MCP-PROTO-009": ComplianceMapping(
        owasp_mcp=(),
        mitre_atlas=(),
        cwe=("CWE-345",),
        nist_ai_rmf=("MEASURE 2.6", "MEASURE 3.1"),
    ),
    # JSON Schema & Annotations
    "MCP-SCHEMA-001": ComplianceMapping(
        owasp_mcp=(),
        mitre_atlas=(),
        cwe=("CWE-20",),
        nist_ai_rmf=("MEASURE 2.7",),
    ),
    "MCP-SCHEMA-002": ComplianceMapping(
        owasp_mcp=(),
        mitre_atlas=(),
        cwe=("CWE-20",),
        nist_ai_rmf=("MEASURE 2.6",),
    ),
    "MCP-SCHEMA-003": ComplianceMapping(
        owasp_mcp=("MCP02", "MCP03"),
        mitre_atlas=(),
        cwe=("CWE-862",),
        nist_ai_rmf=("MAP 1.5", "MEASURE 2.7"),
    ),
    # Streamable HTTP & OAuth 2.1
    "MCP-HTTP-001": ComplianceMapping(
        owasp_mcp=("MCP07",),
        mitre_atlas=(),
        cwe=("CWE-346", "CWE-942"),
        nist_ai_rmf=("MEASURE 2.7",),
    ),
    "MCP-HTTP-002": ComplianceMapping(
        owasp_mcp=(),
        mitre_atlas=(),
        cwe=("CWE-757",),
        nist_ai_rmf=("MEASURE 2.7",),
    ),
    "MCP-HTTP-003": ComplianceMapping(
        owasp_mcp=(),
        mitre_atlas=(),
        cwe=("CWE-754",),
        nist_ai_rmf=("MEASURE 2.6",),
    ),
    "MCP-HTTP-004": ComplianceMapping(
        owasp_mcp=("MCP07",),
        mitre_atlas=(),
        cwe=("CWE-384",),
        nist_ai_rmf=("MEASURE 2.7",),
    ),
    "MCP-HTTP-005": ComplianceMapping(
        owasp_mcp=("MCP01", "MCP07"),
        mitre_atlas=(),
        cwe=("CWE-319",),
        nist_ai_rmf=("MEASURE 2.7", "MEASURE 2.10"),
    ),
    "MCP-HTTP-006": ComplianceMapping(
        owasp_mcp=("MCP07",),
        mitre_atlas=(),
        cwe=("CWE-350",),
        nist_ai_rmf=("MEASURE 2.7",),
    ),
    "MCP-AUTH-001": ComplianceMapping(
        owasp_mcp=("MCP07",),
        mitre_atlas=(),
        cwe=("CWE-287",),
        nist_ai_rmf=("GOVERN 1.2", "MEASURE 2.7"),
    ),
    # Runtime Security & Drift
    "MCP-SEC-001": ComplianceMapping(
        owasp_mcp=("MCP03", "MCP06"),
        mitre_atlas=("AML.T0051",),
        cwe=("CWE-74",),
        nist_ai_rmf=("MEASURE 2.7", "MANAGE 2.3"),
    ),
    "MCP-SEC-002": ComplianceMapping(
        owasp_mcp=("MCP01",),
        mitre_atlas=(),
        cwe=("CWE-200", "CWE-798"),
        nist_ai_rmf=("MEASURE 2.10", "MANAGE 2.3"),
    ),
    "MCP-SEC-003": ComplianceMapping(
        owasp_mcp=("MCP05", "MCP10"),
        mitre_atlas=(),
        cwe=("CWE-22",),
        nist_ai_rmf=("MEASURE 2.7", "MANAGE 2.3"),
    ),
    "MCP-SEC-004": ComplianceMapping(
        owasp_mcp=("MCP03", "MCP09"),
        mitre_atlas=("AML.T0051",),
        cwe=("CWE-706",),
        nist_ai_rmf=("MAP 5.1", "MEASURE 2.7"),
    ),
    "MCP-DRIFT-001": ComplianceMapping(
        owasp_mcp=("MCP03", "MCP04"),
        mitre_atlas=("AML.T0010",),
        cwe=("CWE-494",),
        nist_ai_rmf=("GOVERN 6.1", "MEASURE 3.1", "MANAGE 4.1"),
    ),
    # Local IDE / Agent Config Audit
    "MCP-CFG-000": ComplianceMapping(
        owasp_mcp=(),
        mitre_atlas=(),
        cwe=("CWE-20",),
        nist_ai_rmf=("MEASURE 3.1",),
    ),
    "MCP-CFG-001": ComplianceMapping(
        owasp_mcp=("MCP01",),
        mitre_atlas=(),
        cwe=("CWE-798",),
        nist_ai_rmf=("GOVERN 1.2", "MEASURE 2.10"),
    ),
    "MCP-CFG-002": ComplianceMapping(
        owasp_mcp=("MCP04",),
        mitre_atlas=("AML.T0010",),
        cwe=("CWE-829",),
        nist_ai_rmf=("GOVERN 6.1", "GOVERN 6.2"),
    ),
    "MCP-CFG-003": ComplianceMapping(
        owasp_mcp=("MCP01", "MCP07"),
        mitre_atlas=(),
        cwe=("CWE-319",),
        nist_ai_rmf=("MEASURE 2.7", "MEASURE 2.10"),
    ),
    "MCP-CFG-004": ComplianceMapping(
        owasp_mcp=("MCP02", "MCP05"),
        mitre_atlas=(),
        cwe=("CWE-78", "CWE-732"),
        nist_ai_rmf=("MAP 1.5", "MEASURE 2.7"),
    ),
    "MCP-CFG-005": ComplianceMapping(
        owasp_mcp=("MCP09",),
        mitre_atlas=("AML.T0051",),
        cwe=("CWE-694",),
        nist_ai_rmf=("MAP 2.1", "MEASURE 2.7"),
    ),
    # Agent Skills & Rules Security (v2.0)
    "MCP-SKILL-001": ComplianceMapping(
        owasp_mcp=("MCP06", "MCP10"),
        mitre_atlas=("AML.T0051",),
        cwe=("CWE-74",),
        nist_ai_rmf=("MEASURE 2.7", "MANAGE 2.3"),
    ),
    "MCP-SKILL-002": ComplianceMapping(
        owasp_mcp=("MCP05",),
        mitre_atlas=(),
        cwe=("CWE-78", "CWE-829"),
        nist_ai_rmf=("MEASURE 2.7", "MANAGE 2.3"),
    ),
    "MCP-SKILL-003": ComplianceMapping(
        owasp_mcp=("MCP01", "MCP10"),
        mitre_atlas=(),
        cwe=("CWE-200",),
        nist_ai_rmf=("MEASURE 2.10", "MANAGE 2.3"),
    ),
    "MCP-SKILL-004": ComplianceMapping(
        owasp_mcp=("MCP01",),
        mitre_atlas=(),
        cwe=("CWE-798",),
        nist_ai_rmf=("GOVERN 1.2", "MEASURE 2.10"),
    ),
    "MCP-SKILL-005": ComplianceMapping(
        owasp_mcp=("MCP04", "MCP06"),
        mitre_atlas=("AML.T0051",),
        cwe=("CWE-506",),
        nist_ai_rmf=("MEASURE 2.7", "MANAGE 2.3"),
    ),
    "MCP-SKILL-006": ComplianceMapping(
        owasp_mcp=("MCP04",),
        mitre_atlas=("AML.T0010",),
        cwe=("CWE-829",),
        nist_ai_rmf=("GOVERN 6.1", "GOVERN 6.2"),
    ),
    # IDE Hooks & Agent Permissions (v2.0)
    "MCP-HOOK-001": ComplianceMapping(
        owasp_mcp=("MCP05",),
        mitre_atlas=(),
        cwe=("CWE-78",),
        nist_ai_rmf=("MEASURE 2.7", "MANAGE 2.3"),
    ),
    "MCP-HOOK-002": ComplianceMapping(
        owasp_mcp=("MCP02",),
        mitre_atlas=(),
        cwe=("CWE-250", "CWE-862"),
        nist_ai_rmf=("MAP 1.5", "MEASURE 2.7"),
    ),
    "MCP-HOOK-003": ComplianceMapping(
        owasp_mcp=("MCP04", "MCP05"),
        mitre_atlas=("AML.T0010",),
        cwe=("CWE-426",),
        nist_ai_rmf=("GOVERN 6.1", "MEASURE 2.7"),
    ),
    # Supply Chain & Custom Policy (v2.0)
    "MCP-SUPPLY-001": ComplianceMapping(
        owasp_mcp=("MCP04",),
        mitre_atlas=("AML.T0010",),
        cwe=("CWE-1395",),
        nist_ai_rmf=("GOVERN 6.1", "GOVERN 6.2", "MANAGE 1.3"),
    ),
    "MCP-POLICY-001": ComplianceMapping(
        owasp_mcp=("MCP02", "MCP08"),
        mitre_atlas=(),
        cwe=("CWE-863",),
        nist_ai_rmf=("GOVERN 1.4", "MANAGE 1.3"),
    ),
}

DEFAULT_COMPLIANCE = ComplianceMapping(
    owasp_mcp=(), mitre_atlas=(), cwe=("CWE-693",), nist_ai_rmf=("GOVERN 1.4",)
)


def get_compliance(rule_id: str) -> ComplianceMapping:
    """Returns OWASP MCP Top 10, MITRE ATLAS, CWE, and NIST AI RMF mappings for a rule."""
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
        *(f"nist-ai-rmf/{sub.lower().replace(' ', '-')}" for sub in mapping.nist_ai_rmf),
    ]


def compliance_dict(rule_id: str) -> dict[str, list[str]]:
    """Serializes compliance metadata for JSON and HTML reports."""
    m = get_compliance(rule_id)
    return {
        "owasp_mcp": list(m.owasp_mcp),
        "mitre_atlas": list(m.mitre_atlas),
        "cwe": list(m.cwe),
        "nist_ai_rmf": list(m.nist_ai_rmf),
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
        elif checked_rule_ids is not None and checked:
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


def build_nist_ai_rmf_matrix(
    failed_rule_ids: Iterable[str],
    checked_rule_ids: Iterable[str] | None = None,
) -> list[dict[str, object]]:
    """Aggregates findings into a NIST AI RMF 1.0 subcategory status matrix."""
    failed_by_subcategory: dict[str, list[str]] = {
        code: [] for code in NIST_AI_RMF_SUBCATEGORIES
    }
    checked_by_subcategory: dict[str, set[str]] = {
        code: set() for code in NIST_AI_RMF_SUBCATEGORIES
    }

    for rid in failed_rule_ids:
        for sub in get_compliance(rid).nist_ai_rmf:
            if sub in failed_by_subcategory:
                failed_by_subcategory[sub].append(rid)

    if checked_rule_ids is not None:
        for rid in checked_rule_ids:
            for sub in get_compliance(rid).nist_ai_rmf:
                if sub in checked_by_subcategory:
                    checked_by_subcategory[sub].add(rid)

    rows: list[dict[str, object]] = []
    for code, title in NIST_AI_RMF_SUBCATEGORIES.items():
        fails = failed_by_subcategory[code]
        checked = sorted(checked_by_subcategory[code])
        if fails:
            status = "FAIL"
        elif checked_rule_ids is not None and checked:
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


def render_nist_ai_rmf_table(
    failed_rule_ids: Iterable[str],
    checked_rule_ids: Iterable[str] | None = None,
) -> str:
    """Renders a compact ASCII/UTF-8 NIST AI RMF 1.0 compliance table."""
    rows = build_nist_ai_rmf_matrix(failed_rule_ids, checked_rule_ids)
    lines = [
        "NIST AI RMF 1.0 Compliance Matrix",
        "-" * 100,
        f"{'SUBCATEGORY':<14} {'STATUS':<14} {'FINDINGS':<9} TITLE",
        "-" * 100,
        *(
            f"{str(r['control']):<14} {str(r['status']):<14} "
            f"{str(r['failed_count']):<9} {r['title']}"
            for r in rows
        ),
        "-" * 100,
    ]
    return "\n".join(lines)
