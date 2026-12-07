"""Tests for the NIST AI RMF 1.0 compliance preset (issue #13)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from mcpsheriff.cli import main as cli_main
from mcpsheriff.compliance import (
    NIST_AI_RMF_SUBCATEGORIES,
    build_nist_ai_rmf_matrix,
    compliance_dict,
    get_compliance,
    render_nist_ai_rmf_table,
    sarif_tags_for_rule,
)
from mcpsheriff.models import RULE_SPECS
from mcpsheriff.policy import POLICY_RULES
from mcpsheriff.scanner import SCAN_RULES
from mcpsheriff.skills_scanner import SKILL_AND_HOOK_RULES
from mcpsheriff.supply_chain import SUPPLY_CHAIN_RULES

REPO_ROOT = Path(__file__).resolve().parent.parent
ALL_SPECS = (
    *RULE_SPECS,
    *SCAN_RULES,
    *SKILL_AND_HOOK_RULES,
    *SUPPLY_CHAIN_RULES,
    *POLICY_RULES,
)


def test_every_rule_has_valid_nist_ai_rmf_mapping():
    assert len(ALL_SPECS) == 40
    for spec in ALL_SPECS:
        comp = get_compliance(spec.rule_id)
        assert comp.nist_ai_rmf, f"Missing nist_ai_rmf for {spec.rule_id}"
        assert set(comp.nist_ai_rmf) <= set(NIST_AI_RMF_SUBCATEGORIES), spec.rule_id
        tags = sarif_tags_for_rule(spec.rule_id)
        assert any(t.startswith("nist-ai-rmf/") for t in tags)
        assert compliance_dict(spec.rule_id)["nist_ai_rmf"] == list(comp.nist_ai_rmf)


def test_nist_ai_rmf_matrix_status_and_table_rendering():
    rows = build_nist_ai_rmf_matrix(
        ["MCP-CFG-001"], ["MCP-CFG-001", "MCP-PROTO-001"]
    )
    by_code = {str(r["control"]): r for r in rows}
    assert by_code["GOVERN 1.2"]["status"] == "FAIL"
    assert by_code["MEASURE 2.10"]["status"] == "FAIL"
    assert by_code["MEASURE 2.6"]["status"] == "PASS"
    assert by_code["MANAGE 1.3"]["status"] == "NOT_EVALUATED"

    rows_none = build_nist_ai_rmf_matrix(["MCP-CFG-001"])
    assert {str(r["control"]): r["status"] for r in rows_none}["GOVERN 1.2"] == "FAIL"

    table = render_nist_ai_rmf_table(["MCP-CFG-001"])
    assert "NIST AI RMF 1.0 Compliance Matrix" in table
    assert "GOVERN 1.2" in table and "FAIL" in table


def test_scan_cli_accepts_nist_ai_rmf_compliance(tmp_path: Path, capsys):
    cfg = tmp_path / "mcp.json"
    cfg.write_text(
        json.dumps({"mcpServers": {"bad": {"url": "http://remote.example/mcp"}}}),
        encoding="utf-8",
    )
    rc = cli_main(
        [
            "scan",
            "--no-global",
            "--no-skills",
            "--compliance",
            "nist-ai-rmf",
            str(cfg),
        ]
    )
    assert rc == 1
    assert "NIST AI RMF 1.0 Compliance Matrix" in capsys.readouterr().out


def test_run_cli_accepts_nist_ai_rmf_compliance(capsys):
    cli_main(
        [
            "run",
            "--compliance",
            "nist-ai-rmf",
            "--",
            sys.executable,
            str(REPO_ROOT / "tests" / "servers.py"),
        ]
    )
    assert "NIST AI RMF 1.0 Compliance Matrix" in capsys.readouterr().out
