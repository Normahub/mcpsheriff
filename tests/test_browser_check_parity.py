"""Parity regression tests verifying docs/check/engine.js matches Python mcpsheriff."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from pathlib import Path

from mcpsheriff.scanner import audit_static_servers, parse_mcp_config, run_config_scan

REPO_ROOT = Path(__file__).resolve().parent.parent
CHECK_DIR = REPO_ROOT / "docs" / "check"
EVALS_DIR = REPO_ROOT / "evals"

BANNED_ATLAS_IDS = {"AML.T0043", "AML.T0048", "AML.T0024", "AML.T0040", "AML.T0054"}


def _run_node_eval(script_body: str, payload: dict[str, object]) -> dict[str, object]:
    node_bin = shutil.which("node")
    assert node_bin, "Node.js is required to run browser engine parity tests."
    proc = subprocess.run(  # noqa: S603
        [node_bin, "--input-type=module", "-e", script_body],
        cwd=CHECK_DIR,
        input=json.dumps(payload),
        encoding="utf-8",
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return json.loads(proc.stdout)


def test_browser_engine_eval_parity() -> None:
    cases: list[dict[str, object]] = []
    for split_name, expect_finding in (("benign", False), ("malicious", True)):
        split_dir = EVALS_DIR / split_name
        manifest: dict[str, list[str]] = json.loads(
            (split_dir / "manifest.json").read_text(encoding="utf-8")
        )
        for case_name, expected_rules in sorted(manifest.items()):
            case_dir = split_dir / case_name
            py_report = asyncio.run(
                run_config_scan(
                    explicit_paths=(),
                    cwd=case_dir,
                    include_global=False,
                    include_skills=True,
                )
            )
            py_rules = sorted({f.rule_id for f in py_report.all_findings})
            target_files = [
                p
                for p in sorted(case_dir.rglob("*"))
                if p.is_file() and p.name != "manifest.json"
            ]
            assert target_files, f"No input files found in {case_dir}"
            cases.append(
                {
                    "split": split_name,
                    "case": case_name,
                    "expect_finding": expect_finding,
                    "expected_manifest": expected_rules,
                    "py_rules": py_rules,
                    "py_score": py_report.score,
                    "py_grade": py_report.grade,
                    "docs": [
                        {
                            "filename": p.relative_to(case_dir).as_posix(),
                            "content": p.read_text(encoding="utf-8"),
                        }
                        for p in target_files
                    ],
                }
            )

    assert len(cases) == 21
    node_script = """
import fs from 'node:fs';
import { scanSingleDocument, scanWorkspaceDocuments } from './engine.js';
const payload = JSON.parse(fs.readFileSync(0, 'utf8'));
const results = payload.cases.map((c) => {
  const rep = c.docs.length === 1
    ? scanSingleDocument({ filename: c.docs[0].filename, content: c.docs[0].content, mode: 'auto' })
    : scanWorkspaceDocuments(c.docs);
  const rules = [...new Set(rep.findings.map((f) => f.rule_id))].sort();
  return { case: c.case, split: c.split, rules, score: rep.score, grade: rep.grade };
});
console.log(JSON.stringify({ results }));
"""
    js_out = _run_node_eval(node_script, {"cases": cases})
    js_by_case = {r["case"]: r for r in js_out["results"]}

    tp = fp = tn = fn = 0
    for c in cases:
        js_res = js_by_case[c["case"]]
        js_rules = js_res["rules"]
        py_rules = c["py_rules"]
        assert js_rules == py_rules, (
            f"Parity mismatch for {c['split']}/{c['case']}: JS={js_rules} vs PY={py_rules}"
        )
        assert js_res["score"] == c["py_score"], (
            f"Score mismatch {c['split']}/{c['case']}: "
            f"JS={js_res['score']} vs PY={c['py_score']}"
        )
        assert js_res["grade"] == c["py_grade"], (
            f"Grade mismatch {c['split']}/{c['case']}: "
            f"JS={js_res['grade']} vs PY={c['py_grade']}"
        )
        if c["expect_finding"]:
            if set(c["expected_manifest"]).issubset(set(js_rules)):
                tp += 1
            else:
                fn += 1
        else:
            if not js_rules:
                tn += 1
            else:
                fp += 1

    assert (tp, fp, tn, fn) == (10, 0, 11, 0)


def test_browser_engine_duplicate_server_and_fixer_parity(tmp_path: Path) -> None:
    cfg_a = tmp_path / ".mcp.json"
    cfg_b = tmp_path / "cursor.mcp.json"
    doc_a = json.dumps(
        {
            "mcpServers": {
                "shared-srv": {
                    "command": "npx",
                    "args": ["-y", "@acme/mcp@1.0.0"],
                    "env": {"API_KEY": "nr_hub_SyntheticSecretKey123456"},
                }
            }
        }
    )
    doc_b = json.dumps(
        {
            "mcpServers": {
                "shared-srv": {
                    "url": "http://remote.acme.example/mcp",
                }
            }
        }
    )
    cfg_a.write_text(doc_a, encoding="utf-8")
    cfg_b.write_text(doc_b, encoding="utf-8")

    s1, _ = parse_mcp_config("Claude Code", cfg_a)
    s2, _ = parse_mcp_config("Cursor", cfg_b)
    py_findings, _ = audit_static_servers([*s1, *s2])
    py_rules = sorted({f.rule_id for f in py_findings})

    node_script = """
import fs from 'node:fs';
import { scanWorkspaceDocuments, previewConfigFix } from './engine.js';
import { SAMPLES } from './samples.js';
const payload = JSON.parse(fs.readFileSync(0, 'utf8'));
const multi = scanWorkspaceDocuments(payload.docs);
const fix = previewConfigFix(payload.docs[0].content);
const sampleResults = SAMPLES.map((s) => {
  const rep = scanWorkspaceDocuments([{ filename: s.filename, content: s.content, mode: s.mode }]);
  return {
    id: s.id,
    score: rep.score,
    grade: rep.grade,
    rules: [...new Set(rep.findings.map((f) => f.rule_id))].sort(),
  };
});
console.log(JSON.stringify({
  multiRules: [...new Set(multi.findings.map((f) => f.rule_id))].sort(),
  fixChanged: fix.changed,
  fixText: fix.fixedText,
  diffJoined: fix.diffLines.map((d) => d.text).join('\\n'),
  sampleResults,
}));
"""
    js_out = _run_node_eval(
        node_script,
        {
            "docs": [
                {"filename": ".mcp.json", "content": doc_a},
                {"filename": "cursor.mcp.json", "content": doc_b},
            ]
        },
    )
    assert "MCP-CFG-005" in js_out["multiRules"]
    assert js_out["multiRules"] == py_rules
    assert js_out["fixChanged"] is True
    assert "${API_KEY}" in str(js_out["fixText"])
    assert "nr_hub_SyntheticSecretKey123456" not in str(js_out["diffJoined"])

    by_sample = {r["id"]: r for r in js_out["sampleResults"]}
    assert by_sample["clean-pinned"]["score"] == 100
    assert by_sample["clean-pinned"]["grade"] == "A+"
    assert by_sample["clean-pinned"]["rules"] == []
    assert {"MCP-CFG-001", "MCP-CFG-002", "MCP-CFG-003", "MCP-CFG-004"}.issubset(
        set(by_sample["vulnerable-mcp"]["rules"])
    )
    assert {"MCP-SKILL-001", "MCP-SKILL-002", "MCP-SKILL-003", "MCP-SKILL-004"}.issubset(
        set(by_sample["malicious-skill"]["rules"])
    )
    assert {"MCP-HOOK-001", "MCP-HOOK-002", "MCP-HOOK-003"}.issubset(
        set(by_sample["risky-hooks"]["rules"])
    )


def test_browser_engine_no_banned_atlas_and_strict_csp() -> None:
    engine_src = (CHECK_DIR / "engine.js").read_text(encoding="utf-8")
    for banned in BANNED_ATLAS_IDS:
        assert banned not in engine_src
    index_html = (CHECK_DIR / "index.html").read_text(encoding="utf-8")
    assert "connect-src 'none'" in index_html
    assert "script-src 'self'" in index_html
    assert "<script>" not in index_html
