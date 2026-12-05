from __future__ import annotations

import sys
from pathlib import Path

from mcpsheriff.runner import run_suite
from mcpsheriff.transport.stdio import StdioSession

SERVER = str(Path(__file__).resolve().parent / "servers.py")


def _session(mode: str) -> StdioSession:
    return StdioSession([sys.executable, SERVER, "--mode", mode], timeout=5.0)


def _by_name(report, name: str):
    return next(r for r in report.results if r.name == name)


async def test_schema_validation_provider_compat_and_annotations():
    r_bad = await run_suite(_session("bad_schema"), only=["tools.schema"])
    assert _by_name(r_bad, "tools.schema").status == "fail"

    r_ref = await run_suite(_session("broken_ref"), only=["tools.schema"])
    assert _by_name(r_ref, "tools.schema").status == "fail"

    r_arr = await run_suite(_session("array_no_items"), only=["tools.provider_compat"])
    assert _by_name(r_arr, "tools.provider_compat").status == "fail"

    r_ann = await run_suite(_session("annotation_conflict"), only=["tools.annotations"])
    assert _by_name(r_ann, "tools.annotations").status == "fail"


async def test_owasp_tool_poisoning_secret_leaks_and_active_traversal():
    r_poison = await run_suite(_session("poisoned_tool"), only=["tools.poisoning"])
    res_p = _by_name(r_poison, "tools.poisoning")
    assert res_p.status == "fail"
    assert res_p.severity == "critical"

    r_leak = await run_suite(_session("secret_leak"), only=["tools.leaks", "tools.unknown"])
    res_l = _by_name(r_leak, "tools.leaks")
    assert res_l.status == "fail"
    assert res_l.severity == "critical"
    assert "nr_hub_" not in res_l.message  # Secret itself MUST be redacted!

    # Traversal check is SKIP unless active_security=True
    r_skip = await run_suite(_session("traversal_vuln"), only=["resources.traversal"])
    assert _by_name(r_skip, "resources.traversal").status == "skip"

    r_trav = await run_suite(
        _session("traversal_vuln"),
        only=["resources.traversal"],
        active_security=True,
    )
    assert _by_name(r_trav, "resources.traversal").status == "fail"
    assert _by_name(r_trav, "resources.traversal").severity == "critical"

    r_safe_trav = await run_suite(
        _session("ok"),
        only=["resources.traversal"],
        active_security=True,
    )
    assert _by_name(r_safe_trav, "resources.traversal").status == "pass"


async def test_schema_drift_rug_pull_and_partial_snapshot_guard(tmp_path):
    snap = tmp_path / "mcp.snapshot.json"

    # Partial run refuses --update-snapshot
    r_partial = await run_suite(
        _session("ok"),
        only=["handshake"],
        snapshot_path=snap,
        update_snapshot=True,
    )
    assert _by_name(r_partial, "schema.snapshot").status == "fail"
    assert not snap.exists()

    # Full run writes v2 snapshot keyed by URI for resources
    r_save = await run_suite(_session("ok"), snapshot_path=snap, update_snapshot=True)
    assert _by_name(r_save, "schema.snapshot").status == "pass"
    snap_text = snap.read_text(encoding="utf-8")
    assert '"mem://readme"' in snap_text

    # Re-run ok passes cleanly
    r_match = await run_suite(_session("ok"), snapshot_path=snap)
    assert _by_name(r_match, "schema.snapshot").status == "pass"

    # Changed description + new required field detects critical rug-pull
    r_drift = await run_suite(_session("drift_v2"), snapshot_path=snap)
    res_drift = _by_name(r_drift, "schema.snapshot")
    assert res_drift.status == "fail"
    assert res_drift.severity == "critical"
    assert "rug-pull" in res_drift.message
