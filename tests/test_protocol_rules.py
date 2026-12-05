from __future__ import annotations

import sys
import time
from pathlib import Path

from mcpsheriff.runner import run_suite
from mcpsheriff.transport.stdio import StdioSession

SERVER = str(Path(__file__).resolve().parent / "servers.py")


def _session(mode: str = "ok", timeout: float = 5.0) -> StdioSession:
    return StdioSession([sys.executable, SERVER, "--mode", mode], timeout=timeout)


def _by_name(report, name: str):
    return next(r for r in report.results if r.name == name)


async def test_reference_server_passes_all_stdio_checks():
    report = await run_suite(_session("ok"))
    assert report.summary["failed"] == 0
    assert report.summary["errors"] == 0
    assert report.protocol_version == "2025-11-25"
    assert _by_name(report, "tools.list").status == "pass"
    assert _by_name(report, "stdout.hygiene").status == "pass"
    assert _by_name(report, "errors.recovery").status == "pass"


async def test_null_capabilities_and_non_dict_server_info_fail_cleanly():
    r_null = await run_suite(_session("null_caps"))
    assert _by_name(r_null, "handshake").status == "fail"
    assert "capabilities" in _by_name(r_null, "handshake").message

    r_info = await run_suite(_session("bad_server_info"))
    assert _by_name(r_info, "handshake").status == "fail"
    assert "serverInfo" in _by_name(r_info, "handshake").message


async def test_empty_dynamic_tools_pass_and_invalid_tool_name_fails():
    r_dyn = await run_suite(_session("empty_tools_dynamic"))
    assert _by_name(r_dyn, "tools.list").status == "pass"

    r_bad = await run_suite(_session("bad_tool_name"))
    assert _by_name(r_bad, "tools.list").status == "fail"
    assert _by_name(r_bad, "tools.list").severity == "high"


async def test_only_tools_unknown_runs_prerequisites_and_catches_non_errors():
    r_ok = await run_suite(_session("ok"), only=["tools.unknown"])
    names = [r.name for r in r_ok.results]
    assert "handshake" in names
    assert "tools.list" in names
    assert _by_name(r_ok, "tools.unknown").status == "pass"

    r_bad_ok = await run_suite(_session("unknown_tool_ok"), only=["tools.unknown"])
    assert _by_name(r_bad_ok, "tools.unknown").status == "fail"

    r_bad_500 = await run_suite(_session("unknown_tool_internal_error"), only=["tools.unknown"])
    assert _by_name(r_bad_500, "tools.unknown").status == "fail"


async def test_duplicate_resource_uri_and_stdout_json_log_noise():
    r_dup = await run_suite(_session("duplicate_resource_uri"), only=["resources.list"])
    assert _by_name(r_dup, "resources.list").status == "fail"

    r_json_noise = await run_suite(_session("stdout_json_log"), only=["stdout.hygiene"])
    assert _by_name(r_json_noise, "stdout.hygiene").status == "fail"


async def test_errors_recovery_catches_success_result_and_wrong_code():
    r_succ = await run_suite(_session("error_returns_result"), only=["errors.recovery"])
    assert _by_name(r_succ, "errors.recovery").status == "fail"

    r_code = await run_suite(_session("error_wrong_code"), only=["errors.recovery"])
    assert _by_name(r_code, "errors.recovery").status == "fail"


async def test_immediate_crash_wakes_immediately_and_server_ping_works():
    t0 = time.perf_counter()
    r_crash = await run_suite(_session("crash_immediate", timeout=15.0))
    elapsed = time.perf_counter() - t0
    assert elapsed < 2.0, f"Crash wakeup took too long: {elapsed:.2f}s"
    assert _by_name(r_crash, "handshake").status == "fail"
    assert "simulated boot failure" in _by_name(r_crash, "handshake").message

    r_ping = await run_suite(_session("server_ping_during_init"))
    assert r_ping.summary["failed"] == 0
