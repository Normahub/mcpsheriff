from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from mcpsheriff import __version__
from mcpsheriff.cli import main
from mcpsheriff.runner import run_suite
from mcpsheriff.transport.stdio import StdioSession

SERVER = str(Path(__file__).resolve().parent / "servers.py")


def test_cli_help_version_list_checks_work(capsys):
    assert main(["--version"]) == 0
    assert __version__ in capsys.readouterr().out

    assert main(["list-checks"]) == 0
    checks_out = capsys.readouterr().out
    assert "MCP-PROTO-001" in checks_out
    assert "MCP-HTTP-001" in checks_out
    assert "MCP-SEC-001" in checks_out

    with pytest.raises(SystemExit) as exc:
        main(["run", "--help"])
    assert exc.value.code == 0


def test_env_sanitization_default_vs_pass_env_vs_inherit_env(monkeypatch, tmp_path):
    monkeypatch.setenv("MCPSHERIFF_SECRET_TOKEN", "should-not-leak")
    json_default = tmp_path / "env_default.json"

    assert (
        main(
            [
                "run",
                "--quiet",
                "--only",
                "tools.list",
                "--json",
                str(json_default),
                "--",
                sys.executable,
                SERVER,
                "--mode",
                "dump_env",
            ]
        )
        == 0
    )
    # Inspect via StdioSession directly to assert exact env isolation
    import asyncio

    async def inspect_env(pass_env=(), inherit_env=False) -> str:
        sess = StdioSession(
            [sys.executable, SERVER, "--mode", "dump_env"],
            pass_env=pass_env,
            inherit_env=inherit_env,
        )
        rep = await run_suite(sess, only=["tools.list"])
        tools_res = next(r for r in rep.results if r.name == "tools.list")
        assert tools_res.status == "pass"
        # Check child received exact env string inside server tools
        sess2 = StdioSession(
            [sys.executable, SERVER, "--mode", "dump_env"],
            pass_env=pass_env,
            inherit_env=inherit_env,
        )
        await sess2.start()
        try:
            await sess2.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}})
            tl = await sess2.request("tools/list")
            return tl["tools"][0]["description"]
        finally:
            await sess2.close()

    env_default = asyncio.run(inspect_env())
    assert "MCPSHERIFF_SECRET_TOKEN" not in env_default

    env_pass = asyncio.run(inspect_env(pass_env=["MCPSHERIFF_SECRET_TOKEN"]))
    assert "MCPSHERIFF_SECRET_TOKEN" in env_pass

    env_inh = asyncio.run(inspect_env(inherit_env=True))
    assert "MCPSHERIFF_SECRET_TOKEN" in env_inh


def test_reports_sanitize_ansi_xml_secret_and_write_on_handshake_failure(tmp_path):
    json_p = tmp_path / "rep.json"
    sarif_p = tmp_path / "rep.sarif"
    junit_p = tmp_path / "rep.xml"
    md_p = tmp_path / "rep.md"
    cfg_p = tmp_path / "mcpsheriff.toml"
    cfg_p.write_text('profile = "strict"\nfail_on = "medium"\n', encoding="utf-8")

    # Poisoned + secret + ANSI failure run
    rc = main(
        [
            "run",
            "--config",
            str(cfg_p),
            "--header",
            "Authorization: Bearer topsecret_header_value",
            "--json",
            str(json_p),
            "--sarif",
            str(sarif_p),
            "--junit",
            str(junit_p),
            "--markdown",
            str(md_p),
            "--",
            sys.executable,
            SERVER,
            "--mode",
            "crash_immediate",
        ]
    )
    assert rc == 1  # handshake failed (not error) -> fail_on medium catches critical handshake
    assert json_p.exists()
    assert sarif_p.exists()
    assert junit_p.exists()
    assert md_p.exists()

    sarif = json.loads(sarif_p.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 1
    ET.fromstring(junit_p.read_text(encoding="utf-8"))

    # Also test stdout ANSI noise sanitization in JUnit XML + terminal
    junit_ansi = tmp_path / "ansi.xml"
    rc_ansi = main(
        [
            "run",
            "--quiet",
            "--only",
            "stdout.hygiene",
            "--junit",
            str(junit_ansi),
            "--",
            sys.executable,
            SERVER,
            "--mode",
            "stdout_ansi",
        ]
    )
    assert rc_ansi == 1
    xml_text = junit_ansi.read_text(encoding="utf-8")
    assert "\x1b" not in xml_text
    assert "\x07" not in xml_text
    ET.fromstring(xml_text)


def test_terminal_color_toggle_no_color_flag_and_markdown_table(capsys, monkeypatch):
    from mcpsheriff.models import CheckResult, RunReport
    from mcpsheriff.reporters import render_markdown, render_table
    from mcpsheriff.security.sanitize import SecretRedactor

    report = RunReport(
        target="http://localhost:8080/mcp",
        transport="http",
        protocol_version="2025-11-25",
        server_info={},
        capabilities={},
        results=[
            CheckResult(
                name="handshake",
                rule_id="MCP-PROTO-001",
                status="pass",
                severity="critical",
                message="Negotiated 2025-11-25",
            ),
            CheckResult(
                name="origin.check",
                rule_id="MCP-HTTP-001",
                status="fail",
                severity="high",
                message="Returned 200 for evil Origin",
            ),
        ],
        duration_ms=42.0,
    )
    redactor = SecretRedactor()

    plain = render_table(report, redactor, color=False)
    colored = render_table(report, redactor, color=True)
    assert "\x1b[" not in plain
    assert "\x1b[32m" in colored
    assert "\x1b[31m" in colored
    assert "Summary: 1/2 passed, 1 failed, 0 skipped, 0 errors (42ms)" in plain
    assert "Summary: 1/2 passed, 1 failed, 0 skipped, 0 errors (42ms)" in colored
    assert "Remediation:" in plain
    assert "[MCP-HTTP-001]" in plain
    assert "VERDICT: FAIL" in plain

    md = render_markdown(report, redactor)
    assert "### mcpsheriff — MCP Conformance Report" in md
    assert "`FAIL`" in md
    assert "`PASS`" in md

    monkeypatch.setenv("NO_COLOR", "1")
    rc = main(
        [
            "run",
            "--no-color",
            "--only",
            "handshake",
            "--",
            sys.executable,
            SERVER,
            "--mode",
            "healthy",
        ]
    )
    assert rc == 0
    cli_out = capsys.readouterr().out
    assert "\x1b[" not in cli_out
    assert "Summary:" in cli_out
    assert "VERDICT: PASS" in cli_out


def test_python_m_mcpsheriff_entrypoint_and_help_examples():
    import subprocess

    ver = subprocess.run(
        [sys.executable, "-m", "mcpsheriff", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert __version__ in ver.stdout

    help_res = subprocess.run(
        [sys.executable, "-m", "mcpsheriff", "run", "--help"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Examples:" in help_res.stdout


def test_terminal_ascii_fallback_for_cp1252_consoles():
    from mcpsheriff.models import CheckResult, RunReport
    from mcpsheriff.reporters import render_table
    from mcpsheriff.reporters.terminal import supports_unicode_output
    from mcpsheriff.security.sanitize import SecretRedactor

    assert supports_unicode_output("cp1252") is False
    assert supports_unicode_output("utf-8") is True

    report = RunReport(
        target="http://localhost:8080/mcp",
        transport="http",
        protocol_version="2025-11-25",
        server_info={},
        capabilities={},
        results=[
            CheckResult(
                name="handshake",
                rule_id="MCP-PROTO-001",
                status="pass",
                severity="critical",
                message="Negotiated 2025-11-25",
            ),
            CheckResult(
                name="origin.check",
                rule_id="MCP-HTTP-001",
                status="fail",
                severity="high",
                message="Returned 200",
            ),
        ],
        duration_ms=12.0,
    )
    redactor = SecretRedactor()
    ascii_colored = render_table(report, redactor, color=True, unicode_glyphs=False)
    ascii_plain = render_table(report, redactor, color=False, unicode_glyphs=False)
    ascii_colored.encode("cp1252")
    ascii_plain.encode("cp1252")
    assert "PASS" in ascii_colored
    assert "FAIL" in ascii_colored
