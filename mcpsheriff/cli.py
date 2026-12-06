"""Command-line interface for mcpsheriff."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

from mcpsheriff import DEFAULT_PROTOCOL_VERSION, __version__
from mcpsheriff.badge import main as badge_main
from mcpsheriff.config import SheriffConfig, load_config_file
from mcpsheriff.models import PROFILE_IGNORES, RULE_SPECS, resolve_rule_name
from mcpsheriff.reporters import (
    render_table,
    write_json,
    write_junit,
    write_markdown,
    write_sarif,
)
from mcpsheriff.reporters.terminal import supports_unicode_output
from mcpsheriff.runner import run_suite
from mcpsheriff.scanner import render_scan_table, run_config_scan, write_scan_reports
from mcpsheriff.security.sanitize import SecretRedactor
from mcpsheriff.transport.base import AsyncMcpSession
from mcpsheriff.transport.http import HttpSession
from mcpsheriff.transport.stdio import StdioSession

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_ERROR = 2


def _split_double_dash(argv: Sequence[str]) -> tuple[list[str], list[str]]:
    if "--" in argv:
        idx = argv.index("--")
        return list(argv[:idx]), list(argv[idx + 1 :])
    return list(argv), []


def _parse_headers(values: Sequence[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw in values:
        name, sep, value = raw.partition(":")
        if not sep or not name.strip():
            raise ValueError(f"Invalid --header {raw!r}; expected NAME:VALUE.")
        parsed[name.strip()] = value.strip()
    return parsed


def _parse_csv_flags(values: Sequence[str] | None) -> list[str]:
    if not values:
        return []
    out: list[str] = []
    for item in values:
        for part in item.split(","):
            stripped = part.strip()
            if stripped:
                out.append(stripped)
    return out


def _add_run_arguments(
    sub_p: argparse.ArgumentParser,
    *,
    include_snapshot_flags: bool = True,
    lock_mode: Literal["lock", "verify"] | None = None,
) -> None:
    sub_p.add_argument("--http", metavar="URL", help="Streamable HTTP endpoint URL (http/https)")
    sub_p.add_argument("--timeout", type=float, default=None, help="Per-request timeout in seconds")
    sub_p.add_argument("--latency-budget-ms", type=int, default=None, help="Latency budget in ms")
    sub_p.add_argument(
        "--protocol-version",
        default=None,
        help=f"Requested MCP protocolVersion (default: {DEFAULT_PROTOCOL_VERSION})",
    )
    sub_p.add_argument(
        "--only",
        action="append",
        default=None,
        help="Comma-separated check names or rule IDs to run (auto-runs prerequisites)",
    )
    sub_p.add_argument(
        "--ignore",
        action="append",
        default=None,
        help="Comma-separated check names or rule IDs to ignore",
    )
    sub_p.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Lowest severity that causes exit code 1 (default: high)",
    )
    sub_p.add_argument(
        "--profile",
        choices=["strict", "ci", "security"],
        default=None,
        help="Rule preset profile (strict, ci, security)",
    )
    sub_p.add_argument("--config", default=None, help="Path to mcpsheriff.toml config file")
    sub_p.add_argument(
        "--header",
        dest="headers",
        action="append",
        default=[],
        metavar="NAME:VALUE",
        help="Extra HTTP header (redacted from logs/reports)",
    )
    sub_p.add_argument(
        "--pass-env",
        action="append",
        default=[],
        metavar="VAR",
        help="Allow an extra host environment variable through to stdio child server",
    )
    sub_p.add_argument(
        "--inherit-env",
        action="store_true",
        help="Pass full parent process environment to stdio child server (unsafe in CI)",
    )
    sub_p.add_argument(
        "--active-security",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable or disable active security probes such as resources/read traversal tests",
    )
    if include_snapshot_flags:
        sub_p.add_argument(
            "--snapshot", default=None, help="Compare schemas/descriptions against baseline JSON"
        )
        sub_p.add_argument(
            "--update-snapshot", action="store_true", help="Write/refresh baseline snapshot"
        )
    elif lock_mode is not None:
        sub_p.add_argument(
            "--file",
            "-f",
            dest="lock_file",
            default="mcp.lock.json",
            help="Lockfile path for schema & rug-pull hashes (default: mcp.lock.json)",
        )
    sub_p.add_argument("--json", dest="json_path", default=None, help="Write JSON report")
    sub_p.add_argument("--sarif", dest="sarif_path", default=None, help="Write SARIF 2.1.0 report")
    sub_p.add_argument("--junit", dest="junit_path", default=None, help="Write JUnit XML report")
    sub_p.add_argument(
        "--markdown", dest="markdown_path", default=None, help="Write Markdown PR summary"
    )
    sub_p.add_argument("--quiet", action="store_true", help="Suppress terminal table output")
    sub_p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color in terminal output (also respects NO_COLOR)",
    )


def _build_parser() -> argparse.ArgumentParser:
    main_epilog = (
        "Examples:\n"
        "  mcpsheriff scan\n"
        "  mcpsheriff scan --live .mcp.json\n"
        "  mcpsheriff run -- python server.py\n"
        "  mcpsheriff run --sarif results.sarif --http https://mcp.example.com/mcp\n"
        "  mcpsheriff lock --file mcp.lock.json -- python server.py\n"
        "  mcpsheriff verify --file mcp.lock.json -- python server.py\n"
        "  mcpsheriff list-checks"
    )
    run_epilog = (
        "Examples:\n"
        "  mcpsheriff run -- npx -y @modelcontextprotocol/server-everything@1.0.0\n"
        '  mcpsheriff run --header "Authorization: Bearer $TOKEN" --http http://127.0.0.1:3001/mcp\n'
        "  mcpsheriff run --profile security --active-security -- python server.py\n"
        "  mcpsheriff run --json report.json --markdown summary.md -- python server.py"
    )
    scan_epilog = (
        "Examples:\n"
        "  mcpsheriff scan\n"
        "  mcpsheriff scan --no-global .mcp.json .cursor/mcp.json\n"
        "  mcpsheriff scan --live --sarif scan.sarif\n"
        "  mcpsheriff scan --json scan.json --markdown scan.md"
    )

    parser = argparse.ArgumentParser(
        prog="mcpsheriff",
        description=(
            "Offline, Zero-LLM MCP security config auditor, wire-protocol conformance, "
            "HTTP security & schema drift scanner."
        ),
        epilog=main_epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-V", "--version", action="store_true", help="Print version and exit")

    subparsers = parser.add_subparsers(dest="subcommand")

    subparsers.add_parser("version", help="Print mcpsheriff version")
    subparsers.add_parser("list-checks", help="List available rules, rule IDs, and severities")

    run_p = subparsers.add_parser(
        "run",
        help="Run mcpsheriff against a stdio command (-- <cmd>) or HTTP URL (--http <url>)",
        epilog=run_epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_run_arguments(run_p, include_snapshot_flags=True)

    lock_p = subparsers.add_parser(
        "lock",
        help="Create or update a schema/rug-pull lockfile for an MCP server",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_run_arguments(lock_p, include_snapshot_flags=False, lock_mode="lock")

    verify_p = subparsers.add_parser(
        "verify",
        help="Verify a live MCP server matches a saved lockfile without breaking drift/rug-pulls",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_run_arguments(verify_p, include_snapshot_flags=False, lock_mode="verify")

    scan_p = subparsers.add_parser(
        "scan",
        help=(
            "Static-first SAFE audit of local IDE/agent MCP configs "
            "(add --live for server probes)"
        ),
        epilog=scan_epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan_p.add_argument(
        "paths",
        nargs="*",
        help=(
            "Optional explicit MCP config paths "
            "(.mcp.json, claude_desktop_config.json, config.toml)"
        ),
    )
    scan_p.add_argument(
        "--live",
        action="store_true",
        help="Also spawn/probe configured MCP servers and detect cross-server tool shadowing",
    )
    scan_p.add_argument(
        "--no-global",
        action="store_true",
        help="Scan only current working directory / explicit config paths",
    )
    scan_p.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Per-request timeout for --live",
    )
    scan_p.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default="high",
        help="Lowest severity that causes exit code 1 (default: high)",
    )
    scan_p.add_argument("--json", dest="json_path", default=None, help="Write JSON scan report")
    scan_p.add_argument("--sarif", dest="sarif_path", default=None, help="Write SARIF 2.1.0 report")
    scan_p.add_argument(
        "--markdown", dest="markdown_path", default=None, help="Write Markdown PR summary"
    )
    scan_p.add_argument("--quiet", action="store_true", help="Suppress terminal output")
    scan_p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color in terminal output (also respects NO_COLOR)",
    )

    return parser


def _safe_print(text: str) -> None:
    try:
        print(text)
    except UnicodeEncodeError:
        enc = getattr(sys.stdout, "encoding", None) or "ascii"
        print(text.encode(enc, errors="replace").decode(enc, errors="replace"))


def _print_checks() -> int:
    use_color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    use_unicode = supports_unicode_output()
    sev_colors = {
        "critical": "\x1b[31m\x1b[1m",
        "high": "\x1b[33m\x1b[1m",
        "medium": "\x1b[36m",
        "low": "\x1b[2m",
        "info": "\x1b[2m",
    }
    cat_colors = {
        "protocol": "\x1b[35m",
        "schema": "\x1b[34m",
        "http": "\x1b[36m",
        "security": "\x1b[31m",
        "drift": "\x1b[33m",
        "auth": "\x1b[32m",
    }
    reset = "\x1b[0m"
    dim = "\x1b[2m"

    header = f"{'RULE ID':<15} {'NAME':<24} {'CAT':<10} {'SEV':<9} TITLE"
    divider = "─" * 92 if (use_color and use_unicode) else "-" * 92
    _safe_print(f"{dim}{header}{reset}" if use_color else header)
    _safe_print(f"{dim}{divider}{reset}" if use_color else divider)
    for spec in RULE_SPECS:
        cat_raw = f"{spec.category:<10}"
        sev_raw = f"{spec.default_severity:<9}"
        if use_color:
            c_col = cat_colors.get(spec.category, "")
            s_col = sev_colors.get(spec.default_severity, "")
            cat_cell = f"{c_col}{cat_raw}{reset}" if c_col else cat_raw
            sev_cell = f"{s_col}{sev_raw}{reset}" if s_col else sev_raw
            rule_cell = f"{dim}{spec.rule_id:<15}{reset}"
        else:
            cat_cell = cat_raw
            sev_cell = sev_raw
            rule_cell = f"{spec.rule_id:<15}"
        _safe_print(f"{rule_cell} {spec.name:<24} {cat_cell} {sev_cell} {spec.title}")
    return EXIT_OK


async def _execute_run(
    ns: argparse.Namespace,
    child_cmd: list[str],
    *,
    snapshot_override: str | None = None,
    update_override: bool | None = None,
) -> int:
    try:
        cfg: SheriffConfig = load_config_file(Path(ns.config) if ns.config else None)
        headers = _parse_headers(ns.headers)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if bool(ns.http) == bool(child_cmd):
        print(
            "error: pass either `--http <url>` OR `-- <server command...>` "
            "(not both, not neither).",
            file=sys.stderr,
        )
        return EXIT_ERROR

    profile: Literal["strict", "ci", "security"] = ns.profile or cfg.profile
    fail_on: Literal["critical", "high", "medium", "low"] = ns.fail_on or cfg.fail_on
    timeout = ns.timeout if ns.timeout is not None else cfg.timeout
    latency_budget = (
        ns.latency_budget_ms if ns.latency_budget_ms is not None else cfg.latency_budget_ms
    )
    protocol_version = ns.protocol_version or cfg.protocol_version
    active_security = (
        ns.active_security if ns.active_security is not None else cfg.active_security
    )

    only = _parse_csv_flags(ns.only)
    cli_ignores = _parse_csv_flags(ns.ignore)
    profile_ignores = list(PROFILE_IGNORES[profile])
    combined_ignore = [*profile_ignores, *cfg.ignore, *cli_ignores]

    try:
        for tok in [*only, *combined_ignore]:
            resolve_rule_name(tok)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    redactor = SecretRedactor(headers.values())
    pass_env = [*cfg.pass_env, *ns.pass_env]

    session: AsyncMcpSession
    try:
        if ns.http:
            session = HttpSession(
                ns.http,
                timeout=timeout,
                headers=headers,
                redactor=redactor,
            )
        else:
            session = StdioSession(
                child_cmd,
                timeout=timeout,
                pass_env=pass_env,
                inherit_env=bool(ns.inherit_env),
                redactor=redactor,
            )
    except ValueError as exc:
        print(f"error: {redactor.safe_terminal_text(str(exc))}", file=sys.stderr)
        return EXIT_ERROR

    raw_snapshot = (
        snapshot_override if snapshot_override is not None else getattr(ns, "snapshot", None)
    )
    update_snap = (
        update_override
        if update_override is not None
        else bool(getattr(ns, "update_snapshot", False))
    )
    snapshot_path = Path(raw_snapshot) if raw_snapshot else None

    report = await run_suite(
        session,
        timeout=timeout,
        latency_budget_ms=latency_budget,
        protocol_version=protocol_version,
        only=only or None,
        ignore=combined_ignore,
        snapshot_path=snapshot_path,
        update_snapshot=update_snap,
        active_security=active_security,
        extra_headers=headers,
        redactor=redactor,
    )

    if ns.json_path:
        write_json(Path(ns.json_path), report, redactor)
    if ns.sarif_path:
        write_sarif(Path(ns.sarif_path), report, redactor)
    if ns.junit_path:
        write_junit(Path(ns.junit_path), report, redactor)
    if ns.markdown_path:
        write_markdown(Path(ns.markdown_path), report, redactor)

    if not ns.quiet:
        use_color = (
            not ns.no_color
            and sys.stdout.isatty()
            and "NO_COLOR" not in os.environ
        )
        _safe_print(render_table(report, redactor, color=use_color))

    if any(r.status == "error" for r in report.results):
        return EXIT_ERROR
    return EXIT_FAIL if report.should_fail(fail_on) else EXIT_OK


async def _execute_scan(ns: argparse.Namespace) -> int:
    try:
        report = await run_config_scan(
            ns.paths,
            include_global=not ns.no_global,
            live=bool(ns.live),
            timeout=float(ns.timeout),
        )
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    write_scan_reports(
        report,
        json_path=ns.json_path,
        sarif_path=ns.sarif_path,
        markdown_path=ns.markdown_path,
    )

    if not ns.quiet:
        use_color = (
            not ns.no_color
            and sys.stdout.isatty()
            and "NO_COLOR" not in os.environ
        )
        _safe_print(render_scan_table(report, color=use_color))

    if any(r.summary["errors"] > 0 for r in report.live_reports.values()):
        return EXIT_ERROR
    fail_on: Literal["critical", "high", "medium", "low"] = ns.fail_on
    return EXIT_FAIL if report.should_fail(fail_on) else EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    if raw_argv and raw_argv[0] == "badge":
        return badge_main(raw_argv[1:])

    cli_tokens, child_cmd = _split_double_dash(raw_argv)

    parser = _build_parser()
    ns: Any = parser.parse_args(cli_tokens)

    if ns.version or ns.subcommand == "version":
        print(f"mcpsheriff {__version__}")
        return EXIT_OK

    if ns.subcommand == "list-checks":
        return _print_checks()

    if ns.subcommand == "run":
        return asyncio.run(_execute_run(ns, child_cmd))

    if ns.subcommand == "lock":
        return asyncio.run(
            _execute_run(
                ns,
                child_cmd,
                snapshot_override=ns.lock_file,
                update_override=True,
            )
        )

    if ns.subcommand == "verify":
        return asyncio.run(
            _execute_run(
                ns,
                child_cmd,
                snapshot_override=ns.lock_file,
                update_override=False,
            )
        )

    if ns.subcommand == "scan":
        return asyncio.run(_execute_scan(ns))

    parser.print_help()
    return EXIT_OK if not raw_argv else EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
