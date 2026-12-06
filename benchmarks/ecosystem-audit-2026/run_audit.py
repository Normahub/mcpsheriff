#!/usr/bin/env python3
"""Reproducible 2026 MCP ecosystem conformance & security audit using mcpsheriff."""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import shutil
import sqlite3
import statistics
import subprocess  # noqa: S404
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

OUT_DIR = Path(__file__).resolve().parent
RESULTS_PATH = OUT_DIR / "results.json"
REPORT_PATH = OUT_DIR / "REPORT.md"


@dataclass(frozen=True)
class AuditTarget:
    slug: str
    ecosystem: str  # "npm" | "pypi" | "http"
    target: str
    args: tuple[str, ...] = ()
    note: str = ""
    extra_env: tuple[tuple[str, str], ...] = ()


TARGETS: tuple[AuditTarget, ...] = (
    # --- npm stdio servers ---
    AuditTarget("server-everything", "npm", "@modelcontextprotocol/server-everything"),
    AuditTarget("server-memory", "npm", "@modelcontextprotocol/server-memory"),
    AuditTarget(
        "server-sequential-thinking", "npm", "@modelcontextprotocol/server-sequential-thinking"
    ),
    AuditTarget(
        "server-filesystem", "npm", "@modelcontextprotocol/server-filesystem", ("{sandbox_files}",)
    ),
    AuditTarget("server-puppeteer", "npm", "@modelcontextprotocol/server-puppeteer"),
    AuditTarget("context7-mcp-stdio", "npm", "@upstash/context7-mcp"),
    AuditTarget("playwright-mcp", "npm", "@playwright/mcp", ("--headless",)),
    AuditTarget("chrome-devtools-mcp", "npm", "chrome-devtools-mcp"),
    AuditTarget(
        "normahub-mcp-server",
        "npm",
        "@normahub/mcp-server",
        note="Reference server (Norma, offline snapshot mode)",
        extra_env=(("NORMAHUB_OFFLINE", "1"),),
    ),
    AuditTarget("antv-mcp-chart", "npm", "@antv/mcp-server-chart"),
    AuditTarget("duckduckgo-mcp-npm", "npm", "duckduckgo-mcp-server"),
    AuditTarget("mcp-server-commands", "npm", "mcp-server-commands"),
    AuditTarget("executeautomation-playwright", "npm", "@executeautomation/playwright-mcp-server"),
    AuditTarget("sequential-thinking-alt", "npm", "sequential-thinking-mcp"),
    AuditTarget("svelte-mcp", "npm", "@sveltejs/mcp"),
    AuditTarget(
        "mcp-knowledge-graph", "npm", "mcp-knowledge-graph", ("--memory-path", "{kg_file}")
    ),
    AuditTarget("kubernetes-mcp-server", "npm", "kubernetes-mcp-server"),
    AuditTarget("excel-mcp-npm", "npm", "excel-mcp-server"),
    AuditTarget("mcp-mermaid", "npm", "mcp-mermaid"),
    AuditTarget("pretrip-mcp", "npm", "pretrip-mcp"),
    # --- PyPI stdio servers ---
    AuditTarget("mcp-server-fetch", "pypi", "mcp-server-fetch"),
    AuditTarget("mcp-server-time", "pypi", "mcp-server-time"),
    AuditTarget("mcp-server-git", "pypi", "mcp-server-git", ("--repository", "{git_repo}")),
    AuditTarget("mcp-server-sqlite", "pypi", "mcp-server-sqlite", ("--db-path", "{sqlite_db}")),
    AuditTarget("markitdown-mcp", "pypi", "markitdown-mcp"),
    AuditTarget("wikipedia-mcp", "pypi", "wikipedia-mcp"),
    AuditTarget("duckduckgo-mcp-pypi", "pypi", "duckduckgo-mcp-server"),
    AuditTarget("arxiv-mcp-server", "pypi", "arxiv-mcp-server", ("--storage-path", "{arxiv_dir}")),
    AuditTarget("mcp-server-calculator", "pypi", "mcp-server-calculator"),
    AuditTarget("mcp-server-tree-sitter", "pypi", "mcp-server-tree-sitter"),
    AuditTarget("yfinance-mcp", "pypi", "yfinance-mcp"),
    AuditTarget("mcp-yahoo-finance", "pypi", "mcp-yahoo-finance"),
    AuditTarget("excel-mcp-pypi", "pypi", "excel-mcp-server", ("stdio",)),
    # --- Public keyless Streamable HTTP endpoints (passive checks only) ---
    AuditTarget("deepwiki-http", "http", "https://mcp.deepwiki.com/mcp"),
    AuditTarget("context7-http", "http", "https://mcp.context7.com/mcp"),
    AuditTarget("cloudflare-docs-http", "http", "https://docs.mcp.cloudflare.com/mcp"),
    AuditTarget("gitmcp-spec-http", "http", "https://gitmcp.io/modelcontextprotocol/specification"),
    AuditTarget("inference-sh-http", "http", "https://api.inference.sh/mcp"),
    AuditTarget("compare-ac-http", "http", "https://compare.ac/api/mcp"),
    AuditTarget("mizan-ac-http", "http", "https://mizan.ac/mcp"),
    AuditTarget("snag-ac-http", "http", "https://mcp.snag.ac/mcp"),
    AuditTarget("tandem-ac-http", "http", "https://tandem.ac/mcp"),
    AuditTarget("pantheon-ad-http", "http", "https://mcp.pantheon.ad/mcp"),
    AuditTarget("spiral-ad-http", "http", "https://public-api.spiral.ad/mcp"),
    AuditTarget("framerfy-ae-http", "http", "https://mcp.framerfy.ae/mcp"),
    AuditTarget("nineloops-ae-http", "http", "https://mcp.nineloops.ae/mcp"),
    AuditTarget(
        "contact-finder-http",
        "http",
        "https://business-contact-finder-mcp.ottobot2025.workers.dev/mcp",
    ),
    AuditTarget(
        "license-changes-http",
        "http",
        "https://license-changes-mcp.ottobot2025.workers.dev/mcp",
    ),
)


def _scrub_text(text: str, sandbox_root: str) -> str:
    cleaned = text.replace(sandbox_root, "<sandbox>")
    home = str(Path.home())
    if home:
        cleaned = cleaned.replace(home, "<home>")
    tmp_dir = re.escape(tempfile.gettempdir())
    return re.sub(rf"{tmp_dir}/[A-Za-z0-9_.-]+", "<tmp>", cleaned)


def _resolve_npm_bin(pkg_dir: Path, pkg_name: str) -> tuple[list[str], str] | None:
    pkg_json = pkg_dir / "node_modules" / Path(pkg_name) / "package.json"
    if not pkg_json.is_file():
        return None
    data = json.loads(pkg_json.read_text(encoding="utf-8"))
    version = str(data.get("version", ""))
    bin_field = data.get("bin")
    rel_bin: str | None = None
    if isinstance(bin_field, str):
        rel_bin = bin_field
    elif isinstance(bin_field, dict) and bin_field:
        short = pkg_name.split("/")[-1]
        picked = bin_field.get(short) or next(iter(bin_field.values()))
        if isinstance(picked, str):
            rel_bin = picked
    if not rel_bin:
        return None
    target = (pkg_json.parent / rel_bin).resolve()
    if not target.is_file():
        return None
    node_bin = shutil.which("node") or "node"
    return [node_bin, str(target)], version


def _resolve_pypi_bin(venv_dir: Path, pkg_name: str) -> tuple[list[str], str] | None:
    bin_dir = venv_dir / "bin"
    candidates = [
        bin_dir / pkg_name,
        bin_dir / pkg_name.replace("-", "_"),
    ]
    version = ""
    for dist_info in venv_dir.glob("lib/python*/site-packages/*.dist-info"):
        meta_file = dist_info / "METADATA"
        if meta_file.is_file():
            for ln in meta_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                if ln.startswith("Name:"):
                    dist_name = ln.split(":", 1)[1].strip().lower().replace("_", "-")
                    if dist_name == pkg_name.lower().replace("_", "-"):
                        for vln in meta_file.read_text(
                            encoding="utf-8", errors="ignore"
                        ).splitlines():
                            if vln.startswith("Version:"):
                                version = vln.split(":", 1)[1].strip()
                                break
                        ep = dist_info / "entry_points.txt"
                        if ep.is_file():
                            in_scripts = False
                            for line in ep.read_text(
                                encoding="utf-8", errors="ignore"
                            ).splitlines():
                                s = line.strip()
                                if s.startswith("["):
                                    in_scripts = s == "[console_scripts]"
                                elif in_scripts and "=" in s:
                                    script_name = s.split("=", 1)[0].strip()
                                    candidates.insert(0, bin_dir / script_name)
    for cand in candidates:
        if cand.is_file():
            return [str(cand)], version
    return None


def _extract_metrics(results: list[dict[str, Any]]) -> tuple[float | None, int | None]:
    latency_ms: float | None = None
    tools_count: int | None = None
    for r in results:
        details = r.get("details") or {}
        msg = str(r.get("message", ""))
        if r["rule_id"] == "MCP-PROTO-008" and r["status"] == "pass":
            if isinstance(details.get("latency_ms"), (int, float)):
                latency_ms = float(details["latency_ms"])
            elif isinstance(r.get("duration_ms"), (int, float)) and r["duration_ms"] > 0:
                latency_ms = round(float(r["duration_ms"]), 1)
            else:
                m = re.search(r"responded in\s+(\d+(?:\.\d+)?)ms", msg)
                if m:
                    latency_ms = float(m.group(1))
        if r["rule_id"] == "MCP-PROTO-002" and r["status"] == "pass":
            for key in ("count", "tool_count"):
                if isinstance(details.get(key), int):
                    tools_count = int(details[key])
                    break
            if tools_count is None:
                m = re.search(r"Validated\s+(\d+)\s+tool\(s\)", msg)
                if m:
                    tools_count = int(m.group(1))
                elif "0 initial tools" in msg:
                    tools_count = 0
    return latency_ms, tools_count


def _build_payload(
    records: list[dict[str, Any]],
    sheriff_version: str,
    generated_at: str | None = None,
) -> dict[str, Any]:
    evaluated = [
        r for r in records if r["status"] == "evaluated" and r["handshake_status"] == "pass"
    ]
    pass_count = sum(1 for r in evaluated if r["verdict"] == "PASS")
    fail_count = len(evaluated) - pass_count
    stdio_eval = [r for r in evaluated if r["transport"] == "stdio"]
    http_eval = [r for r in evaluated if r["transport"] == "http"]
    stdio_pass = sum(1 for r in stdio_eval if r["verdict"] == "PASS")
    http_pass = sum(1 for r in http_eval if r["verdict"] == "PASS")

    rule_counts: dict[str, dict[str, Any]] = {}
    latencies: list[float] = []
    for r in evaluated:
        if isinstance(r.get("latency_ms"), (int, float)):
            latencies.append(float(r["latency_ms"]))
        for check in r["results"]:
            if check["status"] in ("fail", "error"):
                rid = check["rule_id"]
                slot = rule_counts.setdefault(
                    rid,
                    {
                        "rule_id": rid,
                        "name": check["name"],
                        "severity": check["severity"],
                        "fail_count": 0,
                    },
                )
                slot["fail_count"] += 1

    rule_failures = sorted(rule_counts.values(), key=lambda x: (-x["fail_count"], x["rule_id"]))
    denom = max(len(evaluated), 1)
    for item in rule_failures:
        item["fail_pct"] = round(100.0 * item["fail_count"] / denom, 1)

    lat_sorted = sorted(latencies)
    p50 = round(statistics.median(lat_sorted), 1) if lat_sorted else 0.0
    p95 = round(lat_sorted[int(0.95 * (len(lat_sorted) - 1))], 1) if lat_sorted else 0.0

    return {
        "generated_at": generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mcpsheriff_version": sheriff_version,
        "stats": {
            "candidates_total": len(records),
            "audited_handshake_ok": len(evaluated),
            "pass_count": pass_count,
            "fail_count": fail_count,
            "pass_rate_pct": round(100.0 * pass_count / denom, 1),
            "fail_rate_pct": round(100.0 * fail_count / denom, 1),
            "stdio_count": len(stdio_eval),
            "stdio_pass_count": stdio_pass,
            "stdio_pass_rate_pct": round(100.0 * stdio_pass / max(len(stdio_eval), 1), 1),
            "http_count": len(http_eval),
            "http_pass_count": http_pass,
            "http_pass_rate_pct": round(100.0 * http_pass / max(len(http_eval), 1), 1),
            "latency_p50_ms": p50,
            "latency_p95_ms": p95,
            "rule_failures": rule_failures,
        },
        "servers": records,
    }


def _recompute_existing() -> None:
    raw = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
    records: list[dict[str, Any]] = raw["servers"]
    for rec in records:
        if rec.get("status") != "evaluated":
            continue
        summary = rec.get("summary", {})
        rec["verdict"] = (
            "PASS" if (summary.get("failed", 0) == 0 and summary.get("errors", 0) == 0) else "FAIL"
        )
        lat_ms, tools_cnt = _extract_metrics(rec.get("results", []))
        if lat_ms is not None:
            rec["latency_ms"] = lat_ms
        if tools_cnt is not None:
            rec["tools_count"] = tools_cnt
    payload = _build_payload(
        records,
        str(raw.get("mcpsheriff_version", "1.0.0")),
        str(raw.get("generated_at", "")) or None,
    )
    RESULTS_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    REPORT_PATH.write_text(_generate_markdown_report(payload), encoding="utf-8")
    s = payload["stats"]
    print(
        f"RECOMPUTED: {s['audited_handshake_ok']} servers "
        f"({s['pass_count']} PASS / {s['fail_count']} FAIL, "
        f"p50={s['latency_p50_ms']}ms, p95={s['latency_p95_ms']}ms)"
    )


def _prepare_and_run_target(
    spec: AuditTarget,
    tmp_root: Path,
    subst: dict[str, str],
    npm_cache: Path,
    uv_cache: Path,
) -> dict[str, Any]:
    report_file = tmp_root / f"{spec.slug}.json"
    sheriff_py = sys.executable
    base_cmd = [
        sheriff_py,
        "-m",
        "mcpsheriff",
        "run",
        "--timeout",
        "12",
        "--no-color",
        "--quiet",
        "--json",
        str(report_file),
    ]
    resolved_args = [a.format(**subst) for a in spec.args]
    installed_version = ""

    if spec.ecosystem == "npm":
        npm_bin = shutil.which("npm") or "npm"
        install_dir = tmp_root / "npm" / spec.slug
        install_dir.mkdir(parents=True, exist_ok=True)
        env = {
            **os.environ,
            "npm_config_cache": str(npm_cache),
            "PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD": "1",
            "PUPPETEER_SKIP_DOWNLOAD": "1",
        }
        try:
            inst = subprocess.run(  # noqa: S603
                [
                    npm_bin,
                    "--prefix",
                    str(install_dir),
                    "install",
                    "--no-save",
                    "--no-audit",
                    "--no-fund",
                    "--ignore-scripts",
                    "--silent",
                    spec.target,
                ],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=65,
            )
        except subprocess.TimeoutExpired:
            return {
                "slug": spec.slug,
                "ecosystem": spec.ecosystem,
                "target": spec.target,
                "status": "install_timeout",
                "error": "npm install timed out after 65s",
            }
        if inst.returncode != 0:
            return {
                "slug": spec.slug,
                "ecosystem": spec.ecosystem,
                "target": spec.target,
                "status": "install_failed",
                "error": _scrub_text((inst.stderr or inst.stdout)[-240:], str(tmp_root)),
            }
        resolved = _resolve_npm_bin(install_dir, spec.target)
        if not resolved:
            return {
                "slug": spec.slug,
                "ecosystem": spec.ecosystem,
                "target": spec.target,
                "status": "no_binary",
                "error": "No bin entry resolved in package.json",
            }
        cmd_prefix, installed_version = resolved
        pass_flags: list[str] = []
        run_env = dict(os.environ)
        for k, v in spec.extra_env:
            pass_flags.extend(["--pass-env", k])
            run_env[k] = v
        cmd = [*base_cmd, *pass_flags, "--", *cmd_prefix, *resolved_args]
    elif spec.ecosystem == "pypi":
        uv_bin = shutil.which("uv") or "uv"
        venv_dir = tmp_root / "uv" / spec.slug
        env = {**os.environ, "UV_CACHE_DIR": str(uv_cache)}
        try:
            mk_venv = subprocess.run(  # noqa: S603
                [uv_bin, "venv", "--quiet", str(venv_dir)],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
            )  # noqa: S603
        except subprocess.TimeoutExpired:
            return {
                "slug": spec.slug,
                "ecosystem": spec.ecosystem,
                "target": spec.target,
                "status": "install_timeout",
                "error": "uv venv timed out after 30s",
            }
        if mk_venv.returncode != 0:
            return {
                "slug": spec.slug,
                "ecosystem": spec.ecosystem,
                "target": spec.target,
                "status": "install_failed",
                "error": _scrub_text((mk_venv.stderr or "")[-200:], str(tmp_root)),
            }
        try:
            inst = subprocess.run(  # noqa: S603
                [
                    uv_bin,
                    "pip",
                    "install",
                    "--quiet",
                    "--python",
                    str(venv_dir / "bin" / "python"),
                    spec.target,
                ],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=75,
            )
        except subprocess.TimeoutExpired:
            return {
                "slug": spec.slug,
                "ecosystem": spec.ecosystem,
                "target": spec.target,
                "status": "install_timeout",
                "error": "uv pip install timed out after 75s",
            }
        if inst.returncode != 0:
            return {
                "slug": spec.slug,
                "ecosystem": spec.ecosystem,
                "target": spec.target,
                "status": "install_failed",
                "error": _scrub_text((inst.stderr or inst.stdout)[-240:], str(tmp_root)),
            }
        resolved = _resolve_pypi_bin(venv_dir, spec.target)
        if not resolved:
            return {
                "slug": spec.slug,
                "ecosystem": spec.ecosystem,
                "target": spec.target,
                "status": "no_binary",
                "error": "No console_scripts entry resolved",
            }
        cmd_prefix, installed_version = resolved
        cmd = [*base_cmd, "--", *cmd_prefix, *resolved_args]
        run_env = dict(os.environ)
    else:
        cmd = [*base_cmd, "--http", spec.target]
        run_env = dict(os.environ)

    try:
        proc = subprocess.run(  # noqa: S603
            cmd,
            env=run_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=55,
        )
    except subprocess.TimeoutExpired:
        return {
            "slug": spec.slug,
            "ecosystem": spec.ecosystem,
            "target": spec.target,
            "package_version": installed_version,
            "status": "runner_timeout",
            "error": "mcpsheriff process timed out after 55s",
        }

    if not report_file.is_file():
        return {
            "slug": spec.slug,
            "ecosystem": spec.ecosystem,
            "target": spec.target,
            "package_version": installed_version,
            "status": "no_report",
            "error": _scrub_text((proc.stderr or proc.stdout)[-240:], str(tmp_root)),
        }

    raw_report = json.loads(report_file.read_text(encoding="utf-8"))
    raw_results = raw_report.get("results", [])
    results = []
    handshake_status = "missing"
    for r in raw_results:
        clean_msg = _scrub_text(str(r.get("message", "")), str(tmp_root))
        clean_r: dict[str, Any] = {
            "rule_id": r["rule_id"],
            "name": r["name"],
            "status": r["status"],
            "severity": r["severity"],
            "message": clean_msg,
        }
        if r["rule_id"] == "MCP-PROTO-001":
            handshake_status = r["status"]
        results.append(clean_r)

    latency_ms, tools_count = _extract_metrics(raw_results)
    summary = raw_report.get("summary", {})
    verdict = (
        "PASS" if (summary.get("failed", 0) == 0 and summary.get("errors", 0) == 0) else "FAIL"
    )
    return {
        "slug": spec.slug,
        "ecosystem": spec.ecosystem,
        "target": spec.target,
        "package_version": installed_version,
        "transport": raw_report.get("transport"),
        "protocol_version": raw_report.get("protocol_version"),
        "server_info": raw_report.get("server_info"),
        "note": spec.note,
        "status": "evaluated",
        "handshake_status": handshake_status,
        "verdict": verdict,
        "latency_ms": latency_ms,
        "tools_count": tools_count,
        "duration_ms": round(float(raw_report.get("duration_ms", 0.0)), 1),
        "summary": summary,
        "results": results,
    }


def _generate_markdown_report(payload: dict[str, Any]) -> str:
    stats = payload["stats"]
    evaluated = [
        r
        for r in payload["servers"]
        if r["status"] == "evaluated" and r["handshake_status"] == "pass"
    ]
    failed_connect = [r for r in payload["servers"] if r not in evaluated]

    lines: list[str] = [
        "# State of MCP Server Conformance & Security (2026 Ecosystem Audit)",
        "",
        f"- **Generated:** `{payload['generated_at']}`",
        f"- **Scanner:** `mcpsheriff v{payload['mcpsheriff_version']}` "
        "(passive protocol, schema, HTTP security, OWASP safety checks; `--timeout 12s`)",
        f"- **Candidates Probed:** `{stats['candidates_total']}` "
        "(`npm`, `PyPI`, public Streamable HTTP endpoints)",
        f"- **Completed Full MCP Handshake (`MCP-PROTO-001 PASS`):** "
        f"`{stats['audited_handshake_ok']}` "
        f"(`stdio`: `{stats['stdio_count']}`, `http`: `{stats['http_count']}`)",
        "",
        "> **Methodology Note:** Stdio packages were pre-installed in isolated temporary "
        "environments so reported latencies measure protocol initialization & `tools/list` "
        "response time rather than package manager download time. Remote HTTP endpoints "
        "received strictly passive checks (no `--active-security` probing).",
        "",
        "## Headline Metrics",
        "",
        "| Metric | Result |",
        "| --- | --- |",
        f"| Audited Servers (Completed Handshake) | **{stats['audited_handshake_ok']}** "
        f"({stats['stdio_count']} stdio, {stats['http_count']} Streamable HTTP) |",
        f"| Full Conformance Pass Rate (`0 failed`, `0 errors`) | "
        f"**{stats['pass_count']}/{stats['audited_handshake_ok']} ({stats['pass_rate_pct']}%)** |",
        f"| At Least One Conformance / Security Failure | "
        f"**{stats['fail_count']}/{stats['audited_handshake_ok']} ({stats['fail_rate_pct']}%)** |",
        f"| Stdio Pass Rate | **{stats['stdio_pass_rate_pct']}%** "
        f"({stats['stdio_pass_count']}/{stats['stdio_count']}) |",
        f"| Streamable HTTP Pass Rate | **{stats['http_pass_rate_pct']}%** "
        f"({stats['http_pass_count']}/{stats['http_count']}) |",
        f"| Median / p95 `tools/list` Latency | **{stats['latency_p50_ms']} ms** / "
        f"**{stats['latency_p95_ms']} ms** |",
        "",
        "## Failure Breakdown by `mcpsheriff` Rule",
        "",
        "| Rule ID | Check Name | Severity | Fail Count | % of Handshake-OK Servers |",
        "| --- | --- | --- | ---: | ---: |",
    ]
    lines.extend(
        f"| `{item['rule_id']}` | `{item['name']}` | {item['severity']} | "
        f"{item['fail_count']} | {item['fail_pct']}% |"
        for item in stats["rule_failures"]
    )

    lines.extend(
        [
            "",
            "## Per-Server Audit Results (`MCP-PROTO-001 PASS`)",
            "",
            "| Server | Ecosystem | Transport | Verdict | Passed / Failed / Skipped | "
            "Tools | `tools/list` ms | Failing Rules |",
            "| --- | --- | --- | --- | --- | ---: | ---: | --- |",
        ]
    )
    for srv in evaluated:
        s = srv["summary"]
        failing = (
            ", ".join(
                f"`{r['rule_id']}`" for r in srv["results"] if r["status"] in ("fail", "error")
            )
            or "—"
        )
        lat = f"{srv['latency_ms']:.1f}" if srv["latency_ms"] is not None else "—"
        tcnt = str(srv["tools_count"]) if srv["tools_count"] is not None else "—"
        ver = srv.get("package_version") or (srv.get("server_info") or {}).get("version", "")
        label = f"`{srv['target']}`" + (f" ({ver})" if ver else "")
        if srv.get("note"):
            label += f" _{srv['note']}_"
        tr_kind = srv.get("transport") or srv["ecosystem"]
        lines.append(
            f"| {label} | {srv['ecosystem']} | {tr_kind} | **{srv['verdict']}** | "
            f"{s['passed']} / {s['failed']} / {s['skipped']} | {tcnt} | {lat} | {failing} |"
        )

    if failed_connect:
        lines.extend(
            [
                "",
                "## Excluded Targets (Unreachable, Auth-Gated, or Install/Handshake Failure)",
                "",
                "| Target | Ecosystem | Stage Status | Detail |",
                "| --- | --- | --- | --- |",
            ]
        )
        for srv in failed_connect:
            msg = srv.get("error") or next(
                (r["message"] for r in srv.get("results", []) if r["rule_id"] == "MCP-PROTO-001"),
                "Handshake did not complete",
            )
            msg = msg.replace("\n", " ").replace("|", "/")[:140]
            lines.append(f"| `{srv['target']}` | {srv['ecosystem']} | `{srv['status']}` | {msg} |")

    lines.extend(
        [
            "",
            "## Reproducibility",
            "",
            "```bash",
            "python3 benchmarks/ecosystem-audit-2026/run_audit.py",
            "```",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> None:
    if "--recompute" in sys.argv[1:]:
        _recompute_existing()
        return

    from mcpsheriff import __version__ as sheriff_version

    with tempfile.TemporaryDirectory(prefix="mcp-audit-") as td:
        tmp_root = Path(td)
        npm_cache = tmp_root / "npm-cache"
        uv_cache = tmp_root / "uv-cache"
        sandbox_files = tmp_root / "sandbox-files"
        sandbox_files.mkdir(parents=True)
        (sandbox_files / "sample.md").write_text("# Sample\nHello MCP\n", encoding="utf-8")

        arxiv_dir = tmp_root / "arxiv-cache"
        arxiv_dir.mkdir(parents=True)

        kg_file = tmp_root / "knowledge-graph.json"
        sqlite_db = tmp_root / "sample.db"
        with sqlite3.connect(sqlite_db) as conn:
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
            conn.execute("INSERT INTO items (name) VALUES ('sample')")
            conn.commit()

        git_repo = tmp_root / "git-repo"
        git_repo.mkdir()
        git_bin = shutil.which("git") or "git"
        subprocess.run([git_bin, "init", "-q"], cwd=git_repo, check=True)  # noqa: S603
        subprocess.run([git_bin, "config", "user.name", "Norma Audit"], cwd=git_repo, check=True)  # noqa: S603
        subprocess.run(  # noqa: S603
            [git_bin, "config", "user.email", "dev@normahub.cc"], cwd=git_repo, check=True
        )
        (git_repo / "README.md").write_text("# Audit Repo\n", encoding="utf-8")
        subprocess.run([git_bin, "add", "README.md"], cwd=git_repo, check=True)  # noqa: S603
        subprocess.run([git_bin, "commit", "-q", "-m", "init"], cwd=git_repo, check=True)  # noqa: S603

        subst = {
            "sandbox_files": str(sandbox_files),
            "arxiv_dir": str(arxiv_dir),
            "kg_file": str(kg_file),
            "sqlite_db": str(sqlite_db),
            "git_repo": str(git_repo),
        }

        records: list[dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = {
                pool.submit(
                    _prepare_and_run_target, spec, tmp_root, subst, npm_cache, uv_cache
                ): spec
                for spec in TARGETS
            }
            for fut in concurrent.futures.as_completed(futs):
                spec = futs[fut]
                rec = fut.result()
                records.append(rec)
                if rec["status"] == "evaluated":
                    print(
                        f"[OK] {spec.slug:<28} {rec['ecosystem']:<4} "
                        f"handshake={rec['handshake_status']} verdict={rec['verdict']} "
                        f"({rec['summary'].get('passed')}/{rec['summary'].get('total')})",
                        flush=True,
                    )
                else:
                    err_preview = str(rec.get("error", ""))[:80]
                    print(
                        f"[SKIP] {spec.slug:<26} {spec.ecosystem:<4} "
                        f"{rec['status']}: {err_preview}",
                        flush=True,
                    )

    order = {spec.slug: idx for idx, spec in enumerate(TARGETS)}
    records.sort(key=lambda r: order.get(r["slug"], 999))
    payload = _build_payload(records, sheriff_version)
    s = payload["stats"]

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    REPORT_PATH.write_text(_generate_markdown_report(payload), encoding="utf-8")
    print(
        f"\nAUDIT COMPLETE: {s['audited_handshake_ok']} handshake-OK servers "
        f"({s['pass_count']} PASS / {s['fail_count']} FAIL, {s['pass_rate_pct']}% pass rate)"
    )


if __name__ == "__main__":
    main()
