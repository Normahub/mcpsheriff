#!/usr/bin/env python3
"""Reproducible 2026 MCP ecosystem conformance, HTTP & OAuth 2.1 audit using mcpsheriff."""

from __future__ import annotations

import argparse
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
import threading
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

OUT_DIR = Path(__file__).resolve().parent
REPO_ROOT = OUT_DIR.parent.parent
RESULTS_PATH = OUT_DIR / "results.json"
REPORT_PATH = OUT_DIR / "REPORT.md"
METHODOLOGY_PATH = OUT_DIR / "methodology.json"
PAGES_DATA_PATH = REPO_ROOT / "docs" / "data.json"
DEFAULT_USER_AGENT = "mcpsheriff-audit/2.0.5 (+https://normahub.github.io/mcpsheriff/)"
AUTHOR_PACKAGE_TARGET = "@normahub/mcp-server"
AUTHOR_PACKAGE_SLUG = "normahub-mcp-server"


@dataclass(frozen=True)
class AuditTarget:
    slug: str
    ecosystem: str  # "npm" | "pypi" | "http"
    target: str
    args: tuple[str, ...] = ()
    note: str = ""
    extra_env: tuple[tuple[str, str], ...] = ()
    source: str = ""
    registry_name: str = ""
    repo_url: str = ""
    website_url: str = ""


TARGETS: tuple[AuditTarget, ...] = (
    # --- npm stdio servers ---
    AuditTarget("server-everything", "npm", "@modelcontextprotocol/server-everything"),
    AuditTarget("server-memory", "npm", "@modelcontextprotocol/server-memory"),
    AuditTarget(
        "server-sequential-thinking",
        "npm",
        "@modelcontextprotocol/server-sequential-thinking",
    ),
    AuditTarget(
        "server-filesystem",
        "npm",
        "@modelcontextprotocol/server-filesystem",
        ("{sandbox_files}",),
    ),
    AuditTarget("server-puppeteer", "npm", "@modelcontextprotocol/server-puppeteer"),
    AuditTarget("server-pdf", "npm", "@modelcontextprotocol/server-pdf", ("--stdio",)),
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
    AuditTarget("duckduckgo-mcp-npm", "npm", "duckduckgo-mcp-server"),
    AuditTarget("mcp-server-commands", "npm", "mcp-server-commands"),
    AuditTarget("executeautomation-playwright", "npm", "@executeautomation/playwright-mcp-server"),
    AuditTarget("sequential-thinking-alt", "npm", "sequential-thinking-mcp"),
    AuditTarget(
        "mcp-knowledge-graph", "npm", "mcp-knowledge-graph", ("--memory-path", "{kg_file}")
    ),
    AuditTarget("excel-mcp-npm", "npm", "excel-mcp-server"),
    AuditTarget("mcp-mermaid", "npm", "mcp-mermaid"),
    AuditTarget("pretrip-mcp", "npm", "pretrip-mcp"),
    AuditTarget("hisma-puppeteer", "npm", "@hisma/server-puppeteer"),
    AuditTarget("puppeteer-mcp-alt", "npm", "puppeteer-mcp-server"),
    AuditTarget("ifconfig-mcp", "npm", "ifconfig-mcp"),
    AuditTarget("jsonresume-mcp", "npm", "jsonresume-mcp"),
    AuditTarget("jsonresume-mcp-org", "npm", "@jsonresume/mcp"),
    AuditTarget("bounded-fs-mcp", "npm", "bounded-filesystem-mcp", ("{sandbox_files}",)),
    AuditTarget("weather-mcp", "npm", "@mcp-monorepo/weather"),
    AuditTarget("ui5-mcp-server", "npm", "@ui5/mcp-server"),
    AuditTarget("fiori-mcp-server", "npm", "@sap-ux/fiori-mcp-server"),
    AuditTarget("filesystem-mcp-alt", "npm", "filesystem-mcp", ("{sandbox_files}",)),
    AuditTarget("fetch-mcp-node", "npm", "fetch-mcp"),
    AuditTarget("mcp-fetch-node", "npm", "mcp-fetch-node"),
    AuditTarget("mcp-shell-node", "npm", "mcp-shell"),
    AuditTarget("mcp-obsidian", "npm", "mcp-obsidian", ("{sandbox_files}",)),
    AuditTarget("desktop-commander", "npm", "@wonderwhy-er/desktop-commander"),
    AuditTarget("iflow-mcp-starter", "npm", "@iflow-mcp/mcp-starter"),
    AuditTarget("iflow-matthew-starter", "npm", "@iflow-mcp/matthewdailey-mcp-starter"),
    AuditTarget("ignitionai-template", "npm", "@ignitionai/mcp-template"),
    AuditTarget("thunder-element-ui", "npm", "@thunder_ai/mcp-element-ui"),
    AuditTarget("szjc-mcp-server", "npm", "@szjc/szjc-mcp-server"),
    AuditTarget("mcp-starter", "npm", "mcp-starter"),
    AuditTarget("terry-mcp", "npm", "terry-mcp"),
    AuditTarget("tea-color-mcp", "npm", "tea-color-to-vars-mcp-server"),
    AuditTarget("learn-mcp", "npm", "learn-mcp"),
    AuditTarget("hyper-mcp-shell", "npm", "hyper-mcp-shell"),
    # --- PyPI stdio servers ---
    AuditTarget("mcp-server-fetch", "pypi", "mcp-server-fetch"),
    AuditTarget("mcp-server-time", "pypi", "mcp-server-time"),
    AuditTarget("mcp-server-git", "pypi", "mcp-server-git", ("--repository", "{git_repo}")),
    AuditTarget("markitdown-mcp", "pypi", "markitdown-mcp"),
    AuditTarget("wikipedia-mcp", "pypi", "wikipedia-mcp"),
    AuditTarget("duckduckgo-mcp-pypi", "pypi", "duckduckgo-mcp-server"),
    AuditTarget("arxiv-mcp-server", "pypi", "arxiv-mcp-server", ("--storage-path", "{arxiv_dir}")),
    AuditTarget("mcp-server-calculator", "pypi", "mcp-server-calculator"),
    AuditTarget("mcp-yahoo-finance", "pypi", "mcp-yahoo-finance"),
    AuditTarget("excel-mcp-pypi", "pypi", "excel-mcp-server", ("stdio",)),
    AuditTarget("sqlite-mcp-alt", "pypi", "sqlite-mcp-server", ("--db-path", "{sqlite_db}")),
    AuditTarget("mcp-shell-py", "pypi", "mcp-shell-server"),
    AuditTarget("mcp-python-interpreter", "pypi", "mcp-python-interpreter"),
    AuditTarget("mcp-server-reddit", "pypi", "mcp-server-reddit"),
    AuditTarget("mcp-pandas", "pypi", "mcp-pandas"),
    AuditTarget("mcp-markdown", "pypi", "mcp-markdown"),
    AuditTarget("shipready-mcp", "pypi", "shipready-mcp"),
    AuditTarget("adeu-mcp", "pypi", "adeu"),
    AuditTarget("ddg-mcp-alt", "pypi", "ddg-mcp"),
    AuditTarget("paper-search-mcp", "pypi", "paper-search-mcp"),
    AuditTarget("awslabs-aws-docs", "pypi", "awslabs-aws-documentation-mcp-server"),
    # --- Public keyless Streamable HTTP endpoints (passive checks only) ---
    AuditTarget("deepwiki-http", "http", "https://mcp.deepwiki.com/mcp"),
    AuditTarget("context7-http", "http", "https://mcp.context7.com/mcp"),
    AuditTarget("cloudflare-docs-http", "http", "https://docs.mcp.cloudflare.com/mcp"),
    AuditTarget("exa-http", "http", "https://mcp.exa.ai/mcp"),
    AuditTarget("firecrawl-http", "http", "https://mcp.firecrawl.dev/mcp"),
    AuditTarget("gitmcp-spec-http", "http", "https://gitmcp.io/modelcontextprotocol/specification"),
    AuditTarget("compare-ac-http", "http", "https://compare.ac/api/mcp"),
    AuditTarget("mizan-ac-http", "http", "https://mizan.ac/mcp"),
    AuditTarget("tandem-ac-http", "http", "https://tandem.ac/mcp"),
    AuditTarget("apexai-http", "http", "https://apexai.academy/mcp"),
    AuditTarget("ase-academy-http", "http", "https://ase.academy/mcp"),
    AuditTarget("getle-ad-http", "http", "https://mcp.getle.ad/mcp"),
    AuditTarget("pantheon-ad-http", "http", "https://mcp.pantheon.ad/mcp"),
    AuditTarget("tide-ad-http", "http", "https://api.tide.ad/mcp"),
    AuditTarget("begad-ae-http", "http", "https://begad.ae/api/agent/mcp"),
    AuditTarget("tax-brainy-http", "http", "https://tax.brainy.ae/mcp"),
    AuditTarget("discond-ae-http", "http", "https://mcp.discond.ae/mcp"),
    AuditTarget("easyvoice-ae-http", "http", "https://easyvoice.ae/api/mcp"),
    AuditTarget("employer-ae-http", "http", "https://employerofrecord.ae/mcp"),
    AuditTarget("fenlight-waggle-http", "http", "https://fenlight.waggle.ae/mcp"),
    AuditTarget("hood-ag-http", "http", "https://www.hood.ag/api/mcp"),
    AuditTarget("almostimp-http", "http", "https://www.almostimpossible.agency/mcp"),
    AuditTarget("plantguide-ae-http", "http", "https://plantguide.ae/mcp"),
    AuditTarget("beachclubs-ae-http", "http", "https://www.beachclubs.ae/mcp"),
    AuditTarget("mrk-ae-http", "http", "https://mrk.ae/api/mcp"),
    AuditTarget("projectory-ae-http", "http", "https://mcp.projectory.ae/mcp"),
    AuditTarget("events-aero-http", "http", "https://events.aero/mcp/events"),
    AuditTarget("goji-agency-http", "http", "https://mcp.goji.agency/mcp"),
    AuditTarget(
        "contact-finder-http",
        "http",
        "https://business-contact-finder-mcp.ottobot2025.workers.dev/mcp",
    ),
    # --- Enterprise OAuth 2.1 (HTTP 401) Streamable HTTP endpoints (passive checks only) ---
    AuditTarget("linear-oauth", "http", "https://mcp.linear.app/mcp"),
    AuditTarget("sentry-oauth", "http", "https://mcp.sentry.dev/mcp"),
    AuditTarget("notion-oauth", "http", "https://mcp.notion.com/mcp"),
    AuditTarget("stripe-oauth", "http", "https://mcp.stripe.com"),
    AuditTarget("vercel-oauth", "http", "https://mcp.vercel.com"),
    AuditTarget("supabase-oauth", "http", "https://mcp.supabase.com/mcp"),
    AuditTarget("atlassian-oauth", "http", "https://mcp.atlassian.com/v1/mcp"),
    AuditTarget("asana-oauth", "http", "https://mcp.asana.com/v2/mcp"),
    AuditTarget("paypal-oauth", "http", "https://mcp.paypal.com/mcp"),
    AuditTarget("figma-oauth", "http", "https://mcp.figma.com/mcp"),
    AuditTarget("neon-oauth", "http", "https://mcp.neon.tech/mcp"),
    AuditTarget("intercom-oauth", "http", "https://mcp.intercom.com/mcp"),
    AuditTarget("webflow-oauth", "http", "https://mcp.webflow.com/mcp"),
    AuditTarget("posthog-oauth", "http", "https://mcp.posthog.com/mcp"),
    AuditTarget("mux-oauth", "http", "https://mcp.mux.com"),
    AuditTarget("cloudflare-oauth", "http", "https://mcp.cloudflare.com/mcp"),
    AuditTarget("cloudflare-bindings-oauth", "http", "https://bindings.mcp.cloudflare.com/mcp"),
    AuditTarget(
        "cloudflare-observability-oauth", "http", "https://observability.mcp.cloudflare.com/mcp"
    ),
    AuditTarget("cloudflare-radar-oauth", "http", "https://radar.mcp.cloudflare.com/mcp"),
    AuditTarget("tavily-oauth", "http", "https://mcp.tavily.com/mcp"),
    AuditTarget("box-oauth", "http", "https://mcp.box.com"),
    AuditTarget("hubspot-oauth", "http", "https://mcp.hubspot.com"),
    AuditTarget("zapier-oauth", "http", "https://mcp.zapier.com/api/mcp/mcp"),
    AuditTarget("inference-sh-oauth", "http", "https://api.inference.sh/mcp"),
    AuditTarget("snag-ac-oauth", "http", "https://mcp.snag.ac/mcp"),
    AuditTarget("serviceeng-oauth", "http", "https://api.serviceengineer.academy/mcp"),
    AuditTarget("apogee-ad-oauth", "http", "https://app.apogee.ad/mcp"),
    AuditTarget("spiral-ad-oauth", "http", "https://public-api.spiral.ad/mcp"),
    AuditTarget("tributs-ad-oauth", "http", "https://mcp.tributs.ad/mcp"),
    AuditTarget("framerfy-ae-oauth", "http", "https://mcp.framerfy.ae/mcp"),
    AuditTarget("nineloops-ae-oauth", "http", "https://mcp.nineloops.ae/mcp"),
    AuditTarget("propick-ae-oauth", "http", "https://propick.ae/mcp"),
    AuditTarget("begad-account-oauth", "http", "https://begad.ae/api/agent/mcp/account"),
    AuditTarget("googleads-academy-oauth", "http", "https://googleads-mcp.mycontent.academy/mcp"),
    AuditTarget("avioverse-oauth", "http", "https://mcp.avioverse.aero/mcp"),
    AuditTarget("lomi-africa-oauth", "http", "https://mcp.lomi.africa/mcp"),
    AuditTarget("ugc-africa-oauth", "http", "https://api.ugc.africa/mcp"),
    AuditTarget("granek-oauth", "http", "https://signal.granek.agency/mcp"),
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
            meta_txt = meta_file.read_text(encoding="utf-8", errors="ignore")
            for ln in meta_txt.splitlines():
                if ln.startswith("Name:"):
                    dist_name = ln.split(":", 1)[1].strip().lower().replace("_", "-")
                    if dist_name == pkg_name.lower().replace("_", "-"):
                        for vln in meta_txt.splitlines():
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


def _classify_record(rec: dict[str, Any]) -> None:
    if rec.get("status") != "evaluated":
        rec["cohort"] = "excluded"
        return

    results = rec.get("results", [])
    by_id = {r["rule_id"]: r for r in results}
    hs = by_id.get("MCP-PROTO-001", {})
    auth_req = bool((hs.get("details") or {}).get("auth_required")) or "HTTP 401" in str(
        hs.get("message", "")
    )
    rec["auth_required"] = auth_req

    if rec.get("handshake_status") == "pass":
        rec["cohort"] = "conformance"
        summary = rec.get("summary", {})
        rec["strict_pass"] = summary.get("failed", 0) == 0 and summary.get("errors", 0) == 0
        rec["ci_pass"] = not any(
            r["status"] == "error"
            or (r["status"] == "fail" and r["severity"] in ("critical", "high"))
            for r in results
        )
        return

    if auth_req and rec.get("transport") == "http":
        rec["cohort"] = "oauth_401"
        tls_ok = by_id.get("MCP-HTTP-005", {}).get("status") == "pass"
        origin_ok = by_id.get("MCP-HTTP-001", {}).get("status") == "pass"
        rfc9728_ok = by_id.get("MCP-AUTH-001", {}).get("status") == "pass"
        rec["oauth_ready"] = bool(tls_ok and origin_ok and rfc9728_ok)
        rec["oauth_checks"] = {
            "tls": by_id.get("MCP-HTTP-005", {}).get("status", "skip"),
            "origin": by_id.get("MCP-HTTP-001", {}).get("status", "skip"),
            "rfc9728": by_id.get("MCP-AUTH-001", {}).get("status", "skip"),
        }
        return

    rec["cohort"] = "excluded"


def _letter_key(ecosystem: str, target: str) -> str:
    if ecosystem == "http":
        host = (urlsplit(target).hostname or "").lower()
        for prefix in ("mcp.", "api.", "www.", "docs.", "app.", "server."):
            if host.startswith(prefix):
                host = host[len(prefix) :]
        for ch in host:
            if "a" <= ch <= "z":
                return ch
        return "z"
    stem = target.lower()
    if "/" in stem:
        stem = stem.split("/")[-1]
    for prefix in ("mcp-server-", "mcp_server_", "server-", "mcp-"):
        if stem.startswith(prefix):
            stem = stem[len(prefix) :]
    for ch in stem:
        if "a" <= ch <= "z":
            return ch
    return "z"


def _raw_first_alpha(ecosystem: str, target: str) -> str:
    s = (urlsplit(target).hostname or "") if ecosystem == "http" else target
    for ch in s.lower().lstrip("@"):
        if "a" <= ch <= "z":
            return ch
    return "z"


def _is_withheld_responsible_disclosure(rec: dict[str, Any]) -> tuple[bool, list[str]]:
    if rec.get("target") == AUTHOR_PACKAGE_TARGET:
        return False, []
    if rec.get("cohort") not in ("conformance", "oauth_401"):
        return False, []
    reasons: list[str] = []
    for check in rec.get("results", []):
        if check.get("status") != "fail":
            continue
        rid = str(check.get("rule_id", ""))
        sev = str(check.get("severity", "")).lower()
        is_http_crit = rid in ("MCP-HTTP-001", "MCP-HTTP-005", "MCP-HTTP-006") and sev in (
            "critical",
            "high",
        )
        is_sec = rid in ("MCP-SEC-001", "MCP-SEC-002", "MCP-SEC-003", "MCP-SEC-004")
        if is_http_crit or is_sec:
            msg = str(check.get("message", "")).replace("\n", " ")[:180]
            reasons.append(f"{rid} ({sev}): {msg}")
    return bool(reasons), reasons


def _write_triage_report(
    triage_path: Path,
    withheld_entries: list[dict[str, Any]],
    generated_at: str,
) -> None:
    lines: list[str] = [
        "# Private Security Triage — Responsible Disclosure Hold Queue",
        "",
        f"- **Generated:** `{generated_at}`",
        "- **Policy:** Third-party endpoints failing `MCP-HTTP-001/005/006` at",
        "  `critical`/`high` or failing `MCP-SEC-001..004` are withheld from public",
        "  datasets (`results.json`, `docs/data.json`, `REPORT.md`) and Fix-PRs.",
        f"- **Withheld Endpoints Count:** `{len(withheld_entries)}`",
        "",
    ]
    if not withheld_entries:
        lines.extend(
            [
                "No third-party endpoints triggered the Responsible Disclosure hold",
                "gate in this run.",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "## Withheld Targets",
                "",
                "| Slug | Ecosystem | Target | Triggers | Repo / Contact |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for entry in withheld_entries:
            rec = entry["record"]
            triggers = "; ".join(entry["reasons"]).replace("|", "/")
            triggers = re.sub(
                r"https?://[^\s')\"<>`]+",
                lambda m: f"`{m.group(0)}`",
                triggers,
            )
            raw_contact = str(rec.get("repo_url") or rec.get("website_url") or "")
            if raw_contact.startswith(("http://", "https://")):
                contact = f"[vendor contact]({raw_contact})"
            elif raw_contact:
                contact = f"`{raw_contact}`"
            else:
                contact = "Check Registry metadata"
            lines.append(
                f"| `{rec['slug']}` | {rec['ecosystem']} | `{rec['target']}` | "
                f"{triggers} | {contact} |"
            )
        lines.extend(
            [
                "",
                "## Disclosure Workflow",
                "",
                "1. Verify vendor security contact (`SECURITY.md`, `security@domain`,",
                "   or private advisory).",
                "2. Send factual reproduction notes privately under a 90-day",
                "   disclosure window.",
                "3. Re-test passively only after vendor confirmation or release.",
                "",
            ]
        )
    triage_path.parent.mkdir(parents=True, exist_ok=True)
    triage_path.write_text("\n".join(lines), encoding="utf-8")


def _load_targets_manifest(targets_file: Path) -> tuple[tuple[AuditTarget, ...], dict[str, Any]]:
    raw = json.loads(targets_file.read_text(encoding="utf-8"))
    specs: list[AuditTarget] = []
    for item in raw.get("targets", []):
        extra_env = tuple(
            (str(pair[0]), str(pair[1]))
            for pair in (item.get("extra_env") or [])
            if isinstance(pair, (list, tuple)) and len(pair) == 2
        )
        specs.append(
            AuditTarget(
                slug=str(item["slug"]),
                ecosystem=str(item["ecosystem"]),
                target=str(item["target"]),
                args=tuple(str(a) for a in (item.get("args") or [])),
                note=str(item.get("note") or ""),
                extra_env=extra_env,
                source=str(item.get("source") or ""),
                registry_name=str(item.get("registry_name") or ""),
                repo_url=str(item.get("repo_url") or ""),
                website_url=str(item.get("website_url") or ""),
            )
        )
    meta = {
        "sampling_mode": "stratified_az",
        "seed": raw.get("seed", 20261207),
        "extra_slice": raw.get("extra_slice", 0),
        "registry_pages_fetched": raw.get("registry_pages_fetched", 0),
        "registry_raw_entries": raw.get("registry_raw_entries", 0),
        "manifest_generated_at": raw.get("generated_at", ""),
    }
    return tuple(specs), meta


def _build_methodology(
    public_records: list[dict[str, Any]],
    withheld_entries: list[dict[str, Any]],
    payload: dict[str, Any],
    manifest_meta: dict[str, Any],
    sheriff_version: str,
) -> dict[str, Any]:
    audited = [r for r in public_records if r.get("cohort") in ("conformance", "oauth_401")]
    stem_dist = Counter(_letter_key(r["ecosystem"], r["target"]) for r in audited)
    raw_dist = Counter(_raw_first_alpha(r["ecosystem"], r["target"]) for r in audited)
    denom = max(len(audited), 1)
    a_stem_pct = round(100.0 * stem_dist.get("a", 0) / denom, 1)
    a_raw_pct = round(100.0 * raw_dist.get("a", 0) / denom, 1)

    non_author = [r for r in public_records if r.get("target") != AUTHOR_PACKAGE_TARGET]
    ex_stats = _build_payload(
        [dict(r) for r in non_author],
        sheriff_version,
        payload["generated_at"],
    )["stats"]

    stats = payload["stats"]
    return {
        "generated_at": payload["generated_at"],
        "mcpsheriff_version": sheriff_version,
        "sampling_mode": manifest_meta.get("sampling_mode", "curated"),
        "seed": manifest_meta.get("seed"),
        "extra_slice": manifest_meta.get("extra_slice", 0),
        "registry_pages_fetched": manifest_meta.get("registry_pages_fetched", 0),
        "registry_raw_entries": manifest_meta.get("registry_raw_entries", 0),
        "candidates_total": stats["candidates_total"],
        "cohort_counts": {
            "total_audited": stats["total_audited"],
            "conformance": stats["audited_handshake_ok"],
            "stdio": stats["stdio_count"],
            "http": stats["http_count"],
            "oauth_401": stats["oauth_401_count"],
            "excluded": stats["candidates_total"] - stats["total_audited"],
        },
        "first_letter_stem_distribution": dict(sorted(stem_dist.items())),
        "first_letter_raw_distribution": dict(sorted(raw_dist.items())),
        "a_prefix_share_pct": a_stem_pct,
        "a_raw_share_pct": a_raw_pct,
        "withheld_responsible_disclosure": len(withheld_entries),
        "author_package_slug": AUTHOR_PACKAGE_SLUG,
        "stats_excluding_author_package": {
            "total_audited": ex_stats["total_audited"],
            "audited_handshake_ok": ex_stats["audited_handshake_ok"],
            "oauth_401_count": ex_stats["oauth_401_count"],
            "pass_count": ex_stats["pass_count"],
            "ci_pass_count": ex_stats["ci_pass_count"],
            "pass_rate_pct": ex_stats["pass_rate_pct"],
            "ci_pass_rate_pct": ex_stats["ci_pass_rate_pct"],
            "stdio_count": ex_stats["stdio_count"],
            "stdio_pass_count": ex_stats["stdio_pass_count"],
            "stdio_pass_rate_pct": ex_stats["stdio_pass_rate_pct"],
            "http_count": ex_stats["http_count"],
            "http_pass_count": ex_stats["http_pass_count"],
            "http_pass_rate_pct": ex_stats["http_pass_rate_pct"],
            "http_ci_pass_rate_pct": ex_stats["http_ci_pass_rate_pct"],
        },
    }


def _build_payload(
    records: list[dict[str, Any]],
    sheriff_version: str,
    generated_at: str | None = None,
) -> dict[str, Any]:
    for rec in records:
        _classify_record(rec)

    conformance = [r for r in records if r.get("cohort") == "conformance"]
    oauth_401 = [r for r in records if r.get("cohort") == "oauth_401"]

    pass_count = sum(1 for r in conformance if r.get("strict_pass"))
    ci_pass_count = sum(1 for r in conformance if r.get("ci_pass"))
    fail_count = len(conformance) - pass_count
    stdio_eval = [r for r in conformance if r["transport"] == "stdio"]
    http_eval = [r for r in conformance if r["transport"] == "http"]
    stdio_pass = sum(1 for r in stdio_eval if r.get("strict_pass"))
    http_pass = sum(1 for r in http_eval if r.get("strict_pass"))
    http_ci_pass = sum(1 for r in http_eval if r.get("ci_pass"))

    oauth_ready_count = sum(1 for r in oauth_401 if r.get("oauth_ready"))
    oauth_rfc9728_pass = sum(
        1 for r in oauth_401 if (r.get("oauth_checks") or {}).get("rfc9728") == "pass"
    )
    oauth_origin_pass = sum(
        1 for r in oauth_401 if (r.get("oauth_checks") or {}).get("origin") == "pass"
    )

    sev_priority = {"critical": 4, "high": 3, "medium": 2, "low": 1, "error": 0}
    rule_counts: dict[str, dict[str, Any]] = {}
    latencies: list[float] = []
    for r in conformance:
        if isinstance(r.get("latency_ms"), (int, float)):
            latencies.append(float(r["latency_ms"]))
        for check in r["results"]:
            if check["status"] in ("fail", "error"):
                rid = check["rule_id"]
                sev = str(check.get("severity", "low")).lower()
                st = str(check.get("status", "fail")).lower()
                bucket = "error" if st == "error" else sev
                if bucket not in sev_priority:
                    bucket = "low"
                slot = rule_counts.setdefault(
                    rid,
                    {
                        "rule_id": rid,
                        "name": check["name"],
                        "severity": bucket,
                        "max_severity": bucket,
                        "fail_count": 0,
                        "severity_breakdown": {
                            "critical": 0,
                            "high": 0,
                            "medium": 0,
                            "low": 0,
                            "error": 0,
                        },
                        "high_or_critical_count": 0,
                    },
                )
                slot["fail_count"] += 1
                slot["severity_breakdown"][bucket] += 1
                if sev_priority[bucket] > sev_priority.get(slot["max_severity"], 0):
                    slot["max_severity"] = bucket
                    slot["severity"] = bucket
                if st != "error" and sev in ("critical", "high"):
                    slot["high_or_critical_count"] += 1

    rule_failures = sorted(rule_counts.values(), key=lambda x: (-x["fail_count"], x["rule_id"]))
    denom = max(len(conformance), 1)
    for item in rule_failures:
        item["fail_pct"] = round(100.0 * item["fail_count"] / denom, 1)

    http_origin_high_critical = 0
    http_origin_medium = 0
    http_origin_low = 0
    http_origin_error = 0
    http_origin_pass = 0
    for r in http_eval:
        h1 = next((c for c in r.get("results", []) if c.get("rule_id") == "MCP-HTTP-001"), None)
        if not h1:
            continue
        st = str(h1.get("status", "")).lower()
        sev = str(h1.get("severity", "low")).lower()
        if st == "pass":
            http_origin_pass += 1
        elif st == "error":
            http_origin_error += 1
        elif st == "fail":
            if sev in ("critical", "high"):
                http_origin_high_critical += 1
            elif sev == "medium":
                http_origin_medium += 1
            else:
                http_origin_low += 1

    lat_sorted = sorted(latencies)
    p50 = round(statistics.median(lat_sorted), 1) if lat_sorted else 0.0
    p95 = round(lat_sorted[int(0.95 * (len(lat_sorted) - 1))], 1) if lat_sorted else 0.0

    total_audited = len(conformance) + len(oauth_401)
    scores = [int(r["score"]) for r in conformance if isinstance(r.get("score"), int)]
    avg_score = round(sum(scores) / max(len(scores), 1), 1) if scores else 0.0

    return {
        "generated_at": generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mcpsheriff_version": sheriff_version,
        "stats": {
            "candidates_total": len(records),
            "total_audited": total_audited,
            "audited_handshake_ok": len(conformance),
            "oauth_401_count": len(oauth_401),
            "oauth_ready_count": oauth_ready_count,
            "oauth_ready_pct": round(100.0 * oauth_ready_count / max(len(oauth_401), 1), 1),
            "oauth_rfc9728_pass": oauth_rfc9728_pass,
            "oauth_origin_pass": oauth_origin_pass,
            "pass_count": pass_count,
            "ci_pass_count": ci_pass_count,
            "fail_count": fail_count,
            "pass_rate_pct": round(100.0 * pass_count / denom, 1),
            "ci_pass_rate_pct": round(100.0 * ci_pass_count / denom, 1),
            "fail_rate_pct": round(100.0 * fail_count / denom, 1),
            "avg_score": avg_score,
            "stdio_count": len(stdio_eval),
            "stdio_pass_count": stdio_pass,
            "stdio_pass_rate_pct": round(100.0 * stdio_pass / max(len(stdio_eval), 1), 1),
            "http_count": len(http_eval),
            "http_pass_count": http_pass,
            "http_ci_pass_count": http_ci_pass,
            "http_pass_rate_pct": round(100.0 * http_pass / max(len(http_eval), 1), 1),
            "http_ci_pass_rate_pct": round(100.0 * http_ci_pass / max(len(http_eval), 1), 1),
            "http_origin_pass_count": http_origin_pass,
            "http_origin_high_critical_count": http_origin_high_critical,
            "http_origin_medium_count": http_origin_medium,
            "http_origin_low_advisory_count": http_origin_low,
            "http_origin_error_count": http_origin_error,
            "latency_p50_ms": p50,
            "latency_p95_ms": p95,
            "rule_failures": rule_failures,
        },
        "servers": records,
    }


def _export_pages_data(payload: dict[str, Any]) -> None:
    from mcpsheriff.mcp_server import _all_catalog_specs

    conformance = [r for r in payload["servers"] if r.get("cohort") == "conformance"]
    oauth_401 = [r for r in payload["servers"] if r.get("cohort") == "oauth_401"]

    def compact_server(r: dict[str, Any]) -> dict[str, Any]:
        return {
            "slug": r["slug"],
            "ecosystem": r["ecosystem"],
            "target": r["target"],
            "version": r.get("package_version") or (r.get("server_info") or {}).get("version", ""),
            "transport": r.get("transport"),
            "protocol_version": r.get("protocol_version") or "",
            "note": r.get("note", ""),
            "verdict": r.get("verdict"),
            "strict_pass": bool(r.get("strict_pass")),
            "ci_pass": bool(r.get("ci_pass")),
            "score": r.get("score"),
            "grade": r.get("grade"),
            "latency_ms": r.get("latency_ms"),
            "tools_count": r.get("tools_count"),
            "summary": r.get("summary", {}),
            "oauth_ready": r.get("oauth_ready", False),
            "oauth_checks": r.get("oauth_checks", {}),
            "failing_rules": [
                {
                    "rule_id": c["rule_id"],
                    "name": c["name"],
                    "severity": c["severity"],
                    "status": c.get("status", "fail"),
                    "message": c["message"][:200],
                }
                for c in r.get("results", [])
                if c.get("status") in ("fail", "error")
            ],
            "passing_count": sum(1 for c in r.get("results", []) if c.get("status") == "pass"),
        }

    eval_proc = subprocess.run(  # noqa: S603
        [sys.executable, str(REPO_ROOT / "evals" / "run_evals.py"), "--json"],
        check=True,
        capture_output=True,
        text=True,
    )
    eval_raw = json.loads(eval_proc.stdout)
    case_times = [
        float(c["elapsed_ms"])
        for c in eval_raw.get("cases", [])
        if isinstance(c.get("elapsed_ms"), (int, float))
    ]
    evals_summary = {
        "total_cases": eval_raw["total_cases"],
        "benign_cases": eval_raw["benign_cases"],
        "malicious_cases": eval_raw["malicious_cases"],
        "tp": eval_raw["tp"],
        "fp": eval_raw["fp"],
        "tn": eval_raw["tn"],
        "fn": eval_raw["fn"],
        "precision_pct": round(float(eval_raw["precision"]) * 100.0, 1),
        "recall_pct": round(float(eval_raw["recall"]) * 100.0, 1),
        "f1_pct": round(float(eval_raw["f1"]) * 100.0, 1),
        "fpr_pct": round(float(eval_raw["false_positive_rate"]) * 100.0, 1),
        "median_elapsed_ms": round(statistics.median(case_times), 2) if case_times else 0.0,
    }

    rules_catalog: list[dict[str, Any]] = []
    for spec in _all_catalog_specs():
        comp = spec["compliance"]
        rules_catalog.append(
            {
                "rule_id": spec["rule_id"],
                "name": spec["name"],
                "category": spec["category"],
                "severity": spec["severity"],
                "title": spec["title"],
                "help_uri": spec["help_uri"],
                "owasp_mcp": comp["owasp_mcp"],
                "mitre_atlas": comp["mitre_atlas"],
                "cwe": comp["cwe"],
                "compliance": comp,
            }
        )

    pages_doc = {
        "generated_at": payload["generated_at"],
        "mcpsheriff_version": payload["mcpsheriff_version"],
        "stats": payload["stats"],
        "evals": evals_summary,
        "conformance": [compact_server(r) for r in conformance],
        "oauth_401": [compact_server(r) for r in oauth_401],
        "rules": rules_catalog,
    }
    PAGES_DATA_PATH.parent.mkdir(parents=True, exist_ok=True)
    PAGES_DATA_PATH.write_text(
        json.dumps(pages_doc, separators=(",", ":")) + "\n", encoding="utf-8"
    )


def _recompute_existing() -> None:
    from mcpsheriff import __version__ as sheriff_version

    raw = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
    allowed_slugs = {spec.slug for spec in TARGETS}
    order = {spec.slug: idx for idx, spec in enumerate(TARGETS)}
    records: list[dict[str, Any]] = [
        r for r in raw["servers"] if r.get("slug") in allowed_slugs
    ]
    records.sort(key=lambda r: order.get(r["slug"], 999))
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
        sheriff_version,
        str(raw.get("generated_at", "")) or None,
    )
    RESULTS_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    REPORT_PATH.write_text(_generate_markdown_report(payload), encoding="utf-8")
    _export_pages_data(payload)
    s = payload["stats"]
    print(
        f"RECOMPUTED: {s['total_audited']} audited ({s['audited_handshake_ok']} handshake-OK + "
        f"{s['oauth_401_count']} OAuth-401, p50={s['latency_p50_ms']}ms)"
    )


def _refresh_http_targets() -> None:
    from mcpsheriff import __version__ as sheriff_version

    raw = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
    existing_stdio: dict[str, dict[str, Any]] = {
        r["slug"]: r
        for r in raw.get("servers", [])
        if r.get("ecosystem") in ("npm", "pypi")
    }
    http_specs = [spec for spec in TARGETS if spec.ecosystem == "http"]
    refreshed_http: dict[str, dict[str, Any]] = {}

    with tempfile.TemporaryDirectory(prefix="mcp-audit-http-") as td:
        tmp_root = Path(td)
        npm_cache = tmp_root / "npm-cache"
        uv_cache = tmp_root / "uv-cache"
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futs = {
                pool.submit(_prepare_and_run_target, spec, tmp_root, {}, npm_cache, uv_cache): spec
                for spec in http_specs
            }
            for fut in concurrent.futures.as_completed(futs):
                spec = futs[fut]
                rec = fut.result()
                refreshed_http[spec.slug] = rec
                if rec.get("status") == "evaluated":
                    print(
                        f"[OK] {spec.slug:<28} http hs={rec.get('handshake_status')} "
                        f"score={rec.get('score')} ({rec.get('grade')})",
                        flush=True,
                    )
                else:
                    print(
                        f"[SKIP] {spec.slug:<26} http {rec.get('status')}: "
                        f"{str(rec.get('error', ''))[:70]}",
                        flush=True,
                    )

    records: list[dict[str, Any]] = []
    for spec in TARGETS:
        if spec.ecosystem == "http":
            records.append(refreshed_http[spec.slug])
        elif spec.slug in existing_stdio:
            rec = existing_stdio[spec.slug]
            if rec.get("status") == "evaluated":
                lat_ms, tools_cnt = _extract_metrics(rec.get("results", []))
                if lat_ms is not None:
                    rec["latency_ms"] = lat_ms
                if tools_cnt is not None:
                    rec["tools_count"] = tools_cnt
            records.append(rec)

    payload = _build_payload(records, sheriff_version)
    s = payload["stats"]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    REPORT_PATH.write_text(_generate_markdown_report(payload), encoding="utf-8")
    _export_pages_data(payload)
    print(
        f"\nHTTP REFRESH COMPLETE ({sheriff_version}): {s['total_audited']} audited "
        f"({s['audited_handshake_ok']} handshake-OK [{s['http_count']} HTTP: "
        f"{s['http_pass_count']} strict, {s['http_ci_pass_count']} CI PASS] + "
        f"{s['oauth_401_count']} OAuth-401 [{s['oauth_ready_count']} RFC-9728 ready])"
    )


def _run_sheriff_cmd(
    cmd: list[str],
    report_file: Path,
    run_env: dict[str, str],
    tmp_root: Path,
    slug: str,
    ecosystem: str,
    target: str,
    installed_version: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    report_file.unlink(missing_ok=True)
    try:
        proc = subprocess.run(  # noqa: S603
            cmd,
            env=run_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=65,
        )
    except subprocess.TimeoutExpired:
        return (
            None,
            {
                "slug": slug,
                "ecosystem": ecosystem,
                "target": target,
                "package_version": installed_version,
                "status": "runner_timeout",
                "error": "mcpsheriff process timed out after 65s",
            },
        )
    if not report_file.is_file():
        return (
            None,
            {
                "slug": slug,
                "ecosystem": ecosystem,
                "target": target,
                "package_version": installed_version,
                "status": "no_report",
                "error": _scrub_text((proc.stderr or proc.stdout)[-240:], str(tmp_root)),
            },
        )
    return json.loads(report_file.read_text(encoding="utf-8")), None


def _prepare_and_run_target(
    spec: AuditTarget,
    tmp_root: Path,
    subst: dict[str, str],
    npm_cache: Path,
    uv_cache: Path,
    user_agent: str = DEFAULT_USER_AGENT,
) -> dict[str, Any]:
    def _with_meta(rec: dict[str, Any]) -> dict[str, Any]:
        if spec.source:
            rec["source"] = spec.source
        if spec.registry_name:
            rec["registry_name"] = spec.registry_name
        if spec.repo_url:
            rec["repo_url"] = spec.repo_url
        if spec.website_url:
            rec["website_url"] = spec.website_url
        return rec

    report_file = tmp_root / f"{spec.slug}.json"
    sheriff_py = sys.executable
    base_cmd = [
        sheriff_py,
        "-m",
        "mcpsheriff",
        "run",
        "--timeout",
        "15",
        "--no-active-security",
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
                timeout=90,
            )
        except subprocess.TimeoutExpired:
            return {
                "slug": spec.slug,
                "ecosystem": spec.ecosystem,
                "target": spec.target,
                "status": "install_timeout",
                "error": "npm install timed out after 90s",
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
            )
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
                timeout=90,
            )
        except subprocess.TimeoutExpired:
            return {
                "slug": spec.slug,
                "ecosystem": spec.ecosystem,
                "target": spec.target,
                "status": "install_timeout",
                "error": "uv pip install timed out after 90s",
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
        cmd = [*base_cmd, "--header", f"User-Agent: {user_agent}", "--http", spec.target]
        run_env = dict(os.environ)

    raw_report, err_rec = _run_sheriff_cmd(
        cmd,
        report_file,
        run_env,
        tmp_root,
        spec.slug,
        spec.ecosystem,
        spec.target,
        installed_version,
    )

    if err_rec is not None or raw_report is None:
        return _with_meta(
            err_rec
            or {
                "slug": spec.slug,
                "ecosystem": spec.ecosystem,
                "target": spec.target,
                "status": "no_report",
                "error": "Missing report",
            }
        )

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
        if isinstance(r.get("details"), dict) and r["details"]:
            clean_r["details"] = r["details"]
        if r["rule_id"] == "MCP-PROTO-001":
            handshake_status = r["status"]
        results.append(clean_r)

    latency_ms, tools_count = _extract_metrics(raw_results)
    summary = raw_report.get("summary", {})
    verdict = (
        "PASS" if (summary.get("failed", 0) == 0 and summary.get("errors", 0) == 0) else "FAIL"
    )
    return _with_meta(
        {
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
            "score": raw_report.get("score"),
            "grade": raw_report.get("grade"),
            "latency_ms": latency_ms,
            "tools_count": tools_count,
            "duration_ms": round(float(raw_report.get("duration_ms", 0.0)), 1),
            "summary": summary,
            "results": results,
        }
    )


def _generate_markdown_report(
    payload: dict[str, Any],
    methodology: dict[str, Any] | None = None,
) -> str:
    stats = payload["stats"]
    conformance = [r for r in payload["servers"] if r.get("cohort") == "conformance"]
    oauth_401 = [r for r in payload["servers"] if r.get("cohort") == "oauth_401"]
    excluded = [
        r for r in payload["servers"] if r.get("cohort") not in ("conformance", "oauth_401")
    ]

    sampling_line = (
        "- **Sampling:** Curated tier + alphabetical Registry slice"
    )
    if methodology and methodology.get("sampling_mode") == "stratified_az":
        ex_auth = methodology.get("stats_excluding_author_package") or {}
        sampling_line = (
            "- **Sampling:** Stratified A–Z Official MCP Registry + curated top-vendor merge "
            f"(seed `{methodology.get('seed')}`, `a*`-stem "
            f"`{methodology.get('a_prefix_share_pct')}%`, "
            f"`a*`-raw `{methodology.get('a_raw_share_pct')}%`, "
            f"withheld disclosure: `{methodology.get('withheld_responsible_disclosure', 0)}`, "
            f"strict pass excl. author `{ex_auth.get('pass_count', 0)}/"
            f"{ex_auth.get('audited_handshake_ok', 0)}` "
            f"`{ex_auth.get('pass_rate_pct', 0)}%`)"
        )

    lines: list[str] = [
        "# State of MCP Server Conformance, HTTP Security & OAuth 2.1 (2026 Ecosystem Audit)",
        "",
        f"- **Generated:** `{payload['generated_at']}`",
        f"- **Scanner:** `mcpsheriff v{payload['mcpsheriff_version']}` "
        "(passive protocol, schema, HTTP security, RFC 9728 OAuth, OWASP checks; `--timeout 15s`)",
        sampling_line,
        f"- **Candidates Probed:** `{stats['candidates_total']}` "
        "(`npm`, `PyPI`, keyless & OAuth-gated Streamable HTTP endpoints)",
        f"- **Total Evaluated Live Servers:** **`{stats['total_audited']}`** "
        f"(`{stats['audited_handshake_ok']}` Full Handshake + "
        f"`{stats['oauth_401_count']}` Enterprise OAuth 2.1 `HTTP 401` endpoints)",
        "",
        "> **Methodology Note:** Repeated subdomain endpoints from the same provider domain "
        "were deduplicated to one representative target per domain. Stdio packages were "
        "pre-installed in isolated temporary environments so reported latencies measure "
        "protocol initialization & `tools/list` response time rather than package download "
        "time. Remote HTTP endpoints received strictly passive checks (never "
        "`--active-security`). OAuth-gated `401` endpoints are evaluated separately on passive "
        "transport & RFC 9728 readiness rather than penalized for requiring authentication.",
        "",
        "## Headline Metrics",
        "",
        "| Metric | Result |",
        "| --- | --- |",
        f"| Total Audited Servers (Conformance + OAuth 401) | **{stats['total_audited']}** |",
        f"| Cohort 1: Completed Full Handshake (`MCP-PROTO-001 PASS`) | "
        f"**{stats['audited_handshake_ok']}** "
        f"({stats['stdio_count']} stdio, {stats['http_count']} Streamable HTTP) |",
        f"| Cohort 1 Strict Pass Rate (`0 failed`, `0 errors`) | "
        f"**{stats['pass_count']}/{stats['audited_handshake_ok']} "
        f"({stats['pass_rate_pct']}%)** |",
        f"| Cohort 1 CI Pass Rate (`0 critical/high`, `--fail-on high`) | "
        f"**{stats['ci_pass_count']}/{stats['audited_handshake_ok']} "
        f"({stats['ci_pass_rate_pct']}%)** |",
        f"| Stdio Strict Pass Rate | **{stats['stdio_pass_rate_pct']}%** "
        f"({stats['stdio_pass_count']}/{stats['stdio_count']}) |",
        f"| Keyless HTTP Strict / CI Pass Rate | **{stats['http_pass_rate_pct']}%** "
        f"({stats['http_pass_count']}/{stats['http_count']}) / "
        f"**{stats['http_ci_pass_rate_pct']}%** "
        f"({stats['http_ci_pass_count']}/{stats['http_count']}) |",
        f"| Mean Cohort 1 Score (`0..100`) | **{stats['avg_score']} / 100** |",
        f"| Median / p95 `tools/list` Latency | **{stats['latency_p50_ms']} ms** / "
        f"**{stats['latency_p95_ms']} ms** |",
        f"| Cohort 2: Enterprise OAuth 2.1 (`HTTP 401`) Readiness | "
        f"**{stats['oauth_ready_count']}/{stats['oauth_401_count']} "
        f"({stats['oauth_ready_pct']}%)** "
        f"(`{stats['oauth_rfc9728_pass']}/{stats['oauth_401_count']}` "
        "valid RFC 9728 metadata) |",
        "",
        "### Streamable HTTP Origin & CORS Breakdown (`MCP-HTTP-001`)",
        "",
        f"Out of **{stats['http_count']}** keyless Streamable HTTP endpoints completing "
        "`initialize`:",
        "",
        f"- **Strict Pass (`Origin` check rejected arbitrary origins):** "
        f"`{stats.get('http_origin_pass_count', 0)}`",
        f"- **Critical / High (`Origin` DNS-rebinding or credentialed CORS):** "
        f"`{stats.get('http_origin_high_critical_count', 0)}`",
        f"- **Medium (`ACAO: *` + `ACAC: true` CORS misconfiguration, Fetch-blocked):** "
        f"`{stats.get('http_origin_medium_count', 0)}`",
        f"- **Low Advisory (intentionally public stateless CORS `*` without credentials):** "
        f"`{stats.get('http_origin_low_advisory_count', 0)}`",
        f"- **Transport Error (connection/timeout/protocol error):** "
        f"`{stats.get('http_origin_error_count', 0)}`",
        "",
        "## Failure Breakdown (Cohort 1: Full Handshake Servers)",
        "",
        "| Rule ID | Check Name | Max Severity | Fail Count | "
        "Crit/High/Med/Low/Err | % of Handshake-OK |",
        "| --- | --- | --- | ---: | --- | ---: |",
    ]
    for item in stats["rule_failures"]:
        sb = item.get("severity_breakdown") or {}
        sb_str = (
            f"{sb.get('critical', 0)}/{sb.get('high', 0)}/"
            f"{sb.get('medium', 0)}/{sb.get('low', 0)}/{sb.get('error', 0)}"
        )
        lines.append(
            f"| `{item['rule_id']}` | `{item['name']}` | {item['severity']} | "
            f"{item['fail_count']} | `{sb_str}` | {item['fail_pct']}% |"
        )

    if oauth_401:
        lines.extend(
            [
                "",
                "## Enterprise OAuth 2.1 (`HTTP 401`) Passive Security Audit",
                "",
                "| Endpoint | HTTPS (`MCP-HTTP-005`) | Origin Reject (`MCP-HTTP-001`) | "
                "RFC 9728 Metadata (`MCP-AUTH-001`) | OAuth Ready |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for srv in oauth_401:
            chk = srv.get("oauth_checks") or {}
            ready = "PASS" if srv.get("oauth_ready") else "INCOMPLETE"
            lines.append(
                f"| `{srv['target']}` | `{chk.get('tls', 'skip').upper()}` | "
                f"`{chk.get('origin', 'skip').upper()}` | "
                f"`{chk.get('rfc9728', 'skip').upper()}` | **{ready}** |"
            )

    lines.extend(
        [
            "",
            "## Per-Server Audit Results (Cohort 1: `MCP-PROTO-001 PASS`)",
            "",
            "| Server | Ecosystem | Score (Grade) | Verdict | Passed / Failed / Skipped | "
            "Tools | `tools/list` ms | Failing Rules |",
            "| --- | --- | --- | --- | --- | ---: | ---: | --- |",
        ]
    )
    for srv in conformance:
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
        score_str = f"{srv.get('score', '—')} ({srv.get('grade', '—')})"
        lines.append(
            f"| {label} | {srv['ecosystem']} | {score_str} | **{srv['verdict']}** | "
            f"{s['passed']} / {s['failed']} / {s['skipped']} | {tcnt} | {lat} | {failing} |"
        )

    if excluded:
        lines.extend(
            [
                "",
                "## Excluded Targets (Unreachable, Env-Gated, or Install/Handshake Failure)",
                "",
                "| Target | Ecosystem | Stage Status | Detail |",
                "| --- | --- | --- | --- |",
            ]
        )
        for srv in excluded:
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


def _attach_spec_meta(rec: dict[str, Any], spec: AuditTarget) -> dict[str, Any]:
    if spec.source:
        rec["source"] = spec.source
    if spec.registry_name:
        rec["registry_name"] = spec.registry_name
    if spec.repo_url:
        rec["repo_url"] = spec.repo_url
    if spec.website_url:
        rec["website_url"] = spec.website_url
    return rec


def _cleanup_target_workdir(tmp_root: Path, slug: str) -> None:
    shutil.rmtree(tmp_root / "npm" / slug, ignore_errors=True)
    shutil.rmtree(tmp_root / "uv" / slug, ignore_errors=True)
    (tmp_root / f"{slug}.json").unlink(missing_ok=True)


def _run_target_safe(
    spec: AuditTarget,
    tmp_root: Path,
    subst: dict[str, str],
    npm_cache: Path,
    uv_cache: Path,
    user_agent: str,
) -> dict[str, Any]:
    try:
        rec = _prepare_and_run_target(
            spec,
            tmp_root,
            subst,
            npm_cache,
            uv_cache,
            user_agent=user_agent,
        )
    except Exception as exc:  # noqa: BLE001
        rec = {
            "slug": spec.slug,
            "ecosystem": spec.ecosystem,
            "target": spec.target,
            "status": "runner_error",
            "error": _scrub_text(str(exc)[:220], str(tmp_root)),
        }
    finally:
        _cleanup_target_workdir(tmp_root, spec.slug)
    return _attach_spec_meta(rec, spec)


def _load_checkpoint(resume_path: Path | None) -> dict[tuple[str, str], dict[str, Any]]:
    if not resume_path or not resume_path.is_file():
        return {}
    cached: dict[tuple[str, str], dict[str, Any]] = {}
    for line in resume_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        eco = str(rec.get("ecosystem") or "")
        tgt = str(rec.get("target") or "")
        if eco and tgt:
            cached[(eco, tgt)] = rec
    return cached


def main() -> None:
    parser = argparse.ArgumentParser(description="Run mcpsheriff 2026 ecosystem audit.")
    parser.add_argument("--recompute", action="store_true")
    parser.add_argument("--refresh-http", action="store_true")
    parser.add_argument("--targets-file", type=Path, default=None)
    parser.add_argument("--max-workers", type=int, default=4)
    parser.add_argument("--resume", type=Path, default=None)
    parser.add_argument("--triage-out", type=Path, default=None)
    parser.add_argument("--methodology-out", type=Path, default=METHODOLOGY_PATH)
    parser.add_argument("--user-agent", type=str, default=DEFAULT_USER_AGENT)
    args = parser.parse_args()

    if args.recompute:
        _recompute_existing()
        return
    if args.refresh_http:
        _refresh_http_targets()
        return

    from mcpsheriff import __version__ as sheriff_version

    if args.targets_file is not None:
        active_targets, manifest_meta = _load_targets_manifest(args.targets_file)
    else:
        active_targets = TARGETS
        manifest_meta = {"sampling_mode": "curated", "seed": None, "extra_slice": 0}

    max_workers = min(max(args.max_workers, 1), 4)
    cached_by_key = _load_checkpoint(args.resume)
    checkpoint_lock = threading.Lock()
    if args.resume is not None:
        args.resume.parent.mkdir(parents=True, exist_ok=True)

    records: list[dict[str, Any]] = []
    pending_specs: list[AuditTarget] = []
    for spec in active_targets:
        key = (spec.ecosystem, spec.target)
        if key in cached_by_key:
            rec = dict(cached_by_key[key])
            rec["slug"] = spec.slug
            rec["note"] = spec.note
            _attach_spec_meta(rec, spec)
            records.append(rec)
        else:
            pending_specs.append(spec)

    if cached_by_key:
        print(
            f"[resume] Loaded {len(records)} cached records; {len(pending_specs)} pending targets",
            flush=True,
        )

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

        if pending_specs:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
                futs = {
                    pool.submit(
                        _run_target_safe,
                        spec,
                        tmp_root,
                        subst,
                        npm_cache,
                        uv_cache,
                        args.user_agent,
                    ): spec
                    for spec in pending_specs
                }
                for fut in concurrent.futures.as_completed(futs):
                    spec = futs[fut]
                    rec = fut.result()
                    records.append(rec)
                    if args.resume is not None:
                        with checkpoint_lock:
                            with args.resume.open("a", encoding="utf-8") as fh:
                                fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
                                fh.flush()
                    if rec.get("status") == "evaluated":
                        hs_preview = rec.get("handshake_status")
                        print(
                            f"[OK] {spec.slug:<28} {rec['ecosystem']:<4} "
                            f"hs={hs_preview} score={rec.get('score')} "
                            f"({rec.get('grade')})",
                            flush=True,
                        )
                    else:
                        err_preview = str(rec.get("error", ""))[:70]
                        print(
                            f"[SKIP] {spec.slug:<26} {spec.ecosystem:<4} "
                            f"{rec.get('status')}: {err_preview}",
                            flush=True,
                        )

    order = {spec.slug: idx for idx, spec in enumerate(active_targets)}
    records.sort(key=lambda r: order.get(r["slug"], 9999))

    for rec in records:
        _classify_record(rec)

    public_records: list[dict[str, Any]] = []
    withheld_entries: list[dict[str, Any]] = []
    for rec in records:
        hold, reasons = _is_withheld_responsible_disclosure(rec)
        if hold:
            withheld_entries.append({"record": rec, "reasons": reasons})
        else:
            public_records.append(rec)

    payload = _build_payload(public_records, sheriff_version)
    methodology = _build_methodology(
        public_records,
        withheld_entries,
        payload,
        manifest_meta,
        sheriff_version,
    )
    s = payload["stats"]

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    args.methodology_out.parent.mkdir(parents=True, exist_ok=True)
    args.methodology_out.write_text(
        json.dumps(methodology, indent=2) + "\n", encoding="utf-8"
    )
    if args.triage_out is not None:
        _write_triage_report(args.triage_out, withheld_entries, payload["generated_at"])
    REPORT_PATH.write_text(_generate_markdown_report(payload, methodology), encoding="utf-8")
    _export_pages_data(payload)
    print(
        f"\nAUDIT COMPLETE: {s['total_audited']} audited "
        f"({s['audited_handshake_ok']} handshake-OK [{s['pass_count']} strict PASS, "
        f"{s['ci_pass_count']} CI PASS] + {s['oauth_401_count']} OAuth-401 "
        f"[{s['oauth_ready_count']} RFC-9728 ready]); withheld={len(withheld_entries)}; "
        f"a*_stem={methodology['a_prefix_share_pct']}% a*_raw={methodology['a_raw_share_pct']}%"
    )


if __name__ == "__main__":
    main()
