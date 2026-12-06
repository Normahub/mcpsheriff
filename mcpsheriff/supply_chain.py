"""Opt-in supply-chain CVE lookup via OSV.dev for pinned MCP server packages."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import httpx

from mcpsheriff.models import RuleSpec, Severity, rule_help_uri

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"

SUPPLY_CHAIN_RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        name="supply.osv_cve",
        rule_id="MCP-SUPPLY-001",
        category="supply-chain",
        default_severity="high",
        title="Pinned MCP server package has known CVE/GHSA advisory in OSV.dev (--check-cve)",
        help_uri=rule_help_uri("MCP-SUPPLY-001"),
    ),
)

_NPM_PINNED_RE = re.compile(r"^(@[^/@\s]+/[^/@\s]+|[^/@\s]+)@([0-9][0-9A-Za-z._+-]*)$")
_PYPI_PINNED_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:==|@)([0-9][0-9A-Za-z._+-]*)$")


@dataclass(frozen=True, slots=True)
class PackageRef:
    ecosystem: str  # "npm" | "PyPI"
    name: str
    version: str
    client: str
    server: str
    config_path: str


@dataclass(frozen=True, slots=True)
class SupplyChainFinding:
    rule_id: str
    severity: Severity
    client: str
    server: str
    config_path: str
    message: str


def extract_package_from_command(
    command: Sequence[str],
    *,
    client: str,
    server: str,
    config_path: str,
) -> PackageRef | None:
    """Extracts a pinned npm or PyPI package ref from npx/uvx/pipx command lines."""
    if not command:
        return None
    exe = command[0].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    args = [a for a in command[1:] if a and not a.startswith("-")]
    if not args:
        return None
    pkg_token = args[0].strip()

    if exe in {"npx", "npx.cmd", "pnpx", "bunx"}:
        m = _NPM_PINNED_RE.match(pkg_token)
        if m:
            return PackageRef(
                ecosystem="npm",
                name=m.group(1),
                version=m.group(2),
                client=client,
                server=server,
                config_path=config_path,
            )
    elif exe in {"uvx", "pipx"}:
        m = _PYPI_PINNED_RE.match(pkg_token)
        if m:
            return PackageRef(
                ecosystem="PyPI",
                name=m.group(1),
                version=m.group(2),
                client=client,
                server=server,
                config_path=config_path,
            )
    return None


async def check_osv_vulnerabilities(
    packages: Sequence[PackageRef],
    *,
    timeout: float = 10.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> list[SupplyChainFinding]:
    """Queries OSV.dev batch API for known advisories on pinned packages (opt-in only)."""
    if not packages:
        return []

    queries = [
        {"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version}
        for p in packages
    ]

    try:
        async with httpx.AsyncClient(timeout=timeout, transport=transport) as client:
            resp = await client.post(OSV_BATCH_URL, json={"queries": queries})
            if resp.status_code != 200:
                return []
            payload: Any = resp.json()
    except (httpx.HTTPError, ValueError):
        return []

    results = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(results, list):
        return []

    findings: list[SupplyChainFinding] = []
    for pkg, entry in zip(packages, results, strict=False):
        if not isinstance(entry, dict):
            continue
        vulns = entry.get("vulns")
        if not isinstance(vulns, list) or not vulns:
            continue
        vuln_ids = [
            str(v.get("id", "UNKNOWN"))
            for v in vulns
            if isinstance(v, dict) and v.get("id")
        ][:5]
        sev: Severity = "critical" if len(vuln_ids) >= 3 else "high"
        ids_str = ", ".join(vuln_ids)
        findings.append(
            SupplyChainFinding(
                rule_id="MCP-SUPPLY-001",
                severity=sev,
                client=pkg.client,
                server=pkg.server,
                config_path=pkg.config_path,
                message=(
                    f"{pkg.ecosystem} package '{pkg.name}@{pkg.version}' matches {len(vulns)} "
                    f"OSV.dev advisory/advisories ({ids_str}); upgrade to a patched version."
                ),
            )
        )
    return findings
