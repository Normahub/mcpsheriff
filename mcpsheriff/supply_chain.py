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


def extract_packages_from_command(
    command: Sequence[str],
    *,
    client: str,
    server: str,
    config_path: str,
) -> list[PackageRef]:
    """Extracts pinned npm or PyPI package refs (including uvx --with/--from) from command lines."""
    if not command:
        return []
    exe = command[0].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    raw_args = list(command[1:])
    if not raw_args:
        return []

    found: list[PackageRef] = []
    seen_refs: set[tuple[str, str, str]] = set()

    def _add_ref(ecosystem: str, name: str, version: str) -> None:
        key = (ecosystem, name, version)
        if key not in seen_refs:
            seen_refs.add(key)
            found.append(
                PackageRef(
                    ecosystem=ecosystem,
                    name=name,
                    version=version,
                    client=client,
                    server=server,
                    config_path=config_path,
                )
            )

    if exe in {"npx", "npx.cmd", "pnpx", "bunx", "bunx.exe"}:
        candidates: list[str] = []
        i = 0
        while i < len(raw_args):
            arg = raw_args[i]
            if arg in {"-p", "--package"} and i + 1 < len(raw_args):
                candidates.append(raw_args[i + 1].strip())
                i += 2
                continue
            if arg.startswith("--package="):
                candidates.append(arg.split("=", 1)[1].strip())
                i += 1
                continue
            if arg in {"-c", "--call", "--shell", "--userconfig", "--registry", "--cache"}:
                i += 2
                continue
            if arg.startswith("-"):
                i += 1
                continue
            candidates.append(arg.strip())
            break
        for pkg_token in candidates:
            m = _NPM_PINNED_RE.match(pkg_token)
            if m:
                _add_ref("npm", m.group(1), m.group(2))
    elif exe in {"uvx", "pipx", "uvx.exe", "pipx.exe"}:
        val_flags = {
            "--python",
            "-p",
            "--index-url",
            "--extra-index-url",
            "--find-links",
            "-f",
            "--directory",
            "--project",
            "--cache-dir",
        }
        i = 1 if (exe.startswith("pipx") and raw_args[0] == "run") else 0
        from_pkg: str | None = None
        pos_pkg: str | None = None
        with_pkgs: list[str] = []
        while i < len(raw_args):
            arg = raw_args[i]
            if arg in {"--from", "--spec"} and i + 1 < len(raw_args):
                from_pkg = raw_args[i + 1].strip()
                i += 2
                continue
            if arg.startswith(("--from=", "--spec=")):
                from_pkg = arg.split("=", 1)[1].strip()
                i += 1
                continue
            if arg == "--with" and i + 1 < len(raw_args):
                with_pkgs.extend(p.strip() for p in raw_args[i + 1].split(",") if p.strip())
                i += 2
                continue
            if arg.startswith("--with="):
                with_pkgs.extend(p.strip() for p in arg.split("=", 1)[1].split(",") if p.strip())
                i += 1
                continue
            if arg in val_flags and i + 1 < len(raw_args):
                i += 2
                continue
            if arg.startswith("-"):
                i += 1
                continue
            pos_pkg = arg.strip()
            break
        primary = from_pkg or pos_pkg or ""
        for pkg_token in [primary, *with_pkgs]:
            m = _PYPI_PINNED_RE.match(pkg_token)
            if m:
                _add_ref("PyPI", m.group(1), m.group(2))
    return found


def extract_package_from_command(
    command: Sequence[str],
    *,
    client: str,
    server: str,
    config_path: str,
) -> PackageRef | None:
    """Extracts the primary pinned npm or PyPI package ref from npx/uvx/pipx command lines."""
    refs = extract_packages_from_command(
        command,
        client=client,
        server=server,
        config_path=config_path,
    )
    return refs[0] if refs else None


async def check_osv_vulnerabilities(
    packages: Sequence[PackageRef],
    *,
    timeout: float = 10.0,
    transport: httpx.AsyncBaseTransport | None = None,
    warnings_out: list[str] | None = None,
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
                if warnings_out is not None:
                    warnings_out.append(
                        f"OSV.dev advisory lookup returned HTTP {resp.status_code}; "
                        "CVE scan incomplete."
                    )
                return []
            payload: Any = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        if warnings_out is not None:
            warnings_out.append(f"OSV.dev advisory lookup failed ({exc}); CVE scan incomplete.")
        return []

    results = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(results, list):
        if warnings_out is not None:
            warnings_out.append(
                "OSV.dev returned an unexpected response payload; CVE scan incomplete."
            )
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
