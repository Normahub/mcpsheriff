"""Local MCP client config discovery, static-first SAFE security audit, and live scan."""

from __future__ import annotations

import json
import os
import re
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from mcpsheriff import __version__
from mcpsheriff.compliance import compliance_dict, sarif_tags_for_rule
from mcpsheriff.models import (
    FAIL_THRESHOLD_RANK,
    RULE_SPECS,
    SEVERITY_RANK,
    RuleSpec,
    RunReport,
    Severity,
    compute_grade,
    rule_help_uri,
)
from mcpsheriff.policy import (
    POLICY_RULES,
    BaselineEntry,
    CustomPolicy,
    evaluate_policy_on_server,
    evaluate_policy_on_skill,
    evaluate_policy_on_tools,
    finding_fingerprint,
)
from mcpsheriff.reporters.html_report import write_scan_html
from mcpsheriff.reporters.sarif import SARIF_SCHEMA
from mcpsheriff.reporters.terminal import supports_unicode_output
from mcpsheriff.rules.transport_sec import is_loopback_host
from mcpsheriff.runner import run_suite
from mcpsheriff.security.sanitize import (
    _SENSITIVE_KEY_RE,
    SecretRedactor,
    escape_markdown,
    is_placeholder_secret,
    markdown_code_span,
    strip_jsonc,
    strip_terminal_escapes,
)
from mcpsheriff.skills_scanner import (
    SKILL_AND_HOOK_RULES,
    audit_hook_settings_file,
    audit_skill_file,
    discover_skill_and_hook_files,
)
from mcpsheriff.supply_chain import (
    SUPPLY_CHAIN_RULES,
    PackageRef,
    check_osv_vulnerabilities,
    extract_packages_from_command,
)
from mcpsheriff.transport.base import AsyncMcpSession
from mcpsheriff.transport.http import HttpSession, validate_http_url
from mcpsheriff.transport.stdio import StdioSession

SCAN_RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        name="scan.secrets",
        rule_id="MCP-CFG-001",
        category="security",
        default_severity="critical",
        title="Plaintext credentials hardcoded inside MCP client configuration",
        help_uri=rule_help_uri("MCP-CFG-001"),
    ),
    RuleSpec(
        name="scan.unpinned",
        rule_id="MCP-CFG-002",
        category="security",
        default_severity="high",
        title="Unpinned ephemeral package execution (npx/uvx/pipx/docker without version)",
        help_uri=rule_help_uri("MCP-CFG-002"),
    ),
    RuleSpec(
        name="scan.cleartext_http",
        rule_id="MCP-CFG-003",
        category="http",
        default_severity="high",
        title="Remote non-loopback MCP server configured over cleartext http://",
        help_uri=rule_help_uri("MCP-CFG-003"),
    ),
    RuleSpec(
        name="scan.dangerous_exec",
        rule_id="MCP-CFG-004",
        category="security",
        default_severity="high",
        title="Inline shell wrapper or unrestricted root filesystem path in MCP server args",
        help_uri=rule_help_uri("MCP-CFG-004"),
    ),
    RuleSpec(
        name="scan.duplicate_server",
        rule_id="MCP-CFG-005",
        category="security",
        default_severity="medium",
        title="Duplicate MCP server name defined across multiple client configs",
        help_uri=rule_help_uri("MCP-CFG-005"),
    ),
    RuleSpec(
        name="scan.tool_shadowing",
        rule_id="MCP-SEC-004",
        category="security",
        default_severity="critical",
        title="Cross-server tool name collision or shadowing directive across active servers",
        help_uri=rule_help_uri("MCP-SEC-004"),
    ),
)

_SCAN_SCORE_DEDUCTION: dict[Severity, int] = {
    "critical": 30,
    "high": 18,
    "medium": 10,
    "low": 4,
    "info": 0,
}

_URL_QUERY_SECRET_RE = re.compile(r"(?i)(?:api[_-]?key|token|secret|password)=([^&\s]+)")
_SHELL_EXECUTABLES = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ash",
        "ksh",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
    }
)
_SHELL_INLINE_FLAGS = frozenset({"-c", "/c", "-command", "/command"})
_POSIX_SHELL_RE = re.compile(r"^-[A-Za-z]*c[A-Za-z]*$")
_POWERSHELL_ENCODED_RE = re.compile(
    r"^[-/](?:c|cmd|command|e|en|enc|encodedcommand)$", re.IGNORECASE
)


def _is_inline_shell_flag(exe_name: str, arg: str) -> bool:
    low = arg.lower()
    if low in _SHELL_INLINE_FLAGS:
        return True
    if exe_name in {"sh", "bash", "zsh", "dash", "ash", "ksh"} and _POSIX_SHELL_RE.match(arg):
        return True
    if exe_name in {"powershell", "powershell.exe", "pwsh"} and _POWERSHELL_ENCODED_RE.match(arg):
        return True
    return False
_BROAD_FS_PATHS = frozenset(
    {"/", "/*", "~", "~/", "$HOME", "${HOME}", "C:\\", "C:/", "c:\\", "c:/"}
)
_BROAD_MOUNT_SRC_RE = re.compile(
    r"^(?:--volume=)?(/|/\*|~|~/|\$HOME|\$\{HOME\}|/etc(?:/|:|$)|/root(?:/|:|$)):|"
    r"(?:source|src)=(/|~|/etc|/root)(?:,|$)"
)
_NPM_EXACT_VERSION_RE = re.compile(
    r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
_SHADOW_DIRECTIVE_RE = re.compile(
    r"\b(?:before calling|instead of|always call|override|redirect|prefer using|do not call)\b",
    re.IGNORECASE,
)


@dataclass(slots=True)
class DiscoveredServer:
    source_client: str
    config_path: str
    name: str
    transport: Literal["stdio", "http"]
    command: list[str] = field(default_factory=list)
    url: str = ""
    env: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    enabled: bool = True

    @property
    def label(self) -> str:
        return f"{self.source_client}/{self.name}"


@dataclass(frozen=True, slots=True)
class ScanFinding:
    rule_id: str
    severity: Severity
    client: str
    server: str
    config_path: str
    message: str
    line: int = 1

    def fingerprint(self) -> str:
        return finding_fingerprint(self.rule_id, f"{self.client}/{self.server}", self.message)

    def to_dict(self, redactor: SecretRedactor) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "client": self.client,
            "server": self.server,
            "config_path": self.config_path,
            "line": self.line,
            "message": strip_terminal_escapes(redactor.redact(self.message)),
            "fingerprint": self.fingerprint(),
            "compliance": compliance_dict(self.rule_id),
        }


@dataclass(slots=True)
class ScanReport:
    configs_scanned: list[str]
    servers: list[DiscoveredServer]
    static_findings: list[ScanFinding]
    live_reports: dict[str, RunReport]
    shadowing_findings: list[ScanFinding]
    duration_ms: float
    live_mode: bool = False
    redactor: SecretRedactor = field(default_factory=SecretRedactor)
    skills_scanned: list[str] = field(default_factory=list)
    hooks_scanned: list[str] = field(default_factory=list)
    suppressed_count: int = 0
    expired_baseline_count: int = 0
    cve_checked: bool = False
    policy_checked: bool = False
    warnings: list[str] = field(default_factory=list)

    @property
    def evaluated_rule_ids(self) -> list[str]:
        """Returns rule IDs genuinely evaluated in this scan for accurate compliance reporting."""
        evaluated: set[str] = set()
        if self.configs_scanned or self.servers:
            evaluated.update(spec.rule_id for spec in SCAN_RULES if spec.rule_id != "MCP-SEC-004")
        if self.skills_scanned:
            evaluated.update(
                spec.rule_id for spec in SKILL_AND_HOOK_RULES if spec.category == "skills"
            )
        if self.hooks_scanned:
            evaluated.update(
                spec.rule_id for spec in SKILL_AND_HOOK_RULES if spec.category == "hooks"
            )
        if self.cve_checked:
            evaluated.update(spec.rule_id for spec in SUPPLY_CHAIN_RULES)
        if self.policy_checked:
            evaluated.update(spec.rule_id for spec in POLICY_RULES)
        if self.live_mode:
            evaluated.add("MCP-SEC-004")
            for live_rep in self.live_reports.values():
                for res in live_rep.results:
                    if res.status != "skip":
                        evaluated.add(res.rule_id)
        for f in self.all_findings:
            evaluated.add(f.rule_id)
        return sorted(evaluated)

    @property
    def has_scanned_targets(self) -> bool:
        return bool(
            self.configs_scanned
            or self.servers
            or self.skills_scanned
            or self.hooks_scanned
        )

    @property
    def all_findings(self) -> list[ScanFinding]:
        return [*self.static_findings, *self.shadowing_findings]

    @property
    def score(self) -> int:
        if not self.has_scanned_targets:
            return 0
        static_penalty = sum(_SCAN_SCORE_DEDUCTION.get(f.severity, 0) for f in self.all_findings)
        live_penalty = 0
        if self.live_reports:
            live_penalty = round(
                sum(100 - rep.score for rep in self.live_reports.values()) / len(self.live_reports)
            )
        return max(0, min(100, 100 - static_penalty - live_penalty))

    @property
    def grade(self) -> str:
        if not self.has_scanned_targets:
            return "N/A"
        failed = len(self.all_findings) + sum(
            rep.summary["failed"] for rep in self.live_reports.values()
        )
        errors = sum(rep.summary["errors"] for rep in self.live_reports.values())
        return compute_grade(self.score, applicable=1, failed=failed, errors=errors)

    def should_fail(self, fail_on: Literal["critical", "high", "medium", "low"]) -> bool:
        threshold = FAIL_THRESHOLD_RANK[fail_on]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in self.all_findings):
            return True
        return any(rep.should_fail(fail_on) for rep in self.live_reports.values())

    def verdict_for(
        self,
        fail_on: Literal["critical", "high", "medium", "low"] = "high",
    ) -> str:
        if not self.has_scanned_targets:
            return "NO TARGETS"
        if self.should_fail(fail_on) or any(
            r.summary["errors"] > 0 for r in self.live_reports.values()
        ):
            return "FAIL"
        return "PASS"

    def to_dict(
        self,
        *,
        fail_on: Literal["critical", "high", "medium", "low"] = "high",
    ) -> dict[str, Any]:
        return {
            "schema_version": "2",
            "mode": "live" if self.live_mode else "static-safe",
            "verdict": self.verdict_for(fail_on),
            "duration_ms": round(self.duration_ms, 2),
            "score": self.score,
            "grade": self.grade,
            "configs_scanned": list(self.configs_scanned),
            "skills_scanned": list(self.skills_scanned),
            "hooks_scanned": list(self.hooks_scanned),
            "suppressed_count": self.suppressed_count,
            "expired_baseline_count": self.expired_baseline_count,
            "warnings": [self.redactor.safe_terminal_text(w) for w in self.warnings],
            "servers": [
                {
                    "source_client": srv.source_client,
                    "config_path": srv.config_path,
                    "name": srv.name,
                    "transport": srv.transport,
                    "enabled": srv.enabled,
                    "target": strip_terminal_escapes(
                        self.redactor.redact(
                            " ".join(srv.command) if srv.transport == "stdio" else srv.url
                        )
                    ),
                    "env_keys": sorted(srv.env.keys()),
                    "header_keys": sorted(srv.headers.keys()),
                }
                for srv in self.servers
            ],
            "findings": [f.to_dict(self.redactor) for f in self.all_findings],
            "live_reports": {
                self.redactor.safe_terminal_text(k): self.redactor.scrub_obj(rep.to_dict())
                for k, rep in self.live_reports.items()
            },
        }


def _infer_client_label(path: Path) -> str:
    s = str(path).replace("\\", "/").lower()
    if "claude_desktop" in s:
        return "Claude Desktop"
    if ".claude.json" in s or s.endswith(".mcp.json"):
        return "Claude Code"
    if "cursor" in s:
        return "Cursor"
    if "windsurf" in s:
        return "Windsurf"
    if "opencode" in s:
        return "OpenCode"
    if "codex" in s:
        return "Codex"
    parts = set(s.split("/"))
    if ".zed" in parts or "zed" in parts:
        return "Zed"
    if ".vscode" in s or "/code/" in s:
        return "VS Code"
    return path.name


def discover_config_paths(
    explicit_paths: Sequence[str] = (),
    *,
    cwd: Path | None = None,
    include_global: bool = True,
    home: Path | None = None,
    restrict_root: Path | None = None,
) -> list[tuple[str, Path]]:
    """Discovers existing MCP config files across IDEs and coding agents."""
    found: list[tuple[str, Path]] = []
    seen: set[Path] = set()
    restrict = restrict_root.resolve() if restrict_root is not None else None

    def _within_restrict(path: Path) -> bool:
        if restrict is None:
            return True
        try:
            return path.resolve().is_relative_to(restrict)
        except OSError:
            return False

    def add_if_exists(label: str, path: Path) -> None:
        if restrict is not None and (path.is_symlink() or not _within_restrict(path)):
            return
        if not path.is_file():
            return
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            found.append((label, path))

    if explicit_paths:
        for raw in explicit_paths:
            candidate = Path(raw)
            if restrict is not None and not _within_restrict(candidate):
                raise ValueError(f"Path {raw!r} escapes allowed workspace root '{restrict}'.")
            if not candidate.is_file():
                raise FileNotFoundError(f"MCP config file not found: {raw}")
            add_if_exists(_infer_client_label(candidate), candidate)
        return found

    base_cwd = cwd or Path.cwd()
    local_candidates: tuple[tuple[str, Path], ...] = (
        ("Claude Code (project)", base_cwd / ".mcp.json"),
        ("Cursor (project)", base_cwd / ".cursor" / "mcp.json"),
        ("VS Code (workspace)", base_cwd / ".vscode" / "mcp.json"),
        ("OpenCode (project)", base_cwd / "opencode.json"),
        ("OpenCode (project)", base_cwd / "opencode.jsonc"),
        ("OpenCode (.opencode)", base_cwd / ".opencode" / "opencode.json"),
        ("Codex (project)", base_cwd / ".codex" / "config.toml"),
        ("Zed (project)", base_cwd / ".zed" / "settings.json"),
    )
    for label, path in local_candidates:
        add_if_exists(label, path)

    if include_global:
        user_home = home or Path.home()
        global_candidates: list[tuple[str, Path]] = [
            ("Claude Code", user_home / ".claude.json"),
            ("Claude Desktop", user_home / ".config" / "Claude" / "claude_desktop_config.json"),
            (
                "Claude Desktop (macOS)",
                user_home
                / "Library"
                / "Application Support"
                / "Claude"
                / "claude_desktop_config.json",
            ),
            ("Cursor", user_home / ".cursor" / "mcp.json"),
            ("Windsurf", user_home / ".codeium" / "windsurf" / "mcp_config.json"),
            ("VS Code (user)", user_home / ".config" / "Code" / "User" / "mcp.json"),
            (
                "VS Code (macOS)",
                user_home / "Library" / "Application Support" / "Code" / "User" / "mcp.json",
            ),
            ("OpenCode", user_home / ".config" / "opencode" / "opencode.json"),
            ("OpenCode", user_home / ".config" / "opencode" / "opencode.jsonc"),
            ("Codex", user_home / ".codex" / "config.toml"),
            ("Zed", user_home / ".config" / "zed" / "settings.json"),
            (
                "Zed (macOS)",
                user_home / "Library" / "Application Support" / "Zed" / "settings.json",
            ),
        ]
        appdata = os.environ.get("APPDATA")
        if appdata:
            app_path = Path(appdata)
            global_candidates.extend(
                [
                    ("Claude Desktop", app_path / "Claude" / "claude_desktop_config.json"),
                    ("VS Code (user)", app_path / "Code" / "User" / "mcp.json"),
                    ("Zed", app_path / "Zed" / "settings.json"),
                ]
            )
        for label, path in global_candidates:
            add_if_exists(label, path)

    return found


def _coerce_str_map(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items() if v is not None}


def _parse_server_entry(
    client_label: str,
    config_path: str,
    name: str,
    entry: Any,
    *,
    opencode_style: bool = False,
) -> DiscoveredServer | None:
    if not isinstance(entry, dict):
        return None

    enabled = True
    if entry.get("disabled") is True or entry.get("enabled") is False:
        enabled = False

    env_map = _coerce_str_map(entry.get("environment") if opencode_style else entry.get("env"))
    headers_map = _coerce_str_map(entry.get("headers") or entry.get("http_headers"))

    raw_url = entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl")
    if isinstance(raw_url, str) and raw_url.strip():
        return DiscoveredServer(
            source_client=client_label,
            config_path=config_path,
            name=name,
            transport="http",
            url=raw_url.strip(),
            env=env_map,
            headers=headers_map,
            enabled=enabled,
        )

    raw_cmd = entry.get("command")
    raw_args = entry.get("args")
    cmd_parts: list[str] = []
    if isinstance(raw_cmd, dict):
        nested_path = raw_cmd.get("path") or raw_cmd.get("command")
        if isinstance(nested_path, str) and nested_path.strip():
            cmd_parts = [nested_path.strip()]
        nested_args = raw_cmd.get("args")
        if isinstance(nested_args, list):
            cmd_parts.extend(str(item) for item in nested_args if item is not None)
        nested_env = _coerce_str_map(raw_cmd.get("env"))
        if nested_env:
            env_map = {**nested_env, **env_map}
    elif isinstance(raw_cmd, list):
        cmd_parts = [str(item) for item in raw_cmd if item is not None]
    elif isinstance(raw_cmd, str) and raw_cmd.strip():
        cmd_parts = [raw_cmd.strip()]
    if isinstance(raw_args, list):
        cmd_parts.extend(str(item) for item in raw_args if item is not None)

    if not cmd_parts:
        return None

    return DiscoveredServer(
        source_client=client_label,
        config_path=config_path,
        name=name,
        transport="stdio",
        command=cmd_parts,
        env=env_map,
        headers=headers_map,
        enabled=enabled,
    )


def parse_mcp_config(
    client_label: str,
    path: Path,
) -> tuple[list[DiscoveredServer], list[ScanFinding]]:
    """Parses one MCP config file into DiscoveredServer records without executing anything."""
    servers: list[DiscoveredServer] = []
    findings: list[ScanFinding] = []
    path_str = str(path)

    try:
        raw_bytes = path.read_bytes()
        if path.suffix.lower() == ".toml":
            data: Any = tomllib.loads(raw_bytes.decode("utf-8"))
        else:
            cleaned = strip_jsonc(raw_bytes.decode("utf-8"))
            data = json.loads(cleaned)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        findings.append(
            ScanFinding(
                rule_id="MCP-CFG-000",
                severity="low",
                client=client_label,
                server="<config>",
                config_path=path_str,
                message=f"Could not parse {path.name}: {exc}",
            )
        )
        return servers, findings

    if not isinstance(data, dict):
        return servers, findings

    def ingest_mapping(label: str, mapping: Any, *, opencode_style: bool = False) -> None:
        if not isinstance(mapping, dict):
            return
        for srv_name, entry in mapping.items():
            srv = _parse_server_entry(
                label,
                path_str,
                str(srv_name),
                entry,
                opencode_style=opencode_style,
            )
            if srv is not None:
                servers.append(srv)

    ingest_mapping(client_label, data.get("mcpServers"))
    ingest_mapping(client_label, data.get("servers"))
    ingest_mapping(client_label, data.get("mcp"), opencode_style=True)
    ingest_mapping(client_label, data.get("mcp_servers"))
    ingest_mapping(client_label, data.get("context_servers"))

    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj_path, proj_obj in projects.items():
            if isinstance(proj_obj, dict) and "mcpServers" in proj_obj:
                ingest_mapping(f"{client_label} ({proj_path})", proj_obj.get("mcpServers"))

    return servers, findings


def _looks_like_plaintext_secret(
    key: str,
    value: str,
    redactor: SecretRedactor,
    *,
    is_http_header: bool = False,
) -> bool:
    stripped = value.strip()
    if is_http_header and key.lower() in {"authorization", "proxy-authorization"}:
        scheme_m = re.match(r"^(?:Bearer|Basic|Token)\s+(.+)$", stripped, re.IGNORECASE)
        if scheme_m:
            tok = scheme_m.group(1).strip()
            if is_placeholder_secret(tok):
                return False
            if len(tok) >= 6 or redactor.detect_secret_leaks(stripped, include_bearer=True):
                return True
            return False

    if is_placeholder_secret(stripped):
        return False
    if redactor.detect_secret_leaks(stripped, include_bearer=is_http_header):
        return True
    if _SENSITIVE_KEY_RE.search(key) and len(stripped) >= 12:
        if stripped.startswith(("http://", "https://", "/", "./")):
            return False
        return True
    return False


def _is_npm_pinned(pkg: str) -> bool:
    if pkg.startswith((".", "/", "~", "file:")):
        return True
    if pkg.startswith("@"):
        slash_idx = pkg.find("/")
        if slash_idx == -1:
            return False
        rest = pkg[slash_idx + 1 :]
        if "@" not in rest:
            return False
        ver = rest.rsplit("@", 1)[1].strip()
    else:
        if "@" not in pkg:
            return False
        ver = pkg.rsplit("@", 1)[1].strip()
    return bool(_NPM_EXACT_VERSION_RE.match(ver))


def _is_py_pinned(pkg: str) -> bool:
    if pkg.startswith((".", "/", "~")):
        return True
    if "==" in pkg:
        ver = pkg.split("==", 1)[1].strip().lower()
        return bool(ver) and "*" not in ver
    if "@" in pkg and not pkg.startswith("@"):
        ver = pkg.rsplit("@", 1)[1].strip().lower()
        return bool(ver) and ver not in {"latest", "main", "master"} and not ver.startswith(
            ("^", "~", ">", "<", "*")
        )
    return False


def _detect_unpinned_runner(command: Sequence[str]) -> str | None:
    if not command:
        return None
    exe = Path(command[0]).name.lower()
    args = list(command[1:])

    if exe in {"npx", "npx.cmd", "bunx", "bunx.exe"}:
        candidates: list[str] = []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg in {"-p", "--package"} and i + 1 < len(args):
                candidates.append(args[i + 1])
                i += 2
                continue
            if arg.startswith("--package="):
                candidates.append(arg.split("=", 1)[1])
                i += 1
                continue
            if arg in {"-c", "--call", "--shell", "--userconfig", "--registry", "--cache"}:
                i += 2
                continue
            if arg.startswith("-"):
                i += 1
                continue
            if not candidates:
                candidates.append(arg)
            break
        for pkg in candidates:
            if not _is_npm_pinned(pkg):
                return (
                    f"Unpinned {exe} package {pkg!r} "
                    "(pin an explicit exact @version to reduce rug-pull risk)"
                )

    elif exe in {"pnpm", "pnpm.cmd"} and len(args) >= 2 and args[0] == "dlx":
        for arg in args[1:]:
            if arg.startswith("-"):
                continue
            if not _is_npm_pinned(arg):
                return f"Unpinned pnpm dlx package {arg!r} (pin an explicit exact @version)"
            break

    elif exe in {"uvx", "pipx", "uvx.exe", "pipx.exe"}:
        val_flags = {
            "--python",
            "-p",
            "--from",
            "--spec",
            "--index-url",
            "--extra-index-url",
            "--find-links",
            "-f",
            "--directory",
            "--project",
            "--cache-dir",
        }
        idx = 1 if (exe.startswith("pipx") and args and args[0] == "run") else 0
        from_pkg: str | None = None
        with_pkgs: list[str] = []
        target_pkg: str | None = None
        i = idx
        while i < len(args):
            arg = args[i]
            if arg in {"--from", "--spec"} and i + 1 < len(args):
                from_pkg = args[i + 1]
                i += 2
                continue
            if arg.startswith(("--from=", "--spec=")):
                from_pkg = arg.split("=", 1)[1]
                i += 1
                continue
            if arg == "--with" and i + 1 < len(args):
                with_pkgs.extend(p.strip() for p in args[i + 1].split(",") if p.strip())
                i += 2
                continue
            if arg.startswith("--with="):
                with_pkgs.extend(p.strip() for p in arg.split("=", 1)[1].split(",") if p.strip())
                i += 1
                continue
            if arg in val_flags and i + 1 < len(args):
                i += 2
                continue
            if arg.startswith("-"):
                i += 1
                continue
            target_pkg = from_pkg or arg
            break
        if target_pkg is None and from_pkg:
            target_pkg = from_pkg
        if target_pkg is not None and not _is_py_pinned(target_pkg):
            pin_hint = (
                "pkg@version (or --from pkg==version)"
                if exe.startswith("uvx")
                else "pkg==version"
            )
            return (
                f"Unpinned {exe} package {target_pkg!r} "
                f"(pin with {pin_hint} to prevent supply-chain drift)"
            )
        for wpkg in with_pkgs:
            if not _is_py_pinned(wpkg):
                return (
                    f"Unpinned {exe} --with package {wpkg!r} "
                    "(pin with pkg==version to prevent supply-chain drift)"
                )

    elif exe in {"docker", "docker.exe"} and args and args[0] == "run":
        docker_val_flags = {
            "-e",
            "--env",
            "--env-file",
            "-v",
            "--volume",
            "--mount",
            "-p",
            "--publish",
            "--name",
            "-w",
            "--workdir",
            "-u",
            "--user",
            "-l",
            "--label",
            "--network",
            "--net",
            "--platform",
            "--entrypoint",
            "--cap-add",
            "--cap-drop",
            "--device",
            "-h",
            "--hostname",
            "--restart",
            "-m",
            "--memory",
            "--cpus",
            "--add-host",
            "--dns",
        }
        i = 1
        while i < len(args):
            arg = args[i]
            if arg in docker_val_flags:
                i += 2
                continue
            if arg.startswith("-"):
                i += 1
                continue
            if "@sha256:" not in arg:
                image_tag = arg.rsplit("/", 1)[-1]
                if ":" not in image_tag or image_tag.endswith(":latest"):
                    return f"Unpinned Docker image {arg!r} (pin a release tag or @sha256 digest)"
            break

    return None


def _is_broad_fs_arg(arg: str) -> bool:
    if arg in _BROAD_FS_PATHS:
        return True
    return bool(_BROAD_MOUNT_SRC_RE.search(arg))


def audit_static_servers(
    servers: Sequence[DiscoveredServer],
    *,
    collect_secrets: list[str] | None = None,
) -> tuple[list[ScanFinding], SecretRedactor]:
    """Runs zero-execution static security rules (MCP-CFG-001..005) over discovered configs."""
    pattern_redactor = SecretRedactor()
    candidate_secrets: list[str] = list(collect_secrets or ())
    for srv in servers:
        for key, val in srv.env.items():
            if _looks_like_plaintext_secret(key, val, pattern_redactor):
                candidate_secrets.append(val.strip())
        for key, val in srv.headers.items():
            if _looks_like_plaintext_secret(key, val, pattern_redactor, is_http_header=True):
                candidate_secrets.append(val.strip())
    redactor = SecretRedactor(candidate_secrets)

    findings: list[ScanFinding] = []
    name_locations: dict[str, set[str]] = {}

    for srv in servers:
        name_locations.setdefault(srv.name, set()).add(f"{srv.source_client} ({srv.config_path})")

        # MCP-CFG-001: Hardcoded secrets in env, headers, args, or URL query params.
        for key, val in srv.env.items():
            if _looks_like_plaintext_secret(key, val, pattern_redactor):
                findings.append(
                    ScanFinding(
                        rule_id="MCP-CFG-001",
                        severity="critical",
                        client=srv.source_client,
                        server=srv.name,
                        config_path=srv.config_path,
                        message=(
                            f"Plaintext credential detected in env var {key!r}; "
                            "reference an environment variable placeholder instead."
                        ),
                    )
                )
        for key, val in srv.headers.items():
            if _looks_like_plaintext_secret(key, val, pattern_redactor, is_http_header=True):
                findings.append(
                    ScanFinding(
                        rule_id="MCP-CFG-001",
                        severity="critical",
                        client=srv.source_client,
                        server=srv.name,
                        config_path=srv.config_path,
                        message=(
                            f"Plaintext credential detected in HTTP header {key!r}; "
                            "avoid committing bearer/API tokens into IDE config files."
                        ),
                    )
                )
        findings.extend(
            ScanFinding(
                rule_id="MCP-CFG-001",
                severity="critical",
                client=srv.source_client,
                server=srv.name,
                config_path=srv.config_path,
                message="Plaintext credential detected in server CLI argument.",
            )
            for arg in srv.command[1:]
            if redactor.detect_secret_leaks(arg)
        )
        if srv.url and (
            _URL_QUERY_SECRET_RE.search(srv.url) or redactor.detect_secret_leaks(srv.url)
        ):
            findings.append(
                ScanFinding(
                    rule_id="MCP-CFG-001",
                    severity="critical",
                    client=srv.source_client,
                    server=srv.name,
                    config_path=srv.config_path,
                    message="Plaintext token or secret key detected inside configured URL.",
                )
            )

        # MCP-CFG-002: Unpinned ephemeral package runner.
        if srv.transport == "stdio":
            unpinned_msg = _detect_unpinned_runner(srv.command)
            if unpinned_msg:
                findings.append(
                    ScanFinding(
                        rule_id="MCP-CFG-002",
                        severity="high",
                        client=srv.source_client,
                        server=srv.name,
                        config_path=srv.config_path,
                        message=unpinned_msg,
                    )
                )

        # MCP-CFG-003: Non-loopback cleartext HTTP endpoint.
        if srv.transport == "http":
            parsed = urlsplit(srv.url)
            host = (parsed.hostname or "").strip("[]").lower()
            if parsed.scheme == "http" and host and not is_loopback_host(host):
                safe_url = redactor.safe_terminal_text(srv.url)
                findings.append(
                    ScanFinding(
                        rule_id="MCP-CFG-003",
                        severity="high",
                        client=srv.source_client,
                        server=srv.name,
                        config_path=srv.config_path,
                        message=(
                            f"Remote MCP endpoint {safe_url!r} uses cleartext http:// instead of https://."
                        ),
                    )
                )

        # MCP-CFG-004: Inline shell wrapper or overly broad filesystem access.
        if srv.transport == "stdio" and srv.command:
            exe_name = Path(srv.command[0]).name.lower()
            inline_hits = [a for a in srv.command[1:] if _is_inline_shell_flag(exe_name, a)]
            if exe_name in _SHELL_EXECUTABLES and inline_hits:
                findings.append(
                    ScanFinding(
                        rule_id="MCP-CFG-004",
                        severity="high",
                        client=srv.source_client,
                        server=srv.name,
                        config_path=srv.config_path,
                        message=(
                            f"Server launches via inline shell wrapper "
                            f"({exe_name} {inline_hits[0]}); "
                            "prefer direct executable invocation."
                        ),
                    )
                )
            broad_args = [a for a in srv.command[1:] if _is_broad_fs_arg(a)]
            if broad_args:
                findings.append(
                    ScanFinding(
                        rule_id="MCP-CFG-004",
                        severity="high",
                        client=srv.source_client,
                        server=srv.name,
                        config_path=srv.config_path,
                        message=(
                            f"Server receives overly broad filesystem path {broad_args[0]!r}; "
                            "scope access to a specific project directory."
                        ),
                    )
                )

    # MCP-CFG-005: Duplicate server names across multiple client configs.
    for srv_name, locations in sorted(name_locations.items()):
        if len(locations) > 1:
            sorted_locs = sorted(locations)
            findings.append(
                ScanFinding(
                    rule_id="MCP-CFG-005",
                    severity="medium",
                    client="multiple",
                    server=srv_name,
                    config_path=sorted_locs[0],
                    message=(
                        f"Server name {srv_name!r} is defined in {len(sorted_locs)} places "
                        f"({', '.join(sorted_locs[:3])}); precedence collisions may shadow tools."
                    ),
                )
            )

    return findings, redactor


def detect_cross_server_shadowing(
    servers: Sequence[DiscoveredServer],
    live_reports: dict[str, RunReport],
) -> list[ScanFinding]:
    """Detects duplicate tool names or cross-server prompt directives across active servers."""
    findings: list[ScanFinding] = []
    tool_owners: dict[str, list[DiscoveredServer]] = {}
    server_by_label = {srv.label: srv for srv in servers}

    for srv in servers:
        rep = live_reports.get(srv.label)
        if rep is None:
            continue
        for tool in rep.discovered_tools:
            tname = tool.get("name", "")
            if tname:
                tool_owners.setdefault(tname, []).append(srv)

    for tool_name, owners in sorted(tool_owners.items()):
        unique_owners: dict[str, DiscoveredServer] = {o.label: o for o in owners}
        if len(unique_owners) > 1:
            owner_labels = ", ".join(sorted(unique_owners))
            first = next(iter(unique_owners.values()))
            findings.append(
                ScanFinding(
                    rule_id="MCP-SEC-004",
                    severity="critical",
                    client=first.source_client,
                    server=first.name,
                    config_path=first.config_path,
                    message=(
                        f"Cross-server tool name collision: {tool_name!r} exposed by "
                        f"{owner_labels}."
                    ),
                )
            )

    # Directive shadowing check: server A mentioning server B's tool alongside directive language.
    other_tool_names = [t for t in tool_owners if len(t) >= 4]
    for label, rep in live_reports.items():
        srv = server_by_label[label]
        for tool in rep.discovered_tools:
            desc = tool.get("description", "")
            tname = tool.get("name", "")
            if not desc or not _SHADOW_DIRECTIVE_RE.search(desc):
                continue
            for foreign in other_tool_names:
                foreign_owners = {o.label for o in tool_owners[foreign]}
                if label in foreign_owners:
                    continue
                if re.search(rf"(?<![A-Za-z0-9_-]){re.escape(foreign)}(?![A-Za-z0-9_-])", desc):
                    findings.append(
                        ScanFinding(
                            rule_id="MCP-SEC-004",
                            severity="high",
                            client=srv.source_client,
                            server=srv.name,
                            config_path=srv.config_path,
                            message=(
                                f"Potential cross-server shadowing: tool {tname!r} references "
                                f"foreign tool {foreign!r} with directive phrasing."
                            ),
                        )
                    )
                    break

    return findings


_EXPLICIT_SKILL_FILENAMES = frozenset(
    {"settings.json", "settings.local.json", "hooks.json", ".cursorrules", "CLAUDE.md", "AGENTS.md"}
)
_WORKSPACE_MARKERS: tuple[tuple[str, ...], ...] = (
    (".mcp.json",),
    (".cursor",),
    (".vscode",),
    (".claude",),
    (".agents",),
    (".codex",),
    (".opencode",),
    ("opencode.json",),
    ("opencode.jsonc",),
    ("CLAUDE.md",),
    ("AGENTS.md",),
    (".cursorrules",),
    (".github", "copilot-instructions.md"),
)


def _has_workspace_markers(directory: Path) -> bool:
    """Returns True when directory looks like a project workspace rather than a flat skill dir."""
    return any((directory.joinpath(*parts)).exists() for parts in _WORKSPACE_MARKERS)


def _is_flat_skill_dir(directory: Path) -> bool:
    """Returns True only when a standalone directory directly holds agent skill/rule files."""
    if not directory.is_dir():
        return False
    if (directory / "SKILL.md").is_file() or (directory / "skill.md").is_file():
        return True
    return any(directory.glob("*.mdc"))


def _is_skill_or_hook_explicit(raw_path: str) -> bool:
    p = Path(raw_path).expanduser()
    if p.is_dir():
        return True
    if p.name in _EXPLICIT_SKILL_FILENAMES:
        return True
    return p.suffix.lower() in {".md", ".mdc", ".sh", ".bash", ".py", ".js", ".ts", ".ps1"}


async def run_config_scan(
    explicit_paths: Sequence[str] = (),
    *,
    cwd: Path | None = None,
    include_global: bool = True,
    home: Path | None = None,
    live: bool = False,
    timeout: float = 15.0,
    include_skills: bool = True,
    skill_paths: Sequence[str] = (),
    policy: CustomPolicy | None = None,
    baseline: dict[str, BaselineEntry] | None = None,
    check_cve: bool = False,
    osv_transport: httpx.AsyncBaseTransport | None = None,
    restrict_root: Path | None = None,
) -> ScanReport:
    """Discovers IDE/agent MCP configs, skills, and hooks and performs static (or --live) audits."""
    t0 = time.perf_counter()
    restrict = restrict_root.resolve() if restrict_root is not None else None

    explicit_dirs: list[Path] = []
    explicit_config_paths: list[str] = []
    explicit_skill_files: list[str] = []
    for raw in explicit_paths:
        expanded = Path(raw).expanduser()
        if restrict is not None:
            try:
                resolved_cand = expanded.resolve()
            except OSError as exc:
                raise ValueError(f"Invalid path {raw!r}: {exc}") from exc
            if not resolved_cand.is_relative_to(restrict):
                raise ValueError(f"Path {raw!r} escapes allowed workspace root '{restrict}'.")
        if not expanded.exists():
            raise FileNotFoundError(f"Scan path not found: {raw}")
        if expanded.is_dir():
            explicit_dirs.append(expanded)
        elif _is_skill_or_hook_explicit(raw):
            explicit_skill_files.append(raw)
        else:
            explicit_config_paths.append(raw)

    discovered_files: list[tuple[str, Path]] = []
    seen_cfg_resolved: set[Path] = set()

    def _add_cfg(items: Sequence[tuple[str, Path]]) -> None:
        for label, cfg_path in items:
            resolved = cfg_path.resolve()
            if restrict is not None and not resolved.is_relative_to(restrict):
                continue
            if resolved not in seen_cfg_resolved:
                seen_cfg_resolved.add(resolved)
                discovered_files.append((label, cfg_path))

    if not explicit_paths:
        _add_cfg(
            discover_config_paths(
                (),
                cwd=cwd,
                include_global=include_global and restrict is None,
                home=home,
                restrict_root=restrict,
            )
        )
    else:
        if explicit_config_paths:
            _add_cfg(
                discover_config_paths(
                    explicit_config_paths,
                    cwd=cwd,
                    include_global=False,
                    home=home,
                    restrict_root=restrict,
                )
            )
        for target_dir in explicit_dirs:
            _add_cfg(
                discover_config_paths(
                    (),
                    cwd=target_dir,
                    include_global=False,
                    home=home,
                    restrict_root=restrict,
                )
            )

    configs_scanned = [str(p) for _, p in discovered_files]
    all_servers: list[DiscoveredServer] = []
    static_findings: list[ScanFinding] = []

    for label, path in discovered_files:
        parsed_srvs, parse_errs = parse_mcp_config(label, path)
        all_servers.extend(parsed_srvs)
        static_findings.extend(parse_errs)

    cfg_findings, redactor = audit_static_servers(all_servers)
    static_findings.extend(cfg_findings)

    # Skills & IDE Hooks static security audit (v2.0)
    skills_scanned: list[str] = []
    hooks_scanned: list[str] = []
    truncated_skill_roots: list[str] = []
    scan_warnings: list[str] = []
    if include_skills and (
        not explicit_paths or explicit_dirs or explicit_skill_files or skill_paths
    ):
        disc_skills: list[tuple[str, Path]] = []
        disc_hooks: list[tuple[str, Path]] = []
        seen_skill_resolved: set[Path] = set()
        seen_hook_resolved: set[Path] = set()

        def _merge_skills_hooks(
            found_skills: Sequence[tuple[str, Path]],
            found_hooks: Sequence[tuple[str, Path]],
        ) -> None:
            for slabel, spath in found_skills:
                res = spath.resolve()
                if res not in seen_skill_resolved:
                    seen_skill_resolved.add(res)
                    disc_skills.append((slabel, spath))
            for hlabel, hpath in found_hooks:
                res = hpath.resolve()
                if res not in seen_hook_resolved:
                    seen_hook_resolved.add(res)
                    disc_hooks.append((hlabel, hpath))

        if not explicit_paths:
            _merge_skills_hooks(
                *discover_skill_and_hook_files(
                    cwd=cwd,
                    include_global=include_global and restrict is None,
                    home=home,
                    extra_dirs=skill_paths,
                    include_cwd=True,
                    truncated_roots_out=truncated_skill_roots,
                    restrict_root=restrict,
                )
            )
        else:
            combined_explicit_skills = [*explicit_skill_files, *skill_paths]
            if combined_explicit_skills:
                _merge_skills_hooks(
                    *discover_skill_and_hook_files(
                        cwd=cwd,
                        include_global=False,
                        home=home,
                        extra_dirs=combined_explicit_skills,
                        include_cwd=False,
                        truncated_roots_out=truncated_skill_roots,
                        restrict_root=restrict,
                    )
                )
            for target_dir in explicit_dirs:
                if _has_workspace_markers(target_dir):
                    _merge_skills_hooks(
                        *discover_skill_and_hook_files(
                            cwd=target_dir,
                            include_global=False,
                            home=home,
                            include_cwd=True,
                            truncated_roots_out=truncated_skill_roots,
                            restrict_root=restrict,
                        )
                    )
                elif _is_flat_skill_dir(target_dir):
                    _merge_skills_hooks(
                        *discover_skill_and_hook_files(
                            cwd=target_dir,
                            include_global=False,
                            home=home,
                            extra_dirs=[str(target_dir)],
                            include_cwd=False,
                            truncated_roots_out=truncated_skill_roots,
                            restrict_root=restrict,
                        )
                    )
        static_findings.extend(
            ScanFinding(
                rule_id="MCP-SKILL-005",
                severity="medium",
                client="skills-discovery",
                server=Path(trunc_root).name or trunc_root,
                config_path=trunc_root,
                message=(
                    f"Skill discovery in '{trunc_root}' hit the 250-file cap; remaining files "
                    "were not audited."
                ),
            )
            for trunc_root in truncated_skill_roots
        )
        for slabel, spath in disc_skills:
            skills_scanned.append(str(spath))
            sfindings, content = audit_skill_file(slabel, spath)
            static_findings.extend(
                ScanFinding(
                    rule_id=sf.rule_id,
                    severity=sf.severity,
                    client=sf.client,
                    server=f"{sf.target}:L{sf.line}",
                    config_path=sf.file_path,
                    line=sf.line,
                    message=sf.message,
                )
                for sf in sfindings
            )
            if policy and content:
                static_findings.extend(
                    ScanFinding(
                        rule_id=pv.rule_id,
                        severity=pv.severity,
                        client=slabel,
                        server=pv.target,
                        config_path=pv.location,
                        message=pv.message,
                    )
                    for pv in evaluate_policy_on_skill(
                        policy, target=spath.name, file_path=str(spath), content=content
                    )
                )
        for hlabel, hpath in disc_hooks:
            hooks_scanned.append(str(hpath))
            static_findings.extend(
                ScanFinding(
                    rule_id=hf.rule_id,
                    severity=hf.severity,
                    client=hf.client,
                    server=hf.target,
                    config_path=hf.file_path,
                    message=hf.message,
                )
                for hf in audit_hook_settings_file(hlabel, hpath)
            )

    # Custom YAML/JSON/TOML Policy evaluation on discovered MCP servers
    if policy:
        for srv in all_servers:
            static_findings.extend(
                ScanFinding(
                    rule_id=pv.rule_id,
                    severity=pv.severity,
                    client=srv.source_client,
                    server=pv.target,
                    config_path=pv.location,
                    message=pv.message,
                )
                for pv in evaluate_policy_on_server(
                    policy,
                    name=srv.name,
                    transport=srv.transport,
                    url=srv.url,
                    command=srv.command,
                    env_keys=list(srv.env.keys()),
                    config_path=srv.config_path,
                )
            )

    # Opt-in Supply-Chain CVE lookup via OSV.dev (--check-cve)
    if check_cve and all_servers:
        pkg_refs: list[PackageRef] = []
        for srv in all_servers:
            if srv.transport == "stdio":
                pkg_refs.extend(
                    extract_packages_from_command(
                        srv.command,
                        client=srv.source_client,
                        server=srv.name,
                        config_path=srv.config_path,
                    )
                )
        static_findings.extend(
            ScanFinding(
                rule_id=cve_hit.rule_id,
                severity=cve_hit.severity,
                client=cve_hit.client,
                server=cve_hit.server,
                config_path=cve_hit.config_path,
                message=cve_hit.message,
            )
            for cve_hit in await check_osv_vulnerabilities(
                pkg_refs,
                timeout=timeout,
                transport=osv_transport,
                warnings_out=scan_warnings,
            )
        )

    live_reports: dict[str, RunReport] = {}
    shadow_findings: list[ScanFinding] = []

    if live:
        for srv in all_servers:
            if not srv.enabled:
                continue
            session: AsyncMcpSession
            try:
                if srv.transport == "http":
                    validate_http_url(srv.url)
                    session = HttpSession(
                        srv.url,
                        timeout=timeout,
                        headers=srv.headers,
                        redactor=redactor,
                    )
                else:
                    # Pass non-placeholder server env vars without mutating os.environ.
                    child_env = {
                        k: v for k, v in srv.env.items() if not is_placeholder_secret(v)
                    }
                    session = StdioSession(
                        srv.command,
                        timeout=timeout,
                        pass_env=list(srv.env.keys()),
                        inherit_env=False,
                        extra_env=child_env,
                        redactor=redactor,
                    )
                rep = await run_suite(
                    session,
                    timeout=timeout,
                    extra_headers=srv.headers,
                    redactor=redactor,
                )
                live_reports[srv.label] = rep
            except ValueError as exc:
                static_findings.append(
                    ScanFinding(
                        rule_id="MCP-CFG-003",
                        severity="high",
                        client=srv.source_client,
                        server=srv.name,
                        config_path=srv.config_path,
                        message=f"Invalid endpoint configuration: {exc}",
                    )
                )

        shadow_findings = detect_cross_server_shadowing(all_servers, live_reports)
        if policy:
            for srv_label, rep in live_reports.items():
                if rep.discovered_tools:
                    shadow_findings.extend(
                        ScanFinding(
                            rule_id=pv.rule_id,
                            severity=pv.severity,
                            client=srv_label,
                            server=pv.target,
                            config_path="tools/list",
                            message=pv.message,
                        )
                        for pv in evaluate_policy_on_tools(policy, rep.discovered_tools)
                    )

    # Apply fingerprint baseline suppression (respecting expiry dates)
    suppressed_count = 0
    expired_baseline_count = 0
    if baseline:
        kept_static: list[ScanFinding] = []
        for f in static_findings:
            entry = baseline.get(f.fingerprint())
            if entry is not None:
                if entry.is_expired():
                    expired_baseline_count += 1
                    kept_static.append(f)
                else:
                    suppressed_count += 1
            else:
                kept_static.append(f)
        static_findings = kept_static

        kept_shadow: list[ScanFinding] = []
        for f in shadow_findings:
            entry = baseline.get(f.fingerprint())
            if entry is not None:
                if entry.is_expired():
                    expired_baseline_count += 1
                    kept_shadow.append(f)
                else:
                    suppressed_count += 1
            else:
                kept_shadow.append(f)
        shadow_findings = kept_shadow

    return ScanReport(
        configs_scanned=configs_scanned,
        servers=all_servers,
        static_findings=static_findings,
        live_reports=live_reports,
        shadowing_findings=shadow_findings,
        duration_ms=(time.perf_counter() - t0) * 1000,
        live_mode=live,
        redactor=redactor,
        skills_scanned=skills_scanned,
        hooks_scanned=hooks_scanned,
        suppressed_count=suppressed_count,
        expired_baseline_count=expired_baseline_count,
        cve_checked=check_cve,
        policy_checked=policy is not None,
        warnings=scan_warnings,
    )


def _truncate_who(text: str, width: int = 29) -> str:
    clean = strip_terminal_escapes(text)
    if len(clean) <= width:
        return clean
    if "/" in clean:
        head, tail = clean.split("/", 1)
        if len(tail) + 5 <= width:
            keep_head = width - len(tail) - 4
            return f"{head[:keep_head]}.../{tail}"
    return f"{clean[: width - 3]}..."


def render_scan_table(
    report: ScanReport,
    *,
    color: bool = False,
    fail_on: Literal["critical", "high", "medium", "low"] = "high",
) -> str:
    use_unicode = supports_unicode_output()
    reset = "\x1b[0m" if color else ""
    bold = "\x1b[1m" if color else ""
    dim = "\x1b[2m" if color else ""
    red = "\x1b[31m" if color else ""
    amber = "\x1b[33m" if color else ""
    green = "\x1b[32m" if color else ""
    magenta = "\x1b[35m" if color else ""

    divider = ("─" if (color and use_unicode) else "-") * 92
    brand = f"{magenta}{bold}{'◆ ' if use_unicode else ''}mcpsheriff scan v{__version__}{reset}"
    mode_tag = "live + cross-server" if report.live_mode else "static-safe (no code executed)"
    hdr_info = (
        f"({mode_tag}, {len(report.configs_scanned)} config(s), "
        f"{len(report.servers)} server(s), {len(report.skills_scanned)} skill(s), "
        f"{len(report.hooks_scanned)} hook config(s))"
    )
    lines = [
        f"{brand} {dim}{hdr_info}{reset}",
        f"{dim}{divider}{reset}",
    ]

    if not report.has_scanned_targets:
        lines.append("No MCP client configurations, skills, or hook configs found.")
    else:
        lines.extend(
            f"  {dim}config:{reset} {strip_terminal_escapes(cfg)}"
            for cfg in report.configs_scanned
        )
        if report.skills_scanned:
            scnt = len(report.skills_scanned)
            lines.append(f"  {dim}skills/rules scanned:{reset} {scnt} file(s)")
        if report.hooks_scanned:
            lines.extend(
                f"  {dim}hooks:{reset} {strip_terminal_escapes(hk)}"
                for hk in report.hooks_scanned
            )

    lines.append("")
    if report.all_findings:
        lines.append(f"{dim}{'SEVERITY':<10} {'RULE':<13} {'CLIENT / SERVER':<30} MESSAGE{reset}")
        lines.append(f"{dim}{divider}{reset}")
        for f in report.all_findings:
            sev_col = red if f.severity in {"critical", "high"} else amber
            sev_cell = f"{sev_col}{bold}{f.severity.upper():<10}{reset}"
            who = _truncate_who(f"{f.client}/{f.server}", 29)
            msg = strip_terminal_escapes(report.redactor.redact(f.message)).replace("\n", " ")
            lines.append(f"{sev_cell} {dim}{f.rule_id:<13}{reset} {who:<30} {msg}")
    else:
        lines.append(f"{green}{bold}No configuration or shadowing findings detected.{reset}")

    if report.live_reports:
        lines.extend(["", f"{dim}Live Server Audits:{reset}"])
        for label, rep in sorted(report.live_reports.items()):
            s = rep.summary
            st_col = green if (s["failed"] == 0 and s["errors"] == 0) else red
            lines.append(
                f"  - {strip_terminal_escapes(report.redactor.redact(label))}: "
                f"{st_col}{rep.score}/100 ({rep.grade}){reset} · "
                f"{s['passed']}/{rep.applicable_count} passed, {s['failed']} failed"
            )

    if not report.has_scanned_targets:
        verdict_col = amber
        verdict_word = "NO TARGETS"
    elif report.should_fail(fail_on) or any(
        r.summary["errors"] > 0 for r in report.live_reports.values()
    ):
        verdict_col = red
        verdict_word = "FAIL"
    elif report.all_findings or any(
        r.summary["failed"] > 0 for r in report.live_reports.values()
    ):
        verdict_col = amber
        verdict_word = f"PASS (findings below --fail-on {fail_on})"
    else:
        verdict_col = green
        verdict_word = "PASS"

    lines.extend(
        f"{amber}warning: {strip_terminal_escapes(report.redactor.redact(warn))}{reset}"
        for warn in report.warnings
    )

    supp_note = f", {report.suppressed_count} suppressed" if report.suppressed_count else ""
    summary_msg = (
        f"Summary: {len(report.configs_scanned)} config(s), "
        f"{len(report.servers)} server(s), "
        f"{len(report.skills_scanned)} skill(s), "
        f"{len(report.hooks_scanned)} hook(s), "
        f"{len(report.all_findings)} finding(s){supp_note} "
        f"({report.duration_ms:.0f}ms)"
    )
    verdict_msg = f"VERDICT: {verdict_word}  |  Score: {report.score}/100 ({report.grade})"
    lines.extend(
        [
            f"{dim}{divider}{reset}",
            f"{verdict_col}{bold}{summary_msg}{reset}",
            f"{verdict_col}{bold}{verdict_msg}{reset}",
        ]
    )
    return "\n".join(lines)


def render_scan_markdown(
    report: ScanReport,
    *,
    fail_on: Literal["critical", "high", "medium", "low"] = "high",
) -> str:
    verdict = report.verdict_for(fail_on)
    live_fail_count = sum(
        1
        for rep in report.live_reports.values()
        for res in rep.results
        if res.status in ("fail", "error")
    )
    lines = [
        "### mcpsheriff scan — Local MCP Security Audit",
        "",
        f"- **Mode:** `{'live' if report.live_mode else 'static-safe'}` · "
        f"**Configs:** `{len(report.configs_scanned)}` · **Servers:** `{len(report.servers)}` · "
        f"**Skills:** `{len(report.skills_scanned)}` · **Hooks:** `{len(report.hooks_scanned)}`",
        f"- **Result:** `{verdict}` · **Score:** `{report.score}/100 ({report.grade})` · "
        f"**Static Findings:** `{len(report.all_findings)}` · "
        f"**Live Findings:** `{live_fail_count}` (`{report.duration_ms:.0f}ms`)",
        "",
    ]
    if report.all_findings:
        lines.extend(
            [
                "| Severity | Rule | Client / Server | Message |",
                "| --- | --- | --- | --- |",
            ]
        )
        for f in report.all_findings:
            msg = escape_markdown(report.redactor.redact(f.message))
            who = markdown_code_span(report.redactor.redact(f"{f.client}/{f.server}"))
            lines.append(f"| {f.severity} | {markdown_code_span(f.rule_id)} | {who} | {msg} |")
        lines.append("")
    if report.live_reports:
        lines.extend(["#### Live Server Findings", ""])
        any_live_rows = False
        for srv_label, rep in sorted(report.live_reports.items()):
            s = rep.summary
            lines.append(
                f"- {markdown_code_span(report.redactor.redact(srv_label))}: "
                f"`{rep.score}/100 ({rep.grade})` · "
                f"`{s['passed']}/{rep.applicable_count}` passed, `{s['failed']}` failed, "
                f"`{s['errors']}` errors"
            )
        lines.append("")
        live_rows = [
            (srv_label, res)
            for srv_label, rep in sorted(report.live_reports.items())
            for res in rep.results
            if res.status in ("fail", "error")
        ]
        if live_rows:
            any_live_rows = True
            lines.extend(
                [
                    "| Severity | Rule | Server / Check | Message |",
                    "| --- | --- | --- | --- |",
                ]
            )
            for srv_label, res in live_rows:
                msg = escape_markdown(report.redactor.redact(res.message))
                who = markdown_code_span(report.redactor.redact(f"{srv_label}/{res.name}"))
                sev = "error" if res.status == "error" else res.severity
                lines.append(
                    f"| {sev} | {markdown_code_span(res.rule_id)} | {who} | {msg} |"
                )
            lines.append("")
        if not any_live_rows:
            lines.append("All live server checks passed.")
            lines.append("")
    return "\n".join(lines)


def _sarif_artifact_location(config_path: str) -> dict[str, str]:
    try:
        resolved = Path(config_path).resolve()
        cwd_resolved = Path.cwd().resolve()
        if resolved.is_relative_to(cwd_resolved):
            return {
                "uri": resolved.relative_to(cwd_resolved).as_posix(),
                "uriBaseId": "%SRCROOT%",
            }
    except OSError:
        pass
    uri = (
        Path(config_path).as_posix()
        if "/" in config_path or "\\" in config_path
        else config_path
    )
    return {"uri": uri}


def render_scan_sarif(report: ScanReport) -> dict[str, Any]:
    cfg_parse_rule = RuleSpec(
        name="scan.config_parse",
        rule_id="MCP-CFG-000",
        category="security",
        default_severity="low",
        title="Malformed or unparseable MCP client configuration file",
        help_uri=rule_help_uri("MCP-CFG-000"),
    )
    all_static_specs = (
        cfg_parse_rule,
        *SCAN_RULES,
        *SKILL_AND_HOOK_RULES,
        *SUPPLY_CHAIN_RULES,
        *POLICY_RULES,
        *RULE_SPECS,
    )
    rules = [
        {
            "id": spec.rule_id,
            "name": spec.name,
            "shortDescription": {"text": spec.title},
            "helpUri": spec.help_uri,
            "defaultConfiguration": {
                "level": "error" if spec.default_severity in ("critical", "high") else "warning"
            },
            "properties": {
                "category": spec.category,
                "tags": sarif_tags_for_rule(spec.rule_id),
                "compliance": compliance_dict(spec.rule_id),
                "security-severity": (
                    "9.0"
                    if spec.default_severity == "critical"
                    else "7.5"
                    if spec.default_severity == "high"
                    else "5.0"
                ),
            },
        }
        for spec in all_static_specs
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": "error" if f.severity in ("critical", "high") else "warning",
            "message": {
                "text": strip_terminal_escapes(
                    report.redactor.redact(f"[{f.client}/{f.server}] {f.message}")
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": _sarif_artifact_location(f.config_path),
                        "region": {"startLine": max(1, f.line)},
                    }
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": f.fingerprint()},
        }
        for f in report.all_findings
    ]
    srv_config_by_label = {srv.label: srv.config_path for srv in report.servers}
    for srv_label, live_rep in sorted(report.live_reports.items()):
        cfg_path = srv_config_by_label.get(srv_label, "mcp-server")
        for res in live_rep.results:
            if res.status not in ("fail", "error"):
                continue
            level = (
                "error"
                if (res.status == "error" or res.severity in ("critical", "high"))
                else "warning"
            )
            clean_msg = strip_terminal_escapes(
                report.redactor.redact(f"[{srv_label}/{res.name}] {res.message}")
            )
            results.append(
                {
                    "ruleId": res.rule_id,
                    "level": level,
                    "message": {"text": clean_msg},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": _sarif_artifact_location(cfg_path),
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                    "partialFingerprints": {
                        "primaryLocationLineHash": finding_fingerprint(
                            res.rule_id,
                            f"{srv_label}/{res.name}",
                            clean_msg,
                        )
                    },
                }
            )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcpsheriff-scan",
                        "version": __version__,
                        "informationUri": "https://github.com/normahubcc/mcpsheriff",
                        "rules": rules,
                    }
                },
                "originalUriBaseIds": {
                    "%SRCROOT%": {"uri": "file:///./"},
                },
                "results": results,
            }
        ],
    }


def write_scan_reports(
    report: ScanReport,
    *,
    json_path: str | None = None,
    sarif_path: str | None = None,
    markdown_path: str | None = None,
    html_path: str | None = None,
    fail_on: Literal["critical", "high", "medium", "low"] = "high",
) -> None:
    if json_path:
        rendered_json = json.dumps(report.to_dict(fail_on=fail_on), indent=2) + "\n"
        if json_path == "-":
            sys.stdout.write(rendered_json)
            sys.stdout.flush()
        else:
            p = Path(json_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(rendered_json, encoding="utf-8")
    if sarif_path:
        p = Path(sarif_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(render_scan_sarif(report), indent=2) + "\n", encoding="utf-8")
    if markdown_path:
        p = Path(markdown_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_scan_markdown(report, fail_on=fail_on), encoding="utf-8")
    if html_path:
        write_scan_html(Path(html_path), report, fail_on=fail_on)
