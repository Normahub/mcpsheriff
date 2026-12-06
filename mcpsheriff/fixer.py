"""Safe auto-remediation engine for local JSON MCP client configs (--fix / --dry-run)."""

from __future__ import annotations

import difflib
import json
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from mcpsheriff.rules.transport_sec import is_loopback_host
from mcpsheriff.security.sanitize import SecretRedactor

_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|_|-)(?:KEY|TOKEN|SECRET|PASS(?:WORD|WD)?|AUTH|CREDENTIAL|PAT)$",
    re.IGNORECASE,
)
_PLACEHOLDER_RE = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|<[^>]+>|YOUR_[A-Z0-9_]+|REPLACE_[A-Z0-9_]+|\*{3,})$"
)
_DUMMY_WORDS = frozenset({"example", "changeme", "placeholder", "dummy", "test_token"})


@dataclass(frozen=True, slots=True)
class FixAction:
    rule_id: str
    config_path: str
    server: str
    description: str


@dataclass(slots=True)
class FixReport:
    dry_run: bool
    actions: list[FixAction] = field(default_factory=list)
    diffs: dict[str, str] = field(default_factory=dict)
    backups: list[str] = field(default_factory=list)
    skipped_files: list[str] = field(default_factory=list)

    def render_summary(self) -> str:
        mode = "DRY-RUN (no files written)" if self.dry_run else "APPLIED"
        lines = [
            f"mcpsheriff auto-fix [{mode}]: {len(self.actions)} remediation(s)",
            *(
                f"  - [{act.rule_id}] {act.server} ({act.config_path}): {act.description}"
                for act in self.actions
            ),
            *(f"  backup: {bkp}" for bkp in self.backups),
        ]
        for path, diff in self.diffs.items():
            if diff.strip():
                lines.extend(["", f"--- diff: {path} ---", diff.rstrip()])
        return "\n".join(lines)


def _strip_jsonc_simple(raw: str) -> str:
    out: list[str] = []
    i = 0
    n = len(raw)
    in_str = False
    esc = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _is_plaintext_secret(key: str, value: str) -> bool:
    v = value.strip()
    if not v or len(v) < 8:
        return False
    if _PLACEHOLDER_RE.match(v) or v.lower() in _DUMMY_WORDS:
        return False
    if _SENSITIVE_KEY_RE.search(key):
        return True
    return v.startswith(("ghp_", "gho_", "github_pat_", "sk-", "xoxb-", "xoxp_", "AKIA"))


def _env_var_name(server: str, key: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9]+", "_", key.strip().upper()).strip("_")
    if clean and re.match(r"^[A-Z]", clean):
        return clean
    srv_clean = re.sub(r"[^A-Za-z0-9]+", "_", server.strip().upper()).strip("_") or "MCP"
    return f"{srv_clean}_SECRET"


def _fix_server_dict(
    server_name: str,
    entry: dict[str, Any],
    config_path: str,
    actions: list[FixAction],
) -> bool:
    changed = False

    # 1. MCP-CFG-001: Replace plaintext credentials in env with ${VAR}
    env = entry.get("env")
    if isinstance(env, dict):
        for key, raw_val in list(env.items()):
            if isinstance(raw_val, str) and _is_plaintext_secret(str(key), raw_val):
                placeholder = f"${{{_env_var_name(server_name, str(key))}}}"
                env[key] = placeholder
                changed = True
                actions.append(
                    FixAction(
                        rule_id="MCP-CFG-001",
                        config_path=config_path,
                        server=server_name,
                        description=(
                            f"Replaced plaintext env '{key}' with placeholder '{placeholder}'."
                        ),
                    )
                )

    # 2. MCP-CFG-001: Replace plaintext Bearer/API keys in HTTP headers
    headers = entry.get("headers")
    if isinstance(headers, dict):
        for hkey, raw_val in list(headers.items()):
            if not isinstance(raw_val, str):
                continue
            hval = raw_val.strip()
            if hkey.lower() == "authorization" and hval.lower().startswith("bearer "):
                tok = hval[7:].strip()
                if tok and not _PLACEHOLDER_RE.match(tok):
                    var = _env_var_name(server_name, f"{server_name}_AUTH_TOKEN")
                    headers[hkey] = f"Bearer ${{{var}}}"
                    changed = True
                    actions.append(
                        FixAction(
                            rule_id="MCP-CFG-001",
                            config_path=config_path,
                            server=server_name,
                            description=(
                                f"Replaced plaintext Bearer token in header '{hkey}' "
                                f"with 'Bearer ${{{var}}}'."
                            ),
                        )
                    )
            elif _is_plaintext_secret(str(hkey), hval):
                var = _env_var_name(server_name, str(hkey))
                headers[hkey] = f"${{{var}}}"
                changed = True
                actions.append(
                    FixAction(
                        rule_id="MCP-CFG-001",
                        config_path=config_path,
                        server=server_name,
                        description=f"Replaced plaintext header '{hkey}' with '${{{var}}}'.",
                    )
                )

    # 3. MCP-CFG-003: Upgrade remote non-loopback http:// URL to https://
    for url_key in ("url", "serverUrl", "httpUrl"):
        raw_url = entry.get(url_key)
        if not isinstance(raw_url, str) or not raw_url.strip():
            continue
        parsed = urlsplit(raw_url.strip())
        if (
            parsed.scheme.lower() == "http"
            and parsed.hostname
            and not is_loopback_host(parsed.hostname)
        ):
            upgraded = urlunsplit(
                ("https", parsed.netloc, parsed.path, parsed.query, parsed.fragment)
            )
            entry[url_key] = upgraded
            changed = True
            actions.append(
                FixAction(
                    rule_id="MCP-CFG-003",
                    config_path=config_path,
                    server=server_name,
                    description=(
                        f"Upgraded remote endpoint scheme http:// -> https:// ({parsed.hostname})."
                    ),
                )
            )

    return changed


def apply_config_fixes(
    config_paths: Sequence[str],
    *,
    dry_run: bool = False,
) -> FixReport:
    """Safely remediates JSON MCP configs with unified diffs and 0600 .bak backups."""
    report = FixReport(dry_run=dry_run)

    for raw_path in config_paths:
        path = Path(raw_path)
        if not path.is_file() or path.suffix.lower() not in {".json", ".jsonc"}:
            report.skipped_files.append(raw_path)
            continue

        try:
            original_text = path.read_text(encoding="utf-8")
            data = json.loads(_strip_jsonc_simple(original_text))
        except (OSError, json.JSONDecodeError):
            report.skipped_files.append(raw_path)
            continue

        if not isinstance(data, dict):
            continue

        file_changed = False
        for container_key in ("mcpServers", "servers", "mcp"):
            container = data.get(container_key)
            if isinstance(container, dict):
                # VS Code settings.json nests mcp.servers
                target_map = (
                    container.get("servers")
                    if container_key == "mcp" and isinstance(container.get("servers"), dict)
                    else container
                )
                if not isinstance(target_map, dict):
                    continue
                for srv_name, srv_cfg in target_map.items():
                    if isinstance(srv_cfg, dict) and _fix_server_dict(
                        str(srv_name), srv_cfg, str(path), report.actions
                    ):
                        file_changed = True

        if not file_changed:
            continue

        new_text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        diff_lines = list(
            difflib.unified_diff(
                original_text.splitlines(),
                new_text.splitlines(),
                fromfile=f"a/{path.name}",
                tofile=f"b/{path.name}",
                lineterm="",
            )
        )
        # Redact removed secret values in diff output so plaintext secrets never print to stdout
        redactor = SecretRedactor([])
        safe_diff_lines: list[str] = []
        for line in diff_lines:
            is_removed = line.startswith("-") and not line.startswith("---")
            key_prefix = line.split(":", 1)[0].strip().lstrip("-").strip().strip('"')
            if is_removed and ":" in line and _SENSITIVE_KEY_RE.search(key_prefix):
                safe_diff_lines.append(f'{line.split(":", 1)[0]}: "[REDACTED]"')
            else:
                safe_diff_lines.append(redactor.redact(line))
        report.diffs[str(path)] = "\n".join(safe_diff_lines)

        if not dry_run:
            backup_path = path.with_name(f"{path.name}.mcpsheriff.bak")
            backup_path.write_text(original_text, encoding="utf-8")
            try:
                os.chmod(backup_path, 0o600)
            except OSError:
                pass
            path.write_text(new_text, encoding="utf-8")
            report.backups.append(str(backup_path))

    return report
