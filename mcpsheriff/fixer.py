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
from mcpsheriff.security.sanitize import (
    _SENSITIVE_KEY_RE,
    SecretRedactor,
    is_placeholder_secret,
    strip_jsonc,
)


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
        if self.backups:
            lines.append(
                "  note: .mcpsheriff.bak backups keep original secrets (mode 0600) — "
                "do not commit them to git."
            )
            if any("claude_desktop" in b.lower() for b in self.backups):
                lines.append(
                    "  note: Claude Desktop does not expand ${VAR} placeholders natively; "
                    "inject secrets via wrapper/keychain before launch."
                )
        for path, diff in self.diffs.items():
            if diff.strip():
                lines.extend(["", f"--- diff: {path} ---", diff.rstrip()])
        return "\n".join(lines)


def _is_plaintext_secret(key: str, value: str) -> bool:
    v = value.strip()
    if not v or len(v) < 8 or is_placeholder_secret(v):
        return False
    if SecretRedactor().detect_secret_leaks(v, include_bearer=False):
        return True
    if _SENSITIVE_KEY_RE.search(key) and len(v) >= 12:
        return not v.startswith(("http://", "https://", "/", "./"))
    return False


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
    replaced_secrets: list[str],
) -> bool:
    changed = False

    # 1. MCP-CFG-001: Replace plaintext credentials in env / OpenCode environment with ${VAR}
    for env_key_name in ("env", "environment"):
        env = entry.get(env_key_name)
        if not isinstance(env, dict):
            continue
        for key, raw_val in list(env.items()):
            if isinstance(raw_val, str) and _is_plaintext_secret(str(key), raw_val):
                replaced_secrets.append(raw_val.strip())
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

    # 2. MCP-CFG-001: Replace plaintext Bearer/API keys in HTTP headers / http_headers
    for hdr_key_name in ("headers", "http_headers"):
        headers = entry.get(hdr_key_name)
        if not isinstance(headers, dict):
            continue
        for hkey, raw_val in list(headers.items()):
            if not isinstance(raw_val, str):
                continue
            hval = raw_val.strip()
            if hkey.lower() in {"authorization", "proxy-authorization"}:
                scheme_m = re.match(r"^(Bearer|Basic|Token)\s+(.+)$", hval, re.IGNORECASE)
                if scheme_m:
                    scheme_word, tok = scheme_m.group(1), scheme_m.group(2).strip()
                    if tok and not is_placeholder_secret(tok):
                        replaced_secrets.extend((hval, tok))
                        var = _env_var_name(server_name, f"{server_name}_AUTH_TOKEN")
                        headers[hkey] = f"{scheme_word} ${{{var}}}"
                        changed = True
                        actions.append(
                            FixAction(
                                rule_id="MCP-CFG-001",
                                config_path=config_path,
                                server=server_name,
                                description=(
                                    f"Replaced plaintext {scheme_word} token in header '{hkey}' "
                                    f"with '{scheme_word} ${{{var}}}'."
                                ),
                            )
                        )
                    continue
            if _is_plaintext_secret(str(hkey), hval):
                replaced_secrets.append(hval)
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
            netloc = parsed.netloc
            if netloc.lower().endswith(":80"):
                netloc = netloc[:-3]
            upgraded = urlunsplit(("https", netloc, parsed.path, parsed.query, parsed.fragment))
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
            data = json.loads(strip_jsonc(original_text))
        except (OSError, json.JSONDecodeError):
            report.skipped_files.append(raw_path)
            continue

        if not isinstance(data, dict):
            continue

        file_changed = False
        replaced_secrets: list[str] = []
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
                        str(srv_name),
                        srv_cfg,
                        str(path),
                        report.actions,
                        replaced_secrets,
                    ):
                        file_changed = True

        # Claude Code (~/.claude.json) nests per-project mcpServers under projects[<dir>]
        projects = data.get("projects")
        if isinstance(projects, dict):
            for proj_obj in projects.values():
                if not isinstance(proj_obj, dict):
                    continue
                proj_srvs = proj_obj.get("mcpServers")
                if not isinstance(proj_srvs, dict):
                    continue
                for srv_name, srv_cfg in proj_srvs.items():
                    if isinstance(srv_cfg, dict) and _fix_server_dict(
                        str(srv_name),
                        srv_cfg,
                        str(path),
                        report.actions,
                        replaced_secrets,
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
        redactor = SecretRedactor(replaced_secrets)
        safe_diff_lines: list[str] = []
        for line in diff_lines:
            is_removed = line.startswith("-") and not line.startswith("---")
            key_prefix = line.split(":", 1)[0].strip().lstrip("-").strip().strip('"')
            if is_removed and ":" in line and (
                _SENSITIVE_KEY_RE.search(key_prefix)
                or key_prefix.lower() in {"authorization", "proxy-authorization", "x-api-key"}
            ):
                safe_diff_lines.append(f'{line.split(":", 1)[0]}: "[REDACTED]"')
            else:
                safe_diff_lines.append(redactor.redact(line))
        report.diffs[str(path)] = "\n".join(safe_diff_lines)

        if not dry_run:
            backup_path = path.with_name(f"{path.name}.mcpsheriff.bak")
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(backup_path, flags, 0o600)
            try:
                if hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(original_text)
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            # Atomic write for target file in same directory
            tmp_target = path.with_name(f".{path.name}.mcpsheriff.tmp.{os.getpid()}")
            t_fd = os.open(tmp_target, flags, 0o600)
            try:
                try:
                    orig_mode = path.stat().st_mode & 0o777
                    if hasattr(os, "fchmod"):
                        os.fchmod(t_fd, orig_mode)
                except OSError:
                    pass
                with os.fdopen(t_fd, "w", encoding="utf-8") as tfh:
                    tfh.write(new_text)
                os.replace(tmp_target, path)
            except Exception:
                try:
                    tmp_target.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            report.backups.append(str(backup_path))

    return report
