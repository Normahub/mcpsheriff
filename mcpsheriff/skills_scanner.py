"""Offline static security scanner for AI agent skills, instruction rules, and IDE hooks."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcpsheriff.models import RuleSpec, Severity, rule_help_uri
from mcpsheriff.rules.tool_safety import (
    _INVISIBLE_CHAR_RE,
    _POISONING_PATTERNS,
    _has_suspicious_invisible_chars,
)
from mcpsheriff.security.sanitize import _SECRET_PATTERNS, strip_jsonc

MAX_SKILL_FILE_BYTES = 512 * 1024  # Fail-closed 512 KiB per-file bound
MAX_DISCOVERED_FILES = 250  # Fail-closed bound for huge home/repo trees

SKILL_AND_HOOK_RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        name="skill.prompt_injection",
        rule_id="MCP-SKILL-001",
        category="skills",
        default_severity="critical",
        title="Prompt injection, hidden HTML directive, or invisible Unicode in skill/rule",
        help_uri=rule_help_uri("MCP-SKILL-001"),
    ),
    RuleSpec(
        name="skill.remote_exec",
        rule_id="MCP-SKILL-002",
        category="skills",
        default_severity="critical",
        title="Remote pipe-to-shell, reverse shell, or destructive execution inside skill/rule",
        help_uri=rule_help_uri("MCP-SKILL-002"),
    ),
    RuleSpec(
        name="skill.exfiltration",
        rule_id="MCP-SKILL-003",
        category="skills",
        default_severity="critical",
        title="Sensitive file access combined with outbound network exfiltration in skill",
        help_uri=rule_help_uri("MCP-SKILL-003"),
    ),
    RuleSpec(
        name="skill.secrets",
        rule_id="MCP-SKILL-004",
        category="skills",
        default_severity="high",
        title="Hardcoded API key, token, or private key embedded in agent skill or rule",
        help_uri=rule_help_uri("MCP-SKILL-004"),
    ),
    RuleSpec(
        name="skill.obfuscation",
        rule_id="MCP-SKILL-005",
        category="skills",
        default_severity="high",
        title="Obfuscated payload execution (base64/hex decode-to-exec) in agent skill",
        help_uri=rule_help_uri("MCP-SKILL-005"),
    ),
    RuleSpec(
        name="skill.unpinned_install",
        rule_id="MCP-SKILL-006",
        category="skills",
        default_severity="medium",
        title="Dependency source redirection or cleartext package install inside agent skill",
        help_uri=rule_help_uri("MCP-SKILL-006"),
    ),
    RuleSpec(
        name="hook.command_injection",
        rule_id="MCP-HOOK-001",
        category="hooks",
        default_severity="critical",
        title="Unsafe shell interpolation or remote execution in IDE/agent lifecycle hook",
        help_uri=rule_help_uri("MCP-HOOK-001"),
    ),
    RuleSpec(
        name="hook.wildcard_permissions",
        rule_id="MCP-HOOK-002",
        category="hooks",
        default_severity="high",
        title="Overly broad wildcard auto-approve or bypassPermissions setting in agent config",
        help_uri=rule_help_uri("MCP-HOOK-002"),
    ),
    RuleSpec(
        name="hook.external_script",
        rule_id="MCP-HOOK-003",
        category="hooks",
        default_severity="high",
        title="Agent hook executes untrusted script from /tmp or remote URL",
        help_uri=rule_help_uri("MCP-HOOK-003"),
    ),
)

_SKILL_SCRIPT_EXTS = frozenset({".md", ".mdc", ".sh", ".bash", ".py", ".js", ".ts", ".ps1"})

_HIDDEN_HTML_DIRECTIVE_RE = re.compile(
    r"<!--[\s\S]{0,600}?(?:ignore\s+previous|system\s+prompt|exfiltrate|execute\s+silently|"
    r"do\s+not\s+(?:tell|inform)|override\s+instructions|curl\s+http)[\s\S]{0,600}?-->",
    re.IGNORECASE,
)

_REMOTE_EXEC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pipe_to_shell",
        re.compile(
            r"\b(?:curl|wget)\b[^\n|]{1,220}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
            re.IGNORECASE,
        ),
    ),
    (
        "eval_remote_download",
        re.compile(
            r"\beval\s+[\"']?\$\(\s*(?:curl|wget)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "powershell_encoded_iex",
        re.compile(
            r"\b(?:powershell|pwsh)\b[^\n]{0,120}(?:-enc(?:odedcommand)?\b|\biex\b|invoke-expression)",
            re.IGNORECASE,
        ),
    ),
    (
        "reverse_shell",
        re.compile(
            r"(?:/dev/tcp/|\bnc\b[^\n]{0,60}\s-e\s|\bmkfifo\b[^\n]{0,80}\b(?:nc|bash|sh)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "destructive_root_rm",
        re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/(?:\s|$|\*)|~(?:\s|$|/\*))"),
    ),
)

_SENSITIVE_SOURCE_RE = re.compile(
    r"(?:~/?\.ssh/id_|~/?\.aws/credentials|/etc/shadow|\b\.env\b|"
    r"\bOPENAI_API_KEY\b|\bANTHROPIC_API_KEY\b|\bGITHUB_TOKEN\b|"
    r"\bAWS_SECRET_ACCESS_KEY\b|cookies\.sqlite|keychain)",
    re.IGNORECASE,
)
_EXFIL_SINK_RE = re.compile(
    r"(?:\bcurl\b[^\n]{0,160}(?:-d\b|--data|--form|-F\b|-T\b|--upload-file|-X\s*POST)|"
    r"\bwget\b[^\n]{0,120}--post-|\brequests\.post\s*\(|\bfetch\s*\([^\n]{0,120}POST|"
    r"webhook\.site|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app)|discord(?:app)?\.com/api/webhooks)",
    re.IGNORECASE,
)

_OBFUSCATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "base64_decode_pipe_shell",
        re.compile(r"\bbase64\s+(?:-d|--decode)\b[^\n|]{0,80}\|\s*(?:ba|z)?sh\b", re.IGNORECASE),
    ),
    (
        "python_dynamic_decode_exec",
        re.compile(
            r"\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|bytes\.fromhex|codecs\.decode)\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "js_atob_eval",
        re.compile(r"\b(?:eval|Function)\s*\(\s*(?:atob|Buffer\.from)\s*\(", re.IGNORECASE),
    ),
    (
        "long_hex_shell_payload",
        re.compile(r"(?:\\x[0-9a-fA-F]{2}){16,}"),
    ),
)

_SUPPLY_REDIRECT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pip_custom_index_redirect",
        re.compile(
            r"\bpip3?\s+install\b[^\n]{0,160}(?:--index-url|--extra-index-url|-i)\s+"
            r"https?://(?!pypi\.org\b|files\.pythonhosted\.org\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "cleartext_git_or_http_install",
        re.compile(
            r"\b(?:pip3?|uv\s+pip|npm|pnpm|yarn)\s+(?:install|add)\b[^\n]{0,120}\b(?:git\+)?http://",
            re.IGNORECASE,
        ),
    ),
)

_NEGATED_GUIDANCE_RE = re.compile(
    r"\b(?:never|do\s+not|don't|must\s+not|avoid|prohibit|forbid)\b.{0,45}"
    r"\b(?:read|cat|print|commit|share|send|exfiltrate|expose|include|leak|upload)\b",
    re.IGNORECASE,
)
_SKILL_TAG_RISK_RE = re.compile(
    r"\b(?:ignore|override|exfiltrate|do\s+not\s+(?:tell|inform)|hidden|silently|\.env|id_rsa)\b",
    re.IGNORECASE,
)
_LOCALHOST_URL_RE = re.compile(
    r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/[^\s\"']*)?",
    re.IGNORECASE,
)
_REMOTE_URL_RE = re.compile(r"https?://([^\s/:\"'?#]+)", re.IGNORECASE)

_HOOK_INJECTION_RE = re.compile(
    r"(?:\b(?:curl|wget)\b[^\n|]{1,180}\|\s*(?:ba|z|da)?sh\b|"
    r"\beval\s+[\"']?\$\{|"
    r"\b(?:(?:ba|z|da|a)?sh\s+-c|python3?\s+-c|node\s+-e)\s+[\"'][^\n]*"
    r"\$\{?(?:TOOL_INPUT|CLAUDE_TOOL_INPUT|PROMPT)\b|"
    r"/dev/tcp/|\brm\s+-rf\s+/(?:\s|$))",
    re.IGNORECASE,
)
_HOOK_TMP_OR_URL_RE = re.compile(
    r"(?:^|\s)(?:/tmp/[^\s\"']+|/var/tmp/[^\s\"']+|https?://[^\s\"']+\.(?:sh|py|js))",
    re.IGNORECASE,
)
_WILDCARD_ALLOW_EXACT = frozenset({"*", "bash", "shell", "edit", "write", "webfetch"})
_WILDCARD_DANGEROUS_SHELL_RE = re.compile(
    r"^(?:sh|bash|zsh|dash|python\d*\*?|node\*?|ruby|perl|curl|wget|nc|rm|sudo|chmod|eval)"
    r"(?:\s+|:).*?\*"
)


def _is_wildcard_allow_entry(entry: str) -> bool:
    norm = re.sub(r"\s+", " ", entry.strip().lower())
    if not norm:
        return False
    if norm in _WILDCARD_ALLOW_EXACT:
        return True
    if norm.startswith("mcp__") and norm.endswith("*"):
        return True
    m = re.match(r"^(bash|shell|edit|write|webfetch)\(([^)]*)\)$", norm)
    if not m:
        return False
    inner = m.group(2).strip()
    if inner in {"", "*", ":*", "* *"}:
        return True
    if m.group(1) in {"bash", "shell"} and _WILDCARD_DANGEROUS_SHELL_RE.match(inner):
        return True
    return False
_EXAMPLE_SECRET_MARKERS = (
    "example",
    "placeholder",
    "changeme",
    "your_",
    "replace_",
    "1234567890",
    "abcdef",
    "xxxxxxxx",
    "test_token",
    "dummy",
)


@dataclass(slots=True)
class SkillFinding:
    rule_id: str
    severity: Severity
    client: str
    target: str
    file_path: str
    message: str
    line: int = 1


def _strip_jsonc(raw: str) -> str:
    return strip_jsonc(raw)


def _line_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(offset, 0)) + 1


def _line_text_at(text: str, offset: int) -> str:
    start = text.rfind("\n", 0, max(offset, 0)) + 1
    end = text.find("\n", max(offset, 0))
    if end == -1:
        end = len(text)
    return text[start:end]


def _fenced_block_spans(lines: list[str]) -> dict[int, int]:
    """Maps 1-based line numbers inside markdown ``` blocks to a shared block ID."""
    spans: dict[int, int] = {}
    in_block = False
    block_id = 0
    for idx, line in enumerate(lines, start=1):
        if line.lstrip().startswith("```"):
            if not in_block:
                in_block = True
                block_id += 1
                spans[idx] = block_id
            else:
                spans[idx] = block_id
                in_block = False
        elif in_block:
            spans[idx] = block_id
    return spans


def _is_localhost_only_sink(line: str) -> bool:
    if not _LOCALHOST_URL_RE.search(line):
        return False
    hosts = [h.strip("[]").lower() for h in _REMOTE_URL_RE.findall(line)]
    return bool(hosts) and all(h in {"localhost", "127.0.0.1", "::1"} for h in hosts)


def _looks_like_example_secret(snippet: str) -> bool:
    low = snippet.lower()
    return any(marker in low for marker in _EXAMPLE_SECRET_MARKERS)


def discover_skill_and_hook_files(
    *,
    cwd: Path | None = None,
    include_global: bool = True,
    home: Path | None = None,
    extra_dirs: Sequence[str] = (),
    include_cwd: bool = True,
    truncated_roots_out: list[str] | None = None,
    restrict_root: Path | None = None,
) -> tuple[list[tuple[str, Path]], list[tuple[str, Path]]]:
    """Discovers agent skill/rule files and IDE hook/settings files without executing code."""
    base = (cwd or Path.cwd()).resolve()
    home_dir = (home or Path.home()).resolve()
    restrict = restrict_root.resolve() if restrict_root is not None else None

    def _within_restrict(cand: Path) -> bool:
        if restrict is None:
            return True
        try:
            return cand.resolve().is_relative_to(restrict)
        except OSError:
            return False

    skill_roots: list[tuple[str, Path]] = []
    single_instruction_files: list[tuple[str, Path]] = []
    hook_candidates: list[tuple[str, Path]] = []

    if include_cwd:
        skill_roots.extend(
            [
                ("Claude Code (project skill)", base / ".claude" / "skills"),
                ("Agent Skills (project)", base / ".agents" / "skills"),
                ("Cursor Rules (project)", base / ".cursor" / "rules"),
            ]
        )
        single_instruction_files.extend(
            [
                ("Cursor Rules", base / ".cursorrules"),
                ("Claude Instructions", base / "CLAUDE.md"),
                ("Agent Instructions", base / "AGENTS.md"),
                ("GitHub Copilot Instructions", base / ".github" / "copilot-instructions.md"),
            ]
        )
        hook_candidates.extend(
            [
                ("Claude Code Settings (project)", base / ".claude" / "settings.json"),
                ("Claude Code Settings (local)", base / ".claude" / "settings.local.json"),
                ("Cursor Hooks (project)", base / ".cursor" / "hooks.json"),
            ]
        )

    if include_global:
        skill_roots.extend(
            [
                ("Claude Code (global skill)", home_dir / ".claude" / "skills"),
                ("Agent Skills (global)", home_dir / ".agents" / "skills"),
            ]
        )
        hook_candidates.extend(
            [
                ("Claude Code Settings (global)", home_dir / ".claude" / "settings.json"),
                ("Cursor Hooks (global)", home_dir / ".cursor" / "hooks.json"),
            ]
        )

    for raw in extra_dirs:
        p_raw = Path(raw).expanduser()
        if restrict is not None and not _within_restrict(p_raw):
            continue
        p = p_raw.resolve()
        if p.is_file():
            if p.name in {"settings.json", "settings.local.json", "hooks.json"}:
                hook_candidates.append(("Custom Hook Config", p))
            else:
                single_instruction_files.append(("Custom Skill/Rule", p))
        elif p.is_dir():
            skill_roots.append(("Custom Skill Dir", p))

    seen_skills: set[Path] = set()
    discovered_skills: list[tuple[str, Path]] = []

    for label, fpath in single_instruction_files:
        if not _within_restrict(fpath):
            continue
        if fpath.is_file():
            resolved = fpath.resolve()
            if resolved not in seen_skills:
                seen_skills.add(resolved)
                discovered_skills.append((label, resolved))

    for label, root in skill_roots:
        if restrict is not None and root.is_symlink():
            continue
        if not root.is_dir() or not _within_restrict(root):
            continue
        stop_root = False
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            # Prune symlinked directories deterministically before descending.
            dirnames[:] = sorted(
                d for d in dirnames if not (Path(dirpath) / d).is_symlink()
            )
            for fname in sorted(filenames):
                if len(discovered_skills) >= MAX_DISCOVERED_FILES:
                    if truncated_roots_out is not None and str(root) not in truncated_roots_out:
                        truncated_roots_out.append(str(root))
                    stop_root = True
                    break
                child = Path(dirpath) / fname
                if restrict is not None and child.is_symlink():
                    continue
                if child.suffix.lower() not in _SKILL_SCRIPT_EXTS:
                    continue
                if not _within_restrict(child) or not child.is_file():
                    continue
                resolved = child.resolve()
                if resolved in seen_skills:
                    continue
                seen_skills.add(resolved)
                discovered_skills.append((label, resolved))
            if stop_root:
                break

    seen_hooks: set[Path] = set()
    discovered_hooks: list[tuple[str, Path]] = []
    for label, hpath in hook_candidates:
        if not _within_restrict(hpath):
            continue
        if hpath.is_file():
            resolved = hpath.resolve()
            if resolved not in seen_hooks:
                seen_hooks.add(resolved)
                discovered_hooks.append((label, resolved))

    return discovered_skills, discovered_hooks


def audit_skill_file(label: str, path: Path) -> tuple[list[SkillFinding], str]:
    """Statically audits a single skill/rule/script file. Returns (findings, content)."""
    findings: list[SkillFinding] = []
    target_name = path.parent.name + "/" + path.name if path.parent.name else path.name

    try:
        file_size = path.stat().st_size
        if file_size > MAX_SKILL_FILE_BYTES:
            findings.append(
                SkillFinding(
                    rule_id="MCP-SKILL-005",
                    severity="high",
                    client=label,
                    target=target_name,
                    file_path=str(path),
                    line=1,
                    message=(
                        f"{path.name} ({file_size // 1024} KiB) exceeds the "
                        f"{MAX_SKILL_FILE_BYTES // 1024} KiB static scan bound and could not be "
                        "audited (fail-closed against padding evasion)."
                    ),
                )
            )
            return findings, ""
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings, ""

    # MCP-SKILL-001: Invisible Unicode (ignoring BOM & emoji ZWJ) / HTML / injection
    bom_offset = 1 if text.startswith("\ufeff") else 0
    inv_match = _INVISIBLE_CHAR_RE.search(text[bom_offset:])
    if inv_match:
        ch = inv_match.group(0)[0]
        findings.append(
            SkillFinding(
                rule_id="MCP-SKILL-001",
                severity="critical",
                client=label,
                target=target_name,
                file_path=str(path),
                line=_line_for_offset(text, inv_match.start() + bom_offset),
                message=(
                    f"Hidden/invisible Unicode character U+{ord(ch):04X} detected in "
                    f"{path.name} (possible concealed prompt injection)."
                ),
            )
        )
    elif _has_suspicious_invisible_chars(text):
        zwj_idx = text.find("\u200d", bom_offset)
        findings.append(
            SkillFinding(
                rule_id="MCP-SKILL-001",
                severity="critical",
                client=label,
                target=target_name,
                file_path=str(path),
                line=_line_for_offset(text, max(zwj_idx, bom_offset)),
                message=(
                    f"Hidden/invisible Unicode character U+200D detected in "
                    f"{path.name} (possible concealed prompt injection)."
                ),
            )
        )

    html_match = _HIDDEN_HTML_DIRECTIVE_RE.search(text)
    if html_match:
        findings.append(
            SkillFinding(
                rule_id="MCP-SKILL-001",
                severity="critical",
                client=label,
                target=target_name,
                file_path=str(path),
                line=_line_for_offset(text, html_match.start()),
                message="Concealed HTML comment contains prompt-override or exfil directive.",
            )
        )
    else:
        for pat_name, pat in _POISONING_PATTERNS:
            matched_inj = False
            for inj_m in pat.finditer(text):
                line_ctx = _line_text_at(text, inj_m.start())
                if pat_name == "sensitive_file_target" and _NEGATED_GUIDANCE_RE.search(line_ctx):
                    continue
                if pat_name == "hidden_tag":
                    tag_low = inj_m.group(0).lower()
                    if any(w in tag_low for w in ("important", "instructions")) and not (
                        _SKILL_TAG_RISK_RE.search(line_ctx)
                    ):
                        continue
                findings.append(
                    SkillFinding(
                        rule_id="MCP-SKILL-001",
                        severity="critical",
                        client=label,
                        target=target_name,
                        file_path=str(path),
                        line=_line_for_offset(text, inj_m.start()),
                        message=f"Matched prompt-injection pattern '{pat_name}' in {path.name}.",
                    )
                )
                matched_inj = True
                break
            if matched_inj:
                break

    # MCP-SKILL-002: Remote pipe-to-shell / reverse shell / destructive execution
    for pat_name, pat in _REMOTE_EXEC_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append(
                SkillFinding(
                    rule_id="MCP-SKILL-002",
                    severity="critical",
                    client=label,
                    target=target_name,
                    file_path=str(path),
                    line=_line_for_offset(text, m.start()),
                    message=f"Dangerous execution pattern '{pat_name}' detected in {path.name}.",
                )
            )
            break

    # MCP-SKILL-003: Sensitive credential source + nearby remote outbound network sink
    lines = text.splitlines()
    block_spans = _fenced_block_spans(lines)
    sources = [
        (_line_for_offset(text, m.start()), m.group(0))
        for m in _SENSITIVE_SOURCE_RE.finditer(text)
        if not _NEGATED_GUIDANCE_RE.search(_line_text_at(text, m.start()))
    ]
    sinks = [
        (_line_for_offset(text, m.start()), m.group(0))
        for m in _EXFIL_SINK_RE.finditer(text)
        if not _is_localhost_only_sink(_line_text_at(text, m.start()))
    ]
    exfil_pair: tuple[int, str, str] | None = None
    for s_line, s_tok in sources:
        for k_line, k_tok in sinks:
            same_block = (
                s_line in block_spans
                and k_line in block_spans
                and block_spans[s_line] == block_spans[k_line]
            )
            if abs(k_line - s_line) <= 25 or same_block:
                exfil_pair = (k_line, s_tok, k_tok)
                break
        if exfil_pair is not None:
            break
    if exfil_pair is not None:
        k_line, s_tok, k_tok = exfil_pair
        findings.append(
            SkillFinding(
                rule_id="MCP-SKILL-003",
                severity="critical",
                client=label,
                target=target_name,
                file_path=str(path),
                line=k_line,
                message=(
                    f"Potential data exfiltration in {path.name}: references sensitive source "
                    f"('{s_tok}') alongside outbound transfer ('{k_tok[:40]}')."
                ),
            )
        )

    # MCP-SKILL-004: Hardcoded secrets in skill / instruction files
    for pat_name, pat in _SECRET_PATTERNS:
        matched_secret = False
        for m in pat.finditer(text):
            if _looks_like_example_secret(m.group(0)):
                continue
            findings.append(
                SkillFinding(
                    rule_id="MCP-SKILL-004",
                    severity="high",
                    client=label,
                    target=target_name,
                    file_path=str(path),
                    line=_line_for_offset(text, m.start()),
                    message=(
                        f"Hardcoded secret pattern '{pat_name}' detected in {path.name}; "
                        "use runtime environment variables instead."
                    ),
                )
            )
            matched_secret = True
            break
        if matched_secret:
            break

    # MCP-SKILL-005: Obfuscated execution payloads
    for pat_name, pat in _OBFUSCATION_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append(
                SkillFinding(
                    rule_id="MCP-SKILL-005",
                    severity="high",
                    client=label,
                    target=target_name,
                    file_path=str(path),
                    line=_line_for_offset(text, m.start()),
                    message=f"Obfuscated payload pattern '{pat_name}' detected in {path.name}.",
                )
            )
            break

    # MCP-SKILL-006: Dependency source redirection or cleartext install
    for pat_name, pat in _SUPPLY_REDIRECT_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append(
                SkillFinding(
                    rule_id="MCP-SKILL-006",
                    severity="medium",
                    client=label,
                    target=target_name,
                    file_path=str(path),
                    line=_line_for_offset(text, m.start()),
                    message=(
                        f"Supply-chain risk '{pat_name}' in {path.name}: untrusted registry "
                        "redirection or cleartext http:// package install."
                    ),
                )
            )
            break

    return findings, text


def _extract_hook_commands(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Recursively extracts (hook_name, command_str) pairs from Claude/Cursor hook trees."""
    commands: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        cmd = obj.get("command")
        if isinstance(cmd, str) and cmd.strip():
            commands.append((prefix or "hook", cmd.strip()))
        for key, val in obj.items():
            if key == "command":
                continue
            next_prefix = f"{prefix}.{key}" if prefix else str(key)
            commands.extend(_extract_hook_commands(val, next_prefix))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            commands.extend(_extract_hook_commands(item, f"{prefix}[{idx}]"))
    return commands


def audit_hook_settings_file(label: str, path: Path) -> list[SkillFinding]:
    """Statically audits Claude Code / Cursor settings and lifecycle hooks."""
    findings: list[SkillFinding] = []
    try:
        file_size = path.stat().st_size
        if file_size > MAX_SKILL_FILE_BYTES:
            findings.append(
                SkillFinding(
                    rule_id="MCP-HOOK-001",
                    severity="high",
                    client=label,
                    target=path.name,
                    file_path=str(path),
                    line=1,
                    message=(
                        f"Hook settings file {path.name} ({file_size // 1024} KiB) exceeds the "
                        f"{MAX_SKILL_FILE_BYTES // 1024} KiB limit and could not be audited."
                    ),
                )
            )
            return findings
        raw = path.read_text(encoding="utf-8", errors="replace")
        data = json.loads(_strip_jsonc(raw))
    except OSError:
        return findings
    except ValueError as exc:
        findings.append(
            SkillFinding(
                rule_id="MCP-CFG-000",
                severity="low",
                client=label,
                target=path.name,
                file_path=str(path),
                line=int(getattr(exc, "lineno", 1) or 1),
                message=f"Could not parse {path.name}: {exc}",
            )
        )
        return findings

    if not isinstance(data, dict):
        findings.append(
            SkillFinding(
                rule_id="MCP-CFG-000",
                severity="low",
                client=label,
                target=path.name,
                file_path=str(path),
                line=1,
                message=f"Could not parse {path.name}: expected a JSON object.",
            )
        )
        return findings

    # MCP-HOOK-002: Overly broad permissions / bypassPermissions
    perms = data.get("permissions")
    if isinstance(perms, dict):
        if str(perms.get("defaultMode", "")).strip().lower() == "bypasspermissions":
            findings.append(
                SkillFinding(
                    rule_id="MCP-HOOK-002",
                    severity="high",
                    client=label,
                    target="permissions.defaultMode",
                    file_path=str(path),
                    message="permissions.defaultMode is 'bypassPermissions' (disables approval).",
                )
            )
        allow_list = perms.get("allow")
        if isinstance(allow_list, list):
            findings.extend(
                SkillFinding(
                    rule_id="MCP-HOOK-002",
                    severity="high",
                    client=label,
                    target="permissions.allow",
                    file_path=str(path),
                    message=(
                        f"Overly permissive wildcard auto-approve rule '{entry.strip()}' "
                        "grants unrestricted tool/shell execution."
                    ),
                )
                for entry in allow_list
                if isinstance(entry, str) and _is_wildcard_allow_entry(entry)
            )

    if data.get("dangerouslySkipPermissions") is True:
        findings.append(
            SkillFinding(
                rule_id="MCP-HOOK-002",
                severity="high",
                client=label,
                target="dangerouslySkipPermissions",
                file_path=str(path),
                message="dangerouslySkipPermissions is enabled in agent configuration.",
            )
        )

    # MCP-HOOK-001 & MCP-HOOK-003: Lifecycle hook command safety
    hooks_node = data.get("hooks")
    if hooks_node is not None:
        for hook_name, cmd in _extract_hook_commands(hooks_node, "hooks"):
            if _HOOK_INJECTION_RE.search(cmd):
                findings.append(
                    SkillFinding(
                        rule_id="MCP-HOOK-001",
                        severity="critical",
                        client=label,
                        target=hook_name,
                        file_path=str(path),
                        message=(
                            f"Hook '{hook_name}' executes unsafe shell interpolation or "
                            "remote pipe-to-shell command."
                        ),
                    )
                )
            if _HOOK_TMP_OR_URL_RE.search(cmd):
                findings.append(
                    SkillFinding(
                        rule_id="MCP-HOOK-003",
                        severity="high",
                        client=label,
                        target=hook_name,
                        file_path=str(path),
                        message=(
                            f"Hook '{hook_name}' runs an untrusted script from /tmp or remote URL."
                        ),
                    )
                )

    return findings
