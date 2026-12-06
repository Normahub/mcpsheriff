"""Custom YAML/JSON/TOML policy engine and fingerprint-based baseline suppression."""

from __future__ import annotations

import datetime as dt
import fnmatch
import hashlib
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from mcpsheriff.models import RuleSpec, Severity, rule_help_uri

PolicyTarget = Literal[
    "server_url",
    "server_command",
    "server_env",
    "tool_name",
    "tool_description",
    "skill_content",
]
PolicyAction = Literal["deny", "require"]

POLICY_RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        name="policy.custom",
        rule_id="MCP-POLICY-001",
        category="policy",
        default_severity="high",
        title="Custom organizational policy rule violation (--rules policy.yaml)",
        help_uri=rule_help_uri("MCP-POLICY-001"),
    ),
)

_VALID_SEVERITIES: frozenset[str] = frozenset({"critical", "high", "medium", "low", "info"})
_VALID_TARGETS: frozenset[str] = frozenset(
    {
        "server_url",
        "server_command",
        "server_env",
        "tool_name",
        "tool_description",
        "skill_content",
    }
)


@dataclass(frozen=True, slots=True)
class PolicyRule:
    id: str
    title: str
    severity: Severity
    target: PolicyTarget
    pattern: re.Pattern[str]
    action: PolicyAction = "deny"
    message: str = ""


@dataclass(slots=True)
class CustomPolicy:
    source_path: str
    rules: list[PolicyRule] = field(default_factory=list)
    deny_servers: list[str] = field(default_factory=list)
    deny_tools: list[str] = field(default_factory=list)
    allow_hosts: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class PolicyViolation:
    rule_id: str
    policy_rule_id: str
    severity: Severity
    target: str
    location: str
    message: str


_VALID_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {"version", "deny_servers", "deny_tools", "allow_hosts", "rules"}
)


def _parse_policy_document(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".json":
        parsed = json.loads(raw)
    elif suffix == ".toml":
        parsed = tomllib.loads(raw)
    else:
        parsed = yaml.safe_load(raw)
    if not isinstance(parsed, dict):
        raise ValueError(f"Policy file '{path}' must decode to a mapping/object.")
    return parsed


def load_policy(path: Path) -> CustomPolicy:
    """Loads and validates a YAML, JSON, or TOML custom security policy."""
    if not path.is_file():
        raise FileNotFoundError(f"Policy file not found: {path}")
    data = _parse_policy_document(path)
    unknown = sorted(str(k) for k in data if str(k) not in _VALID_TOP_LEVEL_KEYS)
    if unknown:
        raise ValueError(
            f"Unknown top-level key(s) in policy '{path}': {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(_VALID_TOP_LEVEL_KEYS))})."
        )
    policy = CustomPolicy(source_path=str(path))

    for key, attr in (
        ("deny_servers", "deny_servers"),
        ("deny_tools", "deny_tools"),
        ("allow_hosts", "allow_hosts"),
    ):
        val = data.get(key)
        if val is not None:
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                raise ValueError(f"Policy field '{key}' must be a list of strings.")
            setattr(policy, attr, [x.strip() for x in val if x.strip()])

    raw_rules = data.get("rules", [])
    if not isinstance(raw_rules, list):
        raise ValueError("Policy field 'rules' must be a list of rule objects.")

    for idx, item in enumerate(raw_rules):
        if not isinstance(item, dict):
            raise ValueError(f"Policy rule #{idx + 1} must be an object.")
        rid = str(item.get("id") or f"POLICY-{idx + 1:03d}").strip()
        title = str(item.get("title") or rid).strip()
        sev_raw = str(item.get("severity", "high")).strip().lower()
        if sev_raw not in _VALID_SEVERITIES:
            raise ValueError(f"Policy rule '{rid}' has invalid severity '{sev_raw}'.")
        target_raw = str(item.get("target", "")).strip()
        if target_raw not in _VALID_TARGETS:
            raise ValueError(
                f"Policy rule '{rid}' has invalid target '{target_raw}' "
                f"(allowed: {', '.join(sorted(_VALID_TARGETS))})."
            )
        action_raw = str(item.get("action", "deny")).strip().lower()
        if action_raw not in ("deny", "require"):
            raise ValueError(f"Policy rule '{rid}' has invalid action '{action_raw}'.")
        pat_str = str(item.get("pattern", "")).strip()
        if not pat_str:
            raise ValueError(f"Policy rule '{rid}' requires a non-empty regex 'pattern'.")
        try:
            compiled = re.compile(pat_str, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Policy rule '{rid}' has invalid regex '{pat_str}': {exc}") from exc

        sev: Severity = sev_raw  # type: ignore[assignment]
        target_typed: PolicyTarget = target_raw  # type: ignore[assignment]
        action_typed: PolicyAction = action_raw  # type: ignore[assignment]
        policy.rules.append(
            PolicyRule(
                id=rid,
                title=title,
                severity=sev,
                target=target_typed,
                pattern=compiled,
                action=action_typed,
                message=str(item.get("message", "")).strip(),
            )
        )

    return policy


def evaluate_policy_on_server(
    policy: CustomPolicy,
    *,
    name: str,
    transport: str,
    url: str,
    command: Sequence[str],
    env_keys: Sequence[str],
    config_path: str,
) -> list[PolicyViolation]:
    """Evaluates custom policy rules against a discovered MCP server entry."""
    violations: list[PolicyViolation] = [
        PolicyViolation(
            rule_id="MCP-POLICY-001",
            policy_rule_id="deny_servers",
            severity="high",
            target=name,
            location=config_path,
            message=f"Server '{name}' matches policy deny_servers pattern '{pat}'.",
        )
        for pat in policy.deny_servers
        if fnmatch.fnmatch(name.lower(), pat.lower())
    ]

    if transport == "http" and url and policy.allow_hosts:
        from urllib.parse import urlsplit

        host = (urlsplit(url).hostname or "").lower()
        if host and not any(fnmatch.fnmatch(host, h.lower()) for h in policy.allow_hosts):
            violations.append(
                PolicyViolation(
                    rule_id="MCP-POLICY-001",
                    policy_rule_id="allow_hosts",
                    severity="high",
                    target=name,
                    location=config_path,
                    message=(
                        f"Remote MCP host '{host}' is not in policy allow_hosts "
                        f"({', '.join(policy.allow_hosts)})."
                    ),
                )
            )

    cmd_str = " ".join(command)
    env_str = " ".join(env_keys)

    for rule in policy.rules:
        haystack: str | None = None
        if rule.target == "server_url" and transport == "http":
            haystack = url
        elif rule.target == "server_command" and transport == "stdio":
            haystack = cmd_str
        elif rule.target == "server_env":
            haystack = env_str
        if haystack is None:
            continue

        matched = bool(rule.pattern.search(haystack))
        violated = matched if rule.action == "deny" else (not matched)
        if violated:
            msg = rule.message or f"Policy rule {rule.id} ({rule.title}) violated by '{name}'."
            violations.append(
                PolicyViolation(
                    rule_id="MCP-POLICY-001",
                    policy_rule_id=rule.id,
                    severity=rule.severity,
                    target=name,
                    location=config_path,
                    message=f"[{rule.id}] {msg}",
                )
            )

    return violations


def evaluate_policy_on_skill(
    policy: CustomPolicy,
    *,
    target: str,
    file_path: str,
    content: str,
) -> list[PolicyViolation]:
    """Evaluates custom policy rules targeting skill_content."""
    violations: list[PolicyViolation] = []
    for rule in policy.rules:
        if rule.target != "skill_content":
            continue
        matched = bool(rule.pattern.search(content))
        violated = matched if rule.action == "deny" else (not matched)
        if violated:
            msg = rule.message or f"Policy rule {rule.id} ({rule.title}) violated in '{target}'."
            violations.append(
                PolicyViolation(
                    rule_id="MCP-POLICY-001",
                    policy_rule_id=rule.id,
                    severity=rule.severity,
                    target=target,
                    location=file_path,
                    message=f"[{rule.id}] {msg}",
                )
            )
    return violations


def evaluate_policy_on_tools(
    policy: CustomPolicy,
    tools: Sequence[dict[str, Any]],
) -> list[PolicyViolation]:
    """Evaluates custom policy deny_tools and tool_name/tool_description rules."""
    violations: list[PolicyViolation] = []
    for tool in tools:
        tname = str(tool.get("name", ""))
        tdesc = str(tool.get("description", ""))
        violations.extend(
            PolicyViolation(
                rule_id="MCP-POLICY-001",
                policy_rule_id="deny_tools",
                severity="high",
                target=tname,
                location="tools/list",
                message=f"Tool '{tname}' matches policy deny_tools pattern '{pat}'.",
            )
            for pat in policy.deny_tools
            if fnmatch.fnmatch(tname.lower(), pat.lower())
        )
        for rule in policy.rules:
            if rule.target == "tool_name":
                haystack = tname
            elif rule.target == "tool_description":
                haystack = tdesc
            else:
                continue
            matched = bool(rule.pattern.search(haystack))
            violated = matched if rule.action == "deny" else (not matched)
            if violated:
                msg = rule.message or f"Policy rule {rule.id} ({rule.title}) violated by '{tname}'."
                violations.append(
                    PolicyViolation(
                        rule_id="MCP-POLICY-001",
                        policy_rule_id=rule.id,
                        severity=rule.severity,
                        target=tname,
                        location="tools/list",
                        message=f"[{rule.id}] {msg}",
                    )
                )
    return violations


# --- Baseline Suppression ---


@dataclass(frozen=True, slots=True)
class BaselineEntry:
    fingerprint: str
    rule_id: str
    target: str
    reason: str = "accepted baseline finding"
    expires: str = ""  # Optional YYYY-MM-DD expiry date

    def is_expired(self, today: dt.date | None = None) -> bool:
        if not self.expires:
            return False
        ref = today or dt.date.today()
        try:
            exp_date = dt.date.fromisoformat(self.expires)
        except ValueError:
            return True
        return exp_date < ref

    def to_dict(self) -> dict[str, str]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "target": self.target,
            "reason": self.reason,
            "expires": self.expires,
        }


def finding_fingerprint(rule_id: str, target: str, message: str) -> str:
    """Computes a stable 16-hex-char fingerprint for baseline suppression."""
    norm_msg = re.sub(r"\s+", " ", message.strip().lower())
    raw = f"{rule_id.strip().upper()}|{target.strip().lower()}|{norm_msg}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def load_baseline(path: Path) -> dict[str, BaselineEntry]:
    """Loads a JSON baseline suppression file keyed by fingerprint."""
    if not path.is_file():
        raise FileNotFoundError(f"Baseline file not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "fingerprints" not in data:
        raise ValueError(
            f"Invalid baseline format in '{path}': expected JSON object with 'fingerprints' list."
        )
    raw_entries = data["fingerprints"]
    if not isinstance(raw_entries, list):
        raise ValueError(f"Invalid baseline format in '{path}': 'fingerprints' must be a list.")
    entries: dict[str, BaselineEntry] = {}
    for idx, item in enumerate(raw_entries):
        if not isinstance(item, dict):
            raise ValueError(
                f"Invalid baseline entry #{idx + 1} in '{path}': expected JSON object."
            )
        fp = str(item.get("fingerprint", "")).strip()
        if not fp:
            raise ValueError(f"Baseline entry #{idx + 1} in '{path}' missing 'fingerprint'.")
        exp = str(item.get("expires", "")).strip()
        if exp:
            try:
                dt.date.fromisoformat(exp)
            except ValueError as exc:
                raise ValueError(
                    f"Baseline entry '{fp}' in '{path}' has invalid ISO expires date {exp!r}."
                ) from exc
        entries[fp] = BaselineEntry(
            fingerprint=fp,
            rule_id=str(item.get("rule_id", "")),
            target=str(item.get("target", "")),
            reason=str(item.get("reason", "accepted baseline finding")),
            expires=exp,
        )
    return entries


def write_baseline(path: Path, entries: Sequence[BaselineEntry]) -> None:
    """Writes a deterministic JSON baseline file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    unique = {e.fingerprint: e for e in entries}
    ordered = [unique[k].to_dict() for k in sorted(unique)]
    payload = {
        "schema_version": 1,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "fingerprints": ordered,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
