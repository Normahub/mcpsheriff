"""Configuration loader for mcpsheriff.toml."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib  # type: ignore[import-not-found]


@dataclass(slots=True)
class SheriffConfig:
    profile: Literal["strict", "ci", "security"] = "strict"
    fail_on: Literal["critical", "high", "medium", "low"] = "high"
    timeout: float = 30.0
    latency_budget_ms: int = 5000
    protocol_version: str = "2025-11-25"
    ignore: list[str] = field(default_factory=list)
    pass_env: list[str] = field(default_factory=list)
    active_security: bool = False


def load_config_file(path: Path | None = None) -> SheriffConfig:
    target = path if path is not None else Path("mcpsheriff.toml")
    if not target.exists():
        if path is not None:
            raise FileNotFoundError(f"Config file not found: {path}")
        return SheriffConfig()

    with target.open("rb") as fh:
        raw: dict[str, Any] = tomllib.load(fh)

    section: dict[str, Any]
    if "mcpsheriff" in raw and isinstance(raw["mcpsheriff"], dict):
        section = raw["mcpsheriff"]
    else:
        section = raw

    cfg = SheriffConfig()
    profile = section.get("profile")
    if profile in ("strict", "ci", "security"):
        cfg.profile = profile
    elif profile is not None:
        raise ValueError(f"Invalid profile in config: {profile!r}")

    fail_on = section.get("fail_on")
    if fail_on in ("critical", "high", "medium", "low"):
        cfg.fail_on = fail_on
    elif fail_on is not None:
        raise ValueError(f"Invalid fail_on in config: {fail_on!r}")

    if "timeout" in section:
        cfg.timeout = float(section["timeout"])
    if "latency_budget_ms" in section:
        cfg.latency_budget_ms = int(section["latency_budget_ms"])
    if "protocol_version" in section and isinstance(section["protocol_version"], str):
        cfg.protocol_version = section["protocol_version"]
    if "active_security" in section:
        cfg.active_security = bool(section["active_security"])

    for key in ("ignore", "pass_env"):
        val = section.get(key)
        if isinstance(val, list):
            setattr(cfg, key, [str(x) for x in val if str(x).strip()])

    return cfg
