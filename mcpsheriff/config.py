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


_KNOWN_CONFIG_KEYS = frozenset(
    {
        "profile",
        "fail_on",
        "timeout",
        "latency_budget_ms",
        "protocol_version",
        "ignore",
        "pass_env",
        "active_security",
    }
)


def load_config_file(path: Path | None = None) -> SheriffConfig:
    target = path if path is not None else Path("mcpsheriff.toml")
    if not target.exists():
        if path is not None:
            raise FileNotFoundError(f"Config file not found: {path}")
        return SheriffConfig()

    with target.open("rb") as fh:
        raw: dict[str, Any] = tomllib.load(fh)

    section: dict[str, Any]
    if "mcpsheriff" in raw:
        if not isinstance(raw["mcpsheriff"], dict):
            raise ValueError("Invalid [mcpsheriff] table in config")
        section = raw["mcpsheriff"]
    else:
        section = raw

    unknown = sorted(set(section) - _KNOWN_CONFIG_KEYS)
    if unknown:
        raise ValueError(f"Unknown config key(s) in {target}: {', '.join(unknown)}")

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
        tval = section["timeout"]
        if not isinstance(tval, (int, float)) or isinstance(tval, bool) or tval <= 0:
            raise ValueError(f"Invalid timeout in config (expected positive number): {tval!r}")
        cfg.timeout = float(tval)

    if "latency_budget_ms" in section:
        lval = section["latency_budget_ms"]
        if type(lval) is not int or lval <= 0:
            raise ValueError(
                f"Invalid latency_budget_ms in config (expected positive int): {lval!r}"
            )
        cfg.latency_budget_ms = lval

    if "protocol_version" in section:
        pv = section["protocol_version"]
        if not isinstance(pv, str) or not pv.strip():
            raise ValueError(
                f"Invalid protocol_version in config (expected non-empty string): {pv!r}"
            )
        cfg.protocol_version = pv.strip()

    if "active_security" in section:
        aval = section["active_security"]
        if not isinstance(aval, bool):
            raise ValueError(f"Invalid active_security in config (expected boolean): {aval!r}")
        cfg.active_security = aval

    for key in ("ignore", "pass_env"):
        if key in section:
            val = section[key]
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                raise ValueError(f"Invalid {key} in config (expected array of strings): {val!r}")
            setattr(cfg, key, [x.strip() for x in val if x.strip()])

    return cfg
