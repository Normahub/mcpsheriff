"""Secret redaction, terminal/XML sanitization, Markdown escaping, and env filtering."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Sequence

# ANSI CSI, OSC (ST or BEL terminated), and single-char Fe sequences.
_TERMINAL_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
)
_CONTROL_OTHER_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

# XML 1.0 prohibits C0 except \t, \n, \r, plus surrogates and U+FFFE/U+FFFF.
_XML_INVALID_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff\ufffe\uffff]")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("normahub_api_key", re.compile(r"nr_hub_[A-Za-z0-9_-]{8,}")),
    ("openai_or_prefixed_key", re.compile(r"\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{16,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{16,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
    (
        "bearer_header",
        re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/-]{8,}=*", re.IGNORECASE),
    ),
)

SAFE_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TMPDIR",
        "TEMP",
        "TMP",
        "TERM",
        "NO_COLOR",
        "NODE_PATH",
        "VIRTUAL_ENV",
        "PYTHONPATH",
        "UV_CACHE_DIR",
        "NPM_CONFIG_CACHE",
        "SYSTEMROOT",
        "SystemRoot",
        "COMSPEC",
        "ComSpec",
        "PATHEXT",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
    }
)


def strip_terminal_escapes(text: str) -> str:
    cleaned = _TERMINAL_ESCAPE_RE.sub("", text)
    return _CONTROL_OTHER_RE.sub("", cleaned)


def strip_xml_invalid_chars(text: str) -> str:
    return _XML_INVALID_RE.sub("", text)


def escape_markdown(text: str) -> str:
    sanitized = strip_terminal_escapes(text)
    sanitized = sanitized.replace("\r\n", " ").replace("\n", " ")
    for ch in ("\\", "`", "[", "]", "|", "<", ">"):
        sanitized = sanitized.replace(ch, f"\\{ch}")
    return sanitized


def markdown_code_span(text: str) -> str:
    """Renders text inside a Markdown inline code span without breakout via backticks."""
    cleaned = strip_terminal_escapes(text).replace("\r\n", " ").replace("\n", " ").replace("|", "/")
    runs = re.findall(r"`+", cleaned)
    fence = "`" * (max((len(r) for r in runs), default=0) + 1)
    needs_pad = cleaned.startswith("`") or cleaned.endswith("`")
    inner = f" {cleaned} " if needs_pad else cleaned
    return f"{fence}{inner}{fence}"


def _extract_token_candidates(explicit_secrets: Iterable[object]) -> tuple[str, ...]:
    tokens: set[str] = set()
    for raw in explicit_secrets:
        if not isinstance(raw, str):
            continue
        cleaned = raw.strip()
        if len(cleaned) >= 6:
            tokens.add(cleaned)
        # Extract bare credential portion after Bearer / Basic prefixes too.
        match = re.match(r"^(?:Bearer|Basic|Token)\s+(.+)$", cleaned, re.IGNORECASE)
        if match:
            inner = match.group(1).strip()
            if len(inner) >= 8:
                tokens.add(inner)
    return tuple(sorted(tokens, key=len, reverse=True))


class SecretRedactor:
    """Masks user-supplied credentials and known secret formats in all outputs."""

    def __init__(self, explicit_secrets: Iterable[str] = ()) -> None:
        self._explicit: tuple[str, ...] = _extract_token_candidates(explicit_secrets)

    def redact(self, text: str) -> str:
        result = text
        for secret in self._explicit:
            if secret in result:
                result = result.replace(secret, "[REDACTED]")
        for name, pattern in _SECRET_PATTERNS:
            if name == "bearer_header":
                result = pattern.sub(r"\1[REDACTED]", result)
            else:
                result = pattern.sub("[REDACTED]", result)
        return result

    def safe_terminal_text(self, text: str) -> str:
        return strip_terminal_escapes(self.redact(text))

    def detect_secret_leaks(self, text: str) -> list[str]:
        findings: list[str] = []
        for secret in self._explicit:
            if len(secret) >= 8 and secret in text:
                findings.append("explicit_secret")
                break
        for name, pattern in _SECRET_PATTERNS:
            if name == "bearer_header":
                continue
            if pattern.search(text):
                findings.append(name)
        return findings


def build_sanitized_env(
    pass_env: Sequence[str] = (),
    *,
    inherit_env: bool = False,
) -> dict[str, str]:
    """Constructs a least-privilege subprocess environment."""
    source = os.environ
    if inherit_env:
        return dict(source)

    allowed = set(SAFE_ENV_KEYS) | {name.strip() for name in pass_env if name.strip()}
    return {k: v for k, v in source.items() if k in allowed}
