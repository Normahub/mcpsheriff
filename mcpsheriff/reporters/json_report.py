"""JSON report serializer with secret redaction."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcpsheriff.models import RunReport
from mcpsheriff.security.sanitize import SecretRedactor, strip_terminal_escapes


def _scrub_obj(value: Any, redactor: SecretRedactor) -> Any:
    if isinstance(value, str):
        return strip_terminal_escapes(redactor.redact(value))
    if isinstance(value, list):
        return [_scrub_obj(v, redactor) for v in value]
    if isinstance(value, dict):
        return {k: _scrub_obj(v, redactor) for k, v in value.items()}
    return value


def write_json(path: Path, report: RunReport, redactor: SecretRedactor) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = _scrub_obj(report.to_dict(), redactor)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
