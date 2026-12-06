"""JSON report serializer with secret redaction."""

from __future__ import annotations

import json
import sys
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


def write_json(path: Path | str, report: RunReport, redactor: SecretRedactor) -> None:
    payload = _scrub_obj(report.to_dict(), redactor)
    rendered = json.dumps(payload, indent=2) + "\n"
    if str(path) == "-":
        sys.stdout.write(rendered)
        sys.stdout.flush()
        return
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")
