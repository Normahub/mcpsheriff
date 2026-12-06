"""JSON report serializer with secret redaction."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from mcpsheriff.models import RunReport
from mcpsheriff.security.sanitize import SecretRedactor


def _scrub_obj(value: Any, redactor: SecretRedactor) -> Any:
    return redactor.scrub_obj(value)


def write_json(path: Path | str, report: RunReport, redactor: SecretRedactor) -> None:
    payload = redactor.scrub_obj(report.to_dict())
    rendered = json.dumps(payload, indent=2) + "\n"
    if str(path) == "-":
        sys.stdout.write(rendered)
        sys.stdout.flush()
        return
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")
