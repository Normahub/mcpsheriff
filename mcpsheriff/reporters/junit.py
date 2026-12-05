"""JUnit XML reporter with strict XML 1.0 control-character sanitization."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from mcpsheriff.models import RunReport
from mcpsheriff.security.sanitize import (
    SecretRedactor,
    strip_terminal_escapes,
    strip_xml_invalid_chars,
)


def _xml_safe(text: str, redactor: SecretRedactor) -> str:
    cleaned = strip_terminal_escapes(redactor.redact(text))
    return strip_xml_invalid_chars(cleaned)


def render_junit(report: RunReport, redactor: SecretRedactor) -> str:
    s = report.summary
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": "mcpsheriff",
            "tests": str(s["total"]),
            "failures": str(s["failed"]),
            "errors": str(s["errors"]),
            "skipped": str(s["skipped"]),
            "time": f"{report.duration_ms / 1000:.3f}",
        },
    )

    for res in report.results:
        case = ET.SubElement(
            suite,
            "testcase",
            attrib={
                "classname": f"mcpsheriff.{res.rule_id}",
                "name": _xml_safe(res.name, redactor),
                "time": f"{res.duration_ms / 1000:.3f}",
            },
        )
        safe_msg = _xml_safe(res.message, redactor)
        if res.status == "fail":
            failure = ET.SubElement(
                case,
                "failure",
                attrib={"type": res.severity, "message": safe_msg},
            )
            failure.text = safe_msg
        elif res.status == "error":
            err = ET.SubElement(
                case,
                "error",
                attrib={"type": res.severity, "message": safe_msg},
            )
            err.text = safe_msg
        elif res.status == "skip":
            ET.SubElement(case, "skipped", attrib={"message": safe_msg})

    xml_str = ET.tostring(suite, encoding="unicode", xml_declaration=True)
    return xml_str + "\n"


def write_junit(path: Path, report: RunReport, redactor: SecretRedactor) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_junit(report, redactor), encoding="utf-8")
