"""Render an SVG badge or Shields.io JSON endpoint from a mcpsheriff JSON report."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from mcpsheriff.models import compute_grade
from mcpsheriff.security.sanitize import strip_terminal_escapes, strip_xml_invalid_chars

DEFAULT_LINK = "https://github.com/normahubcc/mcpsheriff"
GREEN = "#2f855a"
AMBER = "#b7791f"
RED = "#c53030"
GREY = "#555555"

CHAR_WIDTH = 7
PADDING = 10


def _strict_int(value: Any, default: int = 0) -> int:
    return value if type(value) is int and value >= 0 else default


def load_summary(path: str) -> dict[str, Any]:
    """Reads the `summary` object and optional score/grade from `mcpsheriff run --json`."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    summary = payload.get("summary") if isinstance(payload, dict) else None
    if not isinstance(summary, dict):
        raise ValueError(f"{path} has no summary object; pass a file written by `--json`")

    required = ("total", "passed", "failed")
    bad = [key for key in required if type(summary.get(key)) is not int]
    if bad:
        raise ValueError(f"{path} summary is missing strict integer field(s): {', '.join(bad)}")

    total = summary["total"]
    passed = summary["passed"]
    failed = summary["failed"]
    if total < 0 or passed < 0 or failed < 0 or passed > total:
        raise ValueError(
            f"{path} summary counts out of valid bounds (total={total}, passed={passed})"
        )

    skipped = summary.get("skipped", 0) if type(summary.get("skipped")) is int else 0
    errors = summary.get("errors", 0) if type(summary.get("errors")) is int else 0
    if skipped < 0 or errors < 0:
        raise ValueError(
            f"{path} summary counts out of valid bounds (skipped={skipped}, errors={errors})"
        )
    applicable = (
        summary["applicable"]
        if type(summary.get("applicable")) is int and summary["applicable"] >= 0
        else max(0, total - skipped)
    )

    result: dict[str, Any] = {
        "total": total,
        "applicable": applicable,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "errors": errors,
    }
    raw_score = summary.get("score")
    if type(raw_score) is not int and isinstance(payload, dict):
        raw_score = payload.get("score")
    if type(raw_score) is int:
        result["score"] = max(0, min(100, raw_score))
    raw_grade = payload.get("grade") if isinstance(payload, dict) else None
    if isinstance(raw_grade, str) and raw_grade.strip():
        result["grade"] = raw_grade.strip()
    return result


def _applicable_count(summary: Mapping[str, Any]) -> int:
    if type(summary.get("applicable")) is int and int(summary["applicable"]) >= 0:
        return int(summary["applicable"])
    total = _strict_int(summary.get("total", 0))
    skipped = _strict_int(summary.get("skipped", 0))
    return max(0, total - skipped)


def badge_text(summary: Mapping[str, Any], *, style: str = "ratio") -> str:
    applicable = _applicable_count(summary)
    passed = max(0, min(_strict_int(summary.get("passed", 0)), applicable))
    failed = _strict_int(summary.get("failed", 0))
    errors = _strict_int(summary.get("errors", 0))

    if style == "score" and type(summary.get("score")) is int:
        if applicable <= 0:
            return "N/A"
        score_val = max(0, min(100, int(summary["score"])))
        raw_grade = summary.get("grade")
        grade = (
            raw_grade.strip()
            if isinstance(raw_grade, str) and raw_grade.strip()
            else compute_grade(score_val, applicable=applicable, failed=failed, errors=errors)
        )
        return f"{grade} {score_val}/100"

    return f"{passed}/{applicable}"


def badge_color(summary: Mapping[str, Any], *, style: str = "ratio") -> str:
    applicable = _applicable_count(summary)
    if applicable <= 0:
        return GREY
    failed = _strict_int(summary.get("failed", 0))
    errors = _strict_int(summary.get("errors", 0))
    if style == "score" and type(summary.get("score")) is int:
        score_val = max(0, min(100, int(summary["score"])))
        if score_val >= 90 and failed == 0 and errors == 0:
            return GREEN
        if score_val >= 70 and errors == 0:
            return AMBER
        return RED
    if failed > 0 or errors > 0:
        return RED
    return GREEN


def _width(text: str) -> int:
    return len(text) * CHAR_WIDTH + PADDING


def _escape_md_link_label(text: str) -> str:
    cleaned = strip_terminal_escapes(text).replace("\r", " ").replace("\n", " ")
    return cleaned.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")


def _escape_md_url(url: str) -> str:
    cleaned = strip_terminal_escapes(url).replace("\r", "").replace("\n", "")
    return cleaned.replace(" ", "%20").replace(")", "%29").replace("(", "%28")


def render_svg(
    summary: Mapping[str, Any],
    label: str = "MCP conformance",
    *,
    style: str = "ratio",
) -> str:
    clean_label = strip_xml_invalid_chars(strip_terminal_escapes(label))
    value = strip_xml_invalid_chars(badge_text(summary, style=style))
    color = badge_color(summary, style=style)
    icon_slot = 18
    height = 22
    text_y = 15
    label_width = icon_slot + _width(clean_label)
    value_width = _width(value) + 4
    total_width = label_width + value_width
    label_center = icon_slot + _width(clean_label) / 2 - 2
    value_center = label_width + value_width / 2
    description = f"{clean_label}: {value}"
    attribute = escape(description, {'"': "&quot;"})

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="{height}" '
        f'viewBox="0 0 {total_width} {height}" role="img" aria-label="{attribute}">'
        f"<title>{escape(description)}</title>"
        f'<clipPath id="r"><rect width="{total_width}" height="{height}" '
        'rx="4" fill="#fff"/></clipPath>'
        '<g clip-path="url(#r)">'
        f'<rect width="{label_width}" height="{height}" fill="#18181b"/>'
        f'<rect x="{label_width}" width="{value_width}" height="{height}" fill="{color}"/>'
        f'<rect x="{label_width}" width="1" height="{height}" fill="#09090b" fill-opacity=".35"/>'
        "</g>"
        f'<rect x="0.5" y="0.5" width="{total_width - 1}" height="{height - 1}" rx="3.5" '
        'fill="none" stroke="#27272a"/>'
        '<path d="M11 5.2L6.5 7v4c0 2.9 1.9 5.1 4.5 5.9 2.6-.8 4.5-3 4.5-5.9V7L11 5.2z" '
        'fill="none" stroke="#a1a1aa" stroke-width="1.25" stroke-linejoin="round"/>'
        '<path d="M9.3 11l1.2 1.2 2.4-2.5" fill="none" stroke="#e4e4e7" '
        'stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/>'
        '<g fill="#f4f4f5" text-anchor="middle" '
        'font-family="Inter,ui-sans-serif,system-ui,-apple-system,sans-serif" '
        'font-size="11" font-weight="500">'
        f'<text x="{label_center:g}" y="{text_y}">{escape(clean_label)}</text>'
        "</g>"
        '<g fill="#ffffff" text-anchor="middle" '
        'font-family="JetBrains Mono,ui-monospace,SFMono-Regular,Menlo,monospace" '
        'font-size="11" font-weight="600">'
        f'<text x="{value_center:g}" y="{text_y}">{escape(value)}</text>'
        "</g></svg>\n"
    )


def render_shields_json(
    summary: Mapping[str, Any],
    label: str = "MCP conformance",
    *,
    style: str = "ratio",
) -> dict[str, Any]:
    color_hex = badge_color(summary, style=style)
    color_name = (
        "lightgrey"
        if color_hex == GREY
        else "brightgreen"
        if color_hex == GREEN
        else "yellow"
        if color_hex == AMBER
        else "red"
    )
    clean_value = strip_terminal_escapes(badge_text(summary, style=style))
    return {
        "schemaVersion": 1,
        "label": strip_terminal_escapes(label),
        "message": clean_value,
        "color": color_name,
    }


def markdown_snippet(
    svg_path: str,
    *,
    summary: Mapping[str, Any] | None = None,
    label: str = "MCP conformance",
    link: str = DEFAULT_LINK,
    style: str = "ratio",
) -> str:
    alt = _escape_md_link_label(
        f"{label} {badge_text(summary, style=style)}" if summary else label
    )
    return f"[![{alt}]({_escape_md_url(svg_path)})]({_escape_md_url(link)})"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcpsheriff-badge",
        description="Render an SVG badge or Shields.io JSON from a mcpsheriff --json report.",
    )
    parser.add_argument(
        "--report", required=True, help="JSON report produced by mcpsheriff run --json"
    )
    parser.add_argument("--out", default="mcpsheriff-badge.svg", help="Output SVG file path")
    parser.add_argument(
        "--shields-json", default=None, help="Optional Shields.io endpoint JSON output path"
    )
    parser.add_argument("--label", default="MCP conformance", help="Left-side badge label")
    parser.add_argument(
        "--style",
        choices=["ratio", "score"],
        default="ratio",
        help="Badge text format: ratio (passed/applicable) or score (Grade N/100)",
    )
    parser.add_argument(
        "--link", default=DEFAULT_LINK, help="Target URL in printed Markdown snippet"
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        summary = load_summary(args.report)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_svg(summary, label=args.label, style=args.style), encoding="utf-8")

    if args.shields_json:
        shields_path = Path(args.shields_json)
        shields_path.parent.mkdir(parents=True, exist_ok=True)
        shields_path.write_text(
            json.dumps(render_shields_json(summary, label=args.label, style=args.style), indent=2)
            + "\n",
            encoding="utf-8",
        )

    snippet = markdown_snippet(
        out_path.name,
        summary=summary,
        label=args.label,
        link=args.link,
        style=args.style,
    )
    print(f"badge:    {out_path}")
    print(f"markdown: {snippet}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
