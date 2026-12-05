"""Render an SVG badge or Shields.io JSON endpoint from a mcpsheriff JSON report."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from mcpsheriff.security.sanitize import strip_terminal_escapes, strip_xml_invalid_chars

DEFAULT_LINK = "https://github.com/normahubcc/mcpsheriff"
GREEN = "#2f855a"
RED = "#c53030"
GREY = "#555555"

CHAR_WIDTH = 7
PADDING = 10


def load_summary(path: str) -> dict[str, int]:
    """Reads the `summary` object written by `mcpsheriff run --json`."""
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

    result = {
        "total": total,
        "passed": passed,
        "failed": failed,
        "skipped": summary.get("skipped", 0) if type(summary.get("skipped")) is int else 0,
        "errors": summary.get("errors", 0) if type(summary.get("errors")) is int else 0,
    }
    return result


def badge_text(summary: dict[str, int]) -> str:
    total = max(0, summary.get("total", 0))
    passed = max(0, min(summary.get("passed", 0), total))
    return f"{passed}/{total}"


def badge_color(summary: dict[str, int]) -> str:
    if summary.get("total", 0) <= 0:
        return GREY
    if summary.get("failed", 0) > 0 or summary.get("errors", 0) > 0:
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


def render_svg(summary: dict[str, int], label: str = "MCP conformance") -> str:
    clean_label = strip_xml_invalid_chars(strip_terminal_escapes(label))
    value = strip_xml_invalid_chars(badge_text(summary))
    color = badge_color(summary)
    label_width = _width(clean_label)
    value_width = _width(value)
    total_width = label_width + value_width
    label_center = label_width / 2
    value_center = label_width + value_width / 2
    description = f"{clean_label}: {value}"
    attribute = escape(description, {'"': "&quot;"})

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="20" '
        f'role="img" aria-label="{attribute}">'
        f"<title>{escape(description)}</title>"
        '<linearGradient id="s" x2="0" y2="100%">'
        '<stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        '<stop offset="1" stop-opacity=".1"/>'
        "</linearGradient>"
        f'<clipPath id="r"><rect width="{total_width}" height="20" rx="3" fill="#fff"/></clipPath>'
        f'<g clip-path="url(#r)"><rect width="{label_width}" height="20" fill="{GREY}"/>'
        f'<rect x="{label_width}" width="{value_width}" height="20" fill="{color}"/>'
        f'<rect width="{total_width}" height="20" fill="url(#s)"/></g>'
        '<g fill="#fff" text-anchor="middle" '
        'font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{label_center:g}" y="15">{escape(clean_label)}</text>'
        f'<text x="{value_center:g}" y="15">{escape(value)}</text>'
        "</g></svg>\n"
    )


def render_shields_json(summary: dict[str, int], label: str = "MCP conformance") -> dict[str, Any]:
    color_hex = badge_color(summary)
    color_name = (
        "lightgrey" if color_hex == GREY else "brightgreen" if color_hex == GREEN else "red"
    )
    return {
        "schemaVersion": 1,
        "label": strip_terminal_escapes(label),
        "message": badge_text(summary),
        "color": color_name,
    }


def markdown_snippet(
    svg_path: str,
    *,
    summary: dict[str, int] | None = None,
    label: str = "MCP conformance",
    link: str = DEFAULT_LINK,
) -> str:
    alt = _escape_md_link_label(f"{label} {badge_text(summary)}" if summary else label)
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
    out_path.write_text(render_svg(summary, label=args.label), encoding="utf-8")

    if args.shields_json:
        shields_path = Path(args.shields_json)
        shields_path.parent.mkdir(parents=True, exist_ok=True)
        shields_path.write_text(
            json.dumps(render_shields_json(summary, label=args.label), indent=2) + "\n",
            encoding="utf-8",
        )

    snippet = markdown_snippet(out_path.name, summary=summary, label=args.label, link=args.link)
    print(f"badge:    {out_path}")
    print(f"markdown: {snippet}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
