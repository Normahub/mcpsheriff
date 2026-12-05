import json
import xml.etree.ElementTree as ET

import pytest

from mcpsheriff.badge import (
    DEFAULT_LINK,
    GREY,
    badge_color,
    badge_text,
    load_summary,
    main,
    markdown_snippet,
    render_shields_json,
    render_svg,
)


def write_report(tmp_path, **summary):
    payload = {
        "summary": {"total": 9, "passed": 9, "failed": 0, "skipped": 0, "errors": 0},
        "results": [],
    }
    payload["summary"].update(summary)
    path = tmp_path / "report.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_clean_and_failed_and_zero_badges(tmp_path):
    summary = load_summary(str(write_report(tmp_path)))
    svg = render_svg(summary)
    assert badge_text(summary) == "9/9"
    assert "#2f855a" in svg
    ET.fromstring(svg)

    fail_sum = load_summary(str(write_report(tmp_path, passed=8, failed=1)))
    assert "#c53030" in render_svg(fail_sum)

    # 0/0 MUST NOT falsely show green.
    zero_sum = load_summary(str(write_report(tmp_path, total=0, passed=0, failed=0)))
    assert badge_color(zero_sum) == GREY
    assert DEFAULT_LINK == "https://github.com/normahubcc/mcpsheriff"


def test_markdown_snippet_escaping_and_shields_json(tmp_path):
    snippet = markdown_snippet(
        "badge.svg",
        summary={"total": 9, "passed": 9, "failed": 0},
        label="[Evil](https://x)",
    )
    assert "\\[Evil\\]" in snippet

    shields = render_shields_json({"total": 9, "passed": 9, "failed": 0})
    assert shields["color"] == "brightgreen"
    assert shields["message"] == "9/9"

    report = write_report(tmp_path)
    svg_out = tmp_path / "b.svg"
    shields_out = tmp_path / "s.json"
    assert (
        main(
            [
                "--report",
                str(report),
                "--out",
                str(svg_out),
                "--shields-json",
                str(shields_out),
            ]
        )
        == 0
    )
    assert json.loads(shields_out.read_text(encoding="utf-8"))["schemaVersion"] == 1


def test_load_summary_rejects_booleans_and_strings(tmp_path):
    path = tmp_path / "bool.json"
    path.write_text('{"summary": {"total": 9, "passed": true, "failed": 0}}', encoding="utf-8")
    with pytest.raises(ValueError):
        load_summary(str(path))

    str_path = tmp_path / "str.json"
    str_path.write_text('{"summary": {"total": 9, "passed": "9", "failed": 0}}', encoding="utf-8")
    with pytest.raises(ValueError):
        load_summary(str(str_path))


def test_matte_flat_shield_svg_has_no_gradient():
    svg = render_svg({"total": 20, "passed": 20, "failed": 0, "skipped": 0, "errors": 0})
    assert "linearGradient" not in svg
    assert "<path" in svg
    assert "#18181b" in svg
    assert 'viewBox="' in svg
    ET.fromstring(svg)
