"""Release-consistency, SEO/GEO, catalog, and HTML reporter regression tests."""

from __future__ import annotations

import asyncio
import json
import re
import struct
import sys
from pathlib import Path

import yaml

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib  # type: ignore[import-not-found]

from mcpsheriff import __version__
from mcpsheriff.mcp_server import _all_catalog_specs, _tool_definitions
from mcpsheriff.reporters.html_report import render_scan_html
from mcpsheriff.scanner import run_config_scan

REPO_ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_STALE_TERMS = (
    "scan_workspace",
    "verify_lockfile",
    "list_rules",
    "explain_rule",
    "MCP-AUTH-002",
    "MCP-AUTH-003",
)


def test_release_versions_and_manifests_consistent() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == __version__

    srv = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
    expected_schema = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
    assert srv["$schema"] == expected_schema
    assert srv["version"] == __version__
    assert len(srv["description"]) <= 100
    assert srv.get("icons") and srv["icons"][0]["src"].endswith("docs/assets/logo.png")
    assert any(
        p.get("registryType") == "pypi" and p.get("version") == __version__
        for p in srv["packages"]
    )
    oci_pkgs = [
        p
        for p in srv["packages"]
        if p.get("registryType") == "oci"
        and p.get("identifier") == f"ghcr.io/normahubcc/mcpsheriff:{__version__}"
    ]
    assert oci_pkgs
    oci_pkg = oci_pkgs[0]
    assert oci_pkg.get("runtimeHint") == "docker"
    assert any(arg.get("name") == "--mount" for arg in oci_pkg.get("runtimeArguments", []))
    assert any(
        arg.get("name") == "--workspace" and arg.get("value") == "/workspace"
        for arg in oci_pkg.get("packageArguments", [])
    )

    plugin = json.loads((REPO_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert plugin["version"] == __version__
    assert plugin["mcpServers"]["mcpsheriff"]["args"][0] == f"mcpsheriff@{__version__}"

    marketplace = json.loads(
        (REPO_ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8")
    )
    assert marketplace["plugins"][0]["version"] == __version__

    data = json.loads((REPO_ROOT / "docs" / "data.json").read_text(encoding="utf-8"))
    assert data["mcpsheriff_version"] == __version__

    citation = (REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8")
    assert f"version: {__version__}" in citation

    install_sh = (REPO_ROOT / "docs" / "install.sh").read_text(encoding="utf-8")
    assert f'DEFAULT_VERSION="{__version__}"' in install_sh

    formula = (REPO_ROOT / "packaging" / "homebrew" / "mcpsheriff.rb").read_text(encoding="utf-8")
    assert f'version "{__version__}"' in formula
    assert "PENDING_" not in formula
    desc_match = re.search(r'^\s*desc\s+"([^"]+)"', formula, flags=re.MULTILINE)
    assert desc_match and len(desc_match.group(1)) <= 80

    gitlab_ci = (REPO_ROOT / "examples" / "gitlab-ci" / ".gitlab-ci.yml").read_text(
        encoding="utf-8"
    )
    assert f"ghcr.io/normahubcc/mcpsheriff:{__version__}" in gitlab_ci

    pre_commit = (REPO_ROOT / "examples" / "pre-commit" / ".pre-commit-config.yaml").read_text(
        encoding="utf-8"
    )
    assert f"rev: v{__version__}" in pre_commit

    action_doc = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    assert isinstance(action_doc, dict)
    action_name = str(action_doc.get("name", ""))
    action_desc = str(action_doc.get("description", ""))
    assert 1 <= len(action_name) <= 100
    assert 1 <= len(action_desc) < 125, (
        f"action.yml description too long ({len(action_desc)} >= 125)"
    )
    branding = action_doc.get("branding") or {}
    assert branding.get("icon") and branding.get("color")


def test_docs_and_catalog_invariants() -> None:
    tool_names = [t["name"] for t in _tool_definitions(allow_exec=False)]
    assert len(tool_names) == 4

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    readme_ru = (REPO_ROOT / "README.ru.md").read_text(encoding="utf-8")
    readme_zh = (REPO_ROOT / "README.zh-CN.md").read_text(encoding="utf-8")
    llms_txt = (REPO_ROOT / "docs" / "llms.txt").read_text(encoding="utf-8")

    assert "mcp-name: io.github.normahubcc/mcpsheriff" in readme
    assert "<h1>mcpsheriff</h1>" in readme
    assert "[Русский](https://github.com/normahubcc/mcpsheriff/blob/main/README.ru.md)" in readme
    assert "[Русский](https://github.com/normahubcc/mcpsheriff/blob/main/README.ru.md)" in readme_zh
    assert "https://normahub.cc" not in readme
    assert "https://normahub.cc" not in readme_zh
    assert "https://normahub.cc" in readme_ru
    for target in re.findall(r"\]\(([^)]+)\)", readme) + re.findall(
        r'(?:src|href)="([^"]+)"', readme
    ):
        assert target.startswith(("https://", "#")), (
            f"Repo-relative or non-HTTPS link in README.md: {target}"
        )
    for tool in tool_names:
        assert tool in readme
        assert tool in readme_ru
        assert tool in readme_zh
        assert tool in llms_txt

    for rel in (
        "README.md",
        "README.ru.md",
        "README.zh-CN.md",
        "CHANGELOG.md",
        "ROADMAP.md",
        "docs/index.html",
    ):
        content = (REPO_ROOT / rel).read_text(encoding="utf-8")
        for term in FORBIDDEN_STALE_TERMS:
            assert term not in content, f"Stale identifier {term!r} found in {rel}"

    dockerfile_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert (
        'io.modelcontextprotocol.server.name="io.github.normahubcc/mcpsheriff"'
        in dockerfile_text
    )

    publish_mcp_path = REPO_ROOT / ".github" / "workflows" / "publish-mcp.yml"
    assert publish_mcp_path.is_file()
    publish_mcp_doc = yaml.safe_load(publish_mcp_path.read_text(encoding="utf-8"))
    assert isinstance(publish_mcp_doc, dict)
    assert publish_mcp_doc.get("permissions") == {"contents": "read"}

    catalog = _all_catalog_specs()
    assert len(catalog) == 40
    rules_md = (REPO_ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
    assert "## MCP-CFG-000" in rules_md
    for spec in catalog:
        assert f"## {spec['rule_id']}" in rules_md

    banned_atlas_ids = {"AML.T0043", "AML.T0048", "AML.T0024", "AML.T0040", "AML.T0054"}
    compliance_src = (REPO_ROOT / "mcpsheriff" / "compliance.py").read_text(encoding="utf-8")
    for banned_id in banned_atlas_ids:
        assert banned_id not in compliance_src, (
            f"Banned MITRE ATLAS ID {banned_id} in compliance.py"
        )

    data = json.loads((REPO_ROOT / "docs" / "data.json").read_text(encoding="utf-8"))
    assert len(data["rules"]) == 40
    for rule in data["rules"]:
        assert isinstance(rule.get("compliance"), dict)
        assert not (set(rule.get("mitre_atlas", [])) & banned_atlas_ids)
        assert not (set(rule["compliance"].get("mitre_atlas", [])) & banned_atlas_ids)

    for req_path in (
        "docs/assets/logo.png",
        "docs/assets/benchmark-2026-light.png",
        "docs/assets/og-preview.png",
        "docs/assets/demo.gif",
        "docs/robots.txt",
        "docs/sitemap.xml",
        "docs/llms.txt",
        "docs/state-of-mcp-security-2026/index.html",
        "docs/rules/index.html",
        "docs/reports/state-of-mcp-security-2026.pdf",
        "CITATION.cff",
    ):
        p = REPO_ROOT / req_path
        assert p.is_file() and p.stat().st_size > 100, f"Missing SEO/release asset: {req_path}"

    # Verify all external GitHub Actions in workflows & action.yml are SHA-pinned
    sha_re = re.compile(r"^[A-Za-z0-9_.\-/]+@[0-9a-f]{40}$")
    wf_dir = REPO_ROOT / ".github" / "workflows"
    wf_files = [*sorted(wf_dir.glob("*.yml")), REPO_ROOT / "action.yml"]
    for wf in wf_files:
        doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
        assert isinstance(doc, dict)
        for line in wf.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith(("- uses:", "uses:")):
                ref = stripped.split("uses:", 1)[1].split("#", 1)[0].strip()
                if ref == "./":
                    continue
                assert sha_re.match(ref), f"Unpinned action reference {ref!r} in {wf.name}"

    gitattrs = (REPO_ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "docs/** linguist-documentation" in gitattrs
    assert "README.*.md linguist-documentation" in gitattrs
    assert "benchmarks/** linguist-documentation" in gitattrs

    og_bytes = (REPO_ROOT / "docs" / "assets" / "og-preview.png").read_bytes()
    assert og_bytes[:8] == b"\x89PNG\r\n\x1a\n"
    og_w, og_h = struct.unpack(">II", og_bytes[16:24])
    assert (og_w, og_h) == (1280, 640)

    readme_top45 = "\n".join(readme.splitlines()[:45])
    assert "uvx mcpsheriff scan --compliance owasp-mcp" in readme_top45
    assert "demo.gif" in readme_top45
    assert "## Limitations & Non-Goals" in readme
    assert "## Ограничения и Non-Goals" in readme_ru
    assert "## 局限性与非目标" in readme_zh
    assert "pypi.tuna.tsinghua.edu.cn" in readme_zh


def test_html_report_fixes_and_neutral_targets(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty_ws"
    empty_dir.mkdir()
    empty_rep = asyncio.run(
        run_config_scan([], cwd=empty_dir, include_global=False, include_skills=False)
    )
    empty_html = render_scan_html(empty_rep)
    assert "VERDICT: NO TARGETS" in empty_html
    assert 'class="badge-neutral">VERDICT: NO TARGETS<' in empty_html
    assert 'class="badge-fail">VERDICT: NO TARGETS<' not in empty_html
    assert "https://normahub.cc" not in empty_html
    assert "https://github.com/normahubcc" in empty_html
    assert 'html[data-theme="light"] .badge-pass' in empty_html

    vuln_rep = asyncio.run(
        run_config_scan(
            [str(REPO_ROOT / "examples" / "vulnerable-mcp-demo")],
            include_global=False,
            include_skills=True,
        )
    )
    vuln_html = render_scan_html(vuln_rep)
    assert "https://github.com/normahubcc/mcpsheriff/blob/main/docs/rules.md#" in vuln_html
    assert "VERDICT: FAIL" in vuln_html
    assert "https://normahub.cc" not in vuln_html
