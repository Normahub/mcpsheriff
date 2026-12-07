#!/usr/bin/env python3
"""Paginate Official MCP Registry + curated top vendors with deterministic A-Z stratification."""

from __future__ import annotations

import argparse
import ipaddress
import json
import random
import re
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

OUT_DIR = Path(__file__).resolve().parent
DEFAULT_MANIFEST = OUT_DIR / "targets_manifest.json"
DEFAULT_CACHE = Path.home() / ".cache" / "mcpsheriff" / "registry-cache.json"
REGISTRY_BASE = "https://registry.modelcontextprotocol.io/v0/servers"
USER_AGENT = "mcpsheriff-audit/2.0.5 (+https://normahub.github.io/mcpsheriff/)"

CURATED_TARGETS: tuple[dict[str, Any], ...] = (
    # --- Reference & flagship stdio (npm) ---
    {
        "slug": "server-everything",
        "ecosystem": "npm",
        "target": "@modelcontextprotocol/server-everything",
        "repo_url": "https://github.com/modelcontextprotocol/servers",
    },
    {
        "slug": "server-memory",
        "ecosystem": "npm",
        "target": "@modelcontextprotocol/server-memory",
        "repo_url": "https://github.com/modelcontextprotocol/servers",
    },
    {
        "slug": "server-sequential-thinking",
        "ecosystem": "npm",
        "target": "@modelcontextprotocol/server-sequential-thinking",
        "repo_url": "https://github.com/modelcontextprotocol/servers",
    },
    {
        "slug": "server-filesystem",
        "ecosystem": "npm",
        "target": "@modelcontextprotocol/server-filesystem",
        "args": ["{sandbox_files}"],
        "repo_url": "https://github.com/modelcontextprotocol/servers",
    },
    {
        "slug": "server-puppeteer",
        "ecosystem": "npm",
        "target": "@modelcontextprotocol/server-puppeteer",
    },
    {
        "slug": "server-pdf",
        "ecosystem": "npm",
        "target": "@modelcontextprotocol/server-pdf",
        "args": ["--stdio"],
    },
    {
        "slug": "context7-mcp-stdio",
        "ecosystem": "npm",
        "target": "@upstash/context7-mcp",
        "repo_url": "https://github.com/upstash/context7",
    },
    {
        "slug": "playwright-mcp",
        "ecosystem": "npm",
        "target": "@playwright/mcp",
        "args": ["--headless"],
        "repo_url": "https://github.com/microsoft/playwright-mcp",
    },
    {
        "slug": "chrome-devtools-mcp",
        "ecosystem": "npm",
        "target": "chrome-devtools-mcp",
        "repo_url": "https://github.com/ChromeDevTools/chrome-devtools-mcp",
    },
    {
        "slug": "normahub-mcp-server",
        "ecosystem": "npm",
        "target": "@normahub/mcp-server",
        "note": "Reference server (Norma, offline snapshot mode)",
        "extra_env": [["NORMAHUB_OFFLINE", "1"]],
        "repo_url": "https://github.com/Normahub/mcp-server-normahub",
    },
    {"slug": "duckduckgo-mcp-npm", "ecosystem": "npm", "target": "duckduckgo-mcp-server"},
    {"slug": "mcp-server-commands", "ecosystem": "npm", "target": "mcp-server-commands"},
    {
        "slug": "executeautomation-playwright",
        "ecosystem": "npm",
        "target": "@executeautomation/playwright-mcp-server",
    },
    {"slug": "sequential-thinking-alt", "ecosystem": "npm", "target": "sequential-thinking-mcp"},
    {
        "slug": "mcp-knowledge-graph",
        "ecosystem": "npm",
        "target": "mcp-knowledge-graph",
        "args": ["--memory-path", "{kg_file}"],
    },
    {"slug": "excel-mcp-npm", "ecosystem": "npm", "target": "excel-mcp-server"},
    {"slug": "mcp-mermaid", "ecosystem": "npm", "target": "mcp-mermaid"},
    {"slug": "pretrip-mcp", "ecosystem": "npm", "target": "pretrip-mcp"},
    {"slug": "hisma-puppeteer", "ecosystem": "npm", "target": "@hisma/server-puppeteer"},
    {"slug": "puppeteer-mcp-alt", "ecosystem": "npm", "target": "puppeteer-mcp-server"},
    {"slug": "ifconfig-mcp", "ecosystem": "npm", "target": "ifconfig-mcp"},
    {"slug": "jsonresume-mcp-org", "ecosystem": "npm", "target": "@jsonresume/mcp"},
    {
        "slug": "bounded-fs-mcp",
        "ecosystem": "npm",
        "target": "bounded-filesystem-mcp",
        "args": ["{sandbox_files}"],
    },
    {"slug": "weather-mcp", "ecosystem": "npm", "target": "@mcp-monorepo/weather"},
    {"slug": "ui5-mcp-server", "ecosystem": "npm", "target": "@ui5/mcp-server"},
    {"slug": "fiori-mcp-server", "ecosystem": "npm", "target": "@sap-ux/fiori-mcp-server"},
    {
        "slug": "filesystem-mcp-alt",
        "ecosystem": "npm",
        "target": "filesystem-mcp",
        "args": ["{sandbox_files}"],
    },
    {"slug": "fetch-mcp-node", "ecosystem": "npm", "target": "fetch-mcp"},
    {"slug": "mcp-fetch-node", "ecosystem": "npm", "target": "mcp-fetch-node"},
    {"slug": "mcp-shell-node", "ecosystem": "npm", "target": "mcp-shell"},
    {
        "slug": "mcp-obsidian",
        "ecosystem": "npm",
        "target": "mcp-obsidian",
        "args": ["{sandbox_files}"],
    },
    {"slug": "desktop-commander", "ecosystem": "npm", "target": "@wonderwhy-er/desktop-commander"},
    {"slug": "iflow-mcp-starter", "ecosystem": "npm", "target": "@iflow-mcp/mcp-starter"},
    {"slug": "thunder-element-ui", "ecosystem": "npm", "target": "@thunder_ai/mcp-element-ui"},
    {"slug": "szjc-mcp-server", "ecosystem": "npm", "target": "@szjc/szjc-mcp-server"},
    {"slug": "mcp-starter", "ecosystem": "npm", "target": "mcp-starter"},
    {"slug": "terry-mcp", "ecosystem": "npm", "target": "terry-mcp"},
    {"slug": "tea-color-mcp", "ecosystem": "npm", "target": "tea-color-to-vars-mcp-server"},
    {"slug": "learn-mcp", "ecosystem": "npm", "target": "learn-mcp"},
    {"slug": "hyper-mcp-shell", "ecosystem": "npm", "target": "hyper-mcp-shell"},
    {
        "slug": "prisma-mcp",
        "ecosystem": "npm",
        "target": "prisma",
        "args": ["mcp"],
        "repo_url": "https://github.com/prisma/prisma",
    },
    # --- Curated PyPI stdio ---
    {
        "slug": "mcp-server-fetch",
        "ecosystem": "pypi",
        "target": "mcp-server-fetch",
        "repo_url": "https://github.com/modelcontextprotocol/servers",
    },
    {
        "slug": "mcp-server-time",
        "ecosystem": "pypi",
        "target": "mcp-server-time",
        "repo_url": "https://github.com/modelcontextprotocol/servers",
    },
    {
        "slug": "mcp-server-git",
        "ecosystem": "pypi",
        "target": "mcp-server-git",
        "args": ["--repository", "{git_repo}"],
        "repo_url": "https://github.com/modelcontextprotocol/servers",
    },
    {
        "slug": "markitdown-mcp",
        "ecosystem": "pypi",
        "target": "markitdown-mcp",
        "repo_url": "https://github.com/microsoft/markitdown",
    },
    {"slug": "wikipedia-mcp", "ecosystem": "pypi", "target": "wikipedia-mcp"},
    {"slug": "duckduckgo-mcp-pypi", "ecosystem": "pypi", "target": "duckduckgo-mcp-server"},
    {
        "slug": "arxiv-mcp-server",
        "ecosystem": "pypi",
        "target": "arxiv-mcp-server",
        "args": ["--storage-path", "{arxiv_dir}"],
    },
    {"slug": "mcp-server-calculator", "ecosystem": "pypi", "target": "mcp-server-calculator"},
    {"slug": "mcp-yahoo-finance", "ecosystem": "pypi", "target": "mcp-yahoo-finance"},
    {
        "slug": "excel-mcp-pypi",
        "ecosystem": "pypi",
        "target": "excel-mcp-server",
        "args": ["stdio"],
    },
    {
        "slug": "sqlite-mcp-alt",
        "ecosystem": "pypi",
        "target": "sqlite-mcp-server",
        "args": ["--db-path", "{sqlite_db}"],
    },
    {"slug": "mcp-shell-py", "ecosystem": "pypi", "target": "mcp-shell-server"},
    {"slug": "mcp-python-interpreter", "ecosystem": "pypi", "target": "mcp-python-interpreter"},
    {"slug": "mcp-server-reddit", "ecosystem": "pypi", "target": "mcp-server-reddit"},
    {"slug": "mcp-pandas", "ecosystem": "pypi", "target": "mcp-pandas"},
    {"slug": "mcp-markdown", "ecosystem": "pypi", "target": "mcp-markdown"},
    {"slug": "paper-search-mcp", "ecosystem": "pypi", "target": "paper-search-mcp"},
    # --- Curated Flagship Streamable HTTP & OAuth 2.1 Endpoints ---
    {
        "slug": "deepwiki-http",
        "ecosystem": "http",
        "target": "https://mcp.deepwiki.com/mcp",
        "website_url": "https://docs.devin.ai/work-with-devin/deepwiki-mcp",
    },
    {
        "slug": "context7-http",
        "ecosystem": "http",
        "target": "https://mcp.context7.com/mcp",
        "repo_url": "https://github.com/upstash/context7",
    },
    {
        "slug": "cloudflare-docs-http",
        "ecosystem": "http",
        "target": "https://docs.mcp.cloudflare.com/mcp",
        "repo_url": "https://github.com/cloudflare/mcp-server-cloudflare",
    },
    {
        "slug": "exa-http",
        "ecosystem": "http",
        "target": "https://mcp.exa.ai/mcp",
        "repo_url": "https://github.com/exa-labs/exa-mcp-server",
    },
    {"slug": "firecrawl-http", "ecosystem": "http", "target": "https://mcp.firecrawl.dev/mcp"},
    {
        "slug": "gitmcp-spec-http",
        "ecosystem": "http",
        "target": "https://gitmcp.io/modelcontextprotocol/specification",
        "repo_url": "https://github.com/idosal/git-mcp",
    },
    {
        "slug": "semgrep-http",
        "ecosystem": "http",
        "target": "https://mcp.semgrep.ai/mcp",
        "repo_url": "https://github.com/semgrep/mcp",
    },
    {
        "slug": "svelte-docs-http",
        "ecosystem": "http",
        "target": "https://mcp.svelte.dev/mcp",
        "website_url": "https://svelte.dev",
    },
    {
        "slug": "linear-oauth",
        "ecosystem": "http",
        "target": "https://mcp.linear.app/mcp",
        "website_url": "https://linear.app",
    },
    {
        "slug": "sentry-oauth",
        "ecosystem": "http",
        "target": "https://mcp.sentry.dev/mcp",
        "website_url": "https://sentry.io",
    },
    {
        "slug": "notion-oauth",
        "ecosystem": "http",
        "target": "https://mcp.notion.com/mcp",
        "website_url": "https://developers.notion.com",
    },
    {
        "slug": "stripe-oauth",
        "ecosystem": "http",
        "target": "https://mcp.stripe.com",
        "website_url": "https://docs.stripe.com",
    },
    {
        "slug": "vercel-oauth",
        "ecosystem": "http",
        "target": "https://mcp.vercel.com",
        "website_url": "https://vercel.com",
    },
    {
        "slug": "supabase-oauth",
        "ecosystem": "http",
        "target": "https://mcp.supabase.com/mcp",
        "website_url": "https://supabase.com",
    },
    {
        "slug": "github-copilot-oauth",
        "ecosystem": "http",
        "target": "https://api.githubcopilot.com/mcp/",
        "repo_url": "https://github.com/github/github-mcp-server",
    },
    {
        "slug": "huggingface-oauth",
        "ecosystem": "http",
        "target": "https://huggingface.co/mcp",
        "website_url": "https://huggingface.co",
    },
    {
        "slug": "atlassian-oauth",
        "ecosystem": "http",
        "target": "https://mcp.atlassian.com/v1/mcp",
        "website_url": "https://www.atlassian.com",
    },
    {
        "slug": "paypal-oauth",
        "ecosystem": "http",
        "target": "https://mcp.paypal.com/mcp",
        "website_url": "https://developer.paypal.com",
    },
    {
        "slug": "figma-oauth",
        "ecosystem": "http",
        "target": "https://mcp.figma.com/mcp",
        "website_url": "https://www.figma.com",
    },
    {
        "slug": "neon-oauth",
        "ecosystem": "http",
        "target": "https://mcp.neon.tech/mcp",
        "website_url": "https://neon.tech",
    },
    {
        "slug": "intercom-oauth",
        "ecosystem": "http",
        "target": "https://mcp.intercom.com/mcp",
        "website_url": "https://www.intercom.com",
    },
    {
        "slug": "webflow-oauth",
        "ecosystem": "http",
        "target": "https://mcp.webflow.com/mcp",
        "website_url": "https://webflow.com",
    },
    {
        "slug": "posthog-oauth",
        "ecosystem": "http",
        "target": "https://mcp.posthog.com/mcp",
        "website_url": "https://posthog.com",
    },
    {
        "slug": "mux-oauth",
        "ecosystem": "http",
        "target": "https://mcp.mux.com",
        "website_url": "https://www.mux.com",
    },
    {
        "slug": "cloudflare-oauth",
        "ecosystem": "http",
        "target": "https://mcp.cloudflare.com/mcp",
        "repo_url": "https://github.com/cloudflare/mcp-server-cloudflare",
    },
    {
        "slug": "cloudflare-bindings-oauth",
        "ecosystem": "http",
        "target": "https://bindings.mcp.cloudflare.com/mcp",
        "repo_url": "https://github.com/cloudflare/mcp-server-cloudflare",
    },
    {
        "slug": "cloudflare-observability-oauth",
        "ecosystem": "http",
        "target": "https://observability.mcp.cloudflare.com/mcp",
        "repo_url": "https://github.com/cloudflare/mcp-server-cloudflare",
    },
    {
        "slug": "cloudflare-radar-oauth",
        "ecosystem": "http",
        "target": "https://radar.mcp.cloudflare.com/mcp",
        "repo_url": "https://github.com/cloudflare/mcp-server-cloudflare",
    },
    {
        "slug": "tavily-oauth",
        "ecosystem": "http",
        "target": "https://mcp.tavily.com/mcp",
        "website_url": "https://tavily.com",
    },
    {
        "slug": "box-oauth",
        "ecosystem": "http",
        "target": "https://mcp.box.com",
        "website_url": "https://www.box.com",
    },
    {
        "slug": "hubspot-oauth",
        "ecosystem": "http",
        "target": "https://mcp.hubspot.com",
        "website_url": "https://www.hubspot.com",
    },
    {
        "slug": "zapier-oauth",
        "ecosystem": "http",
        "target": "https://mcp.zapier.com/api/mcp/mcp",
        "website_url": "https://zapier.com",
    },
    {
        "slug": "prisma-oauth",
        "ecosystem": "http",
        "target": "https://mcp.prisma.io/mcp",
        "website_url": "https://www.prisma.io",
    },
    {
        "slug": "canva-oauth",
        "ecosystem": "http",
        "target": "https://mcp.canva.com/mcp",
        "website_url": "https://www.canva.com",
    },
)


def _slugify(raw: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")
    return s[:48] or "mcp-target"


def _registrable_domain(url_or_host: str) -> str:
    host = urlsplit(url_or_host).hostname or url_or_host
    host = host.strip("[]").rstrip(".").lower()
    if not host:
        return ""
    if host.endswith(".cloudflare.com"):
        return "cloudflare.com"
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in {
        "co.uk",
        "com.au",
        "co.jp",
        "workers.dev",
        "run.app",
        "ondigitalocean.app",
        "herokuapp.com",
        "vercel.app",
        "netlify.app",
        "fly.dev",
    }:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _is_valid_public_http(url: str) -> bool:
    if not url or "{" in url or "}" in url or any(ch.isspace() for ch in url):
        return False
    parsed = urlsplit(url.strip())
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    host = parsed.hostname.strip("[]").lower()
    if host in {"localhost", "127.0.0.1", "0.0.0.0", "::1"} or host.endswith(  # noqa: S104
        (".local", ".internal", ".localhost", ".example")
    ):
        return False
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_global
    except ValueError:
        return "." in host


def _letter_key(ecosystem: str, target: str) -> str:
    if ecosystem == "http":
        host = (urlsplit(target).hostname or "").lower()
        for prefix in ("mcp.", "api.", "www.", "docs.", "app.", "server."):
            if host.startswith(prefix):
                host = host[len(prefix) :]
        for ch in host:
            if "a" <= ch <= "z":
                return ch
        return "z"
    stem = target.lower()
    if "/" in stem:
        stem = stem.split("/")[-1]
    for prefix in ("mcp-server-", "mcp_server_", "server-", "mcp-"):
        if stem.startswith(prefix):
            stem = stem[len(prefix) :]
    for ch in stem:
        if "a" <= ch <= "z":
            return ch
    return "z"


def _raw_first_alpha(ecosystem: str, target: str) -> str:
    s = (urlsplit(target).hostname or "") if ecosystem == "http" else target
    for ch in s.lower().lstrip("@"):
        if "a" <= ch <= "z":
            return ch
    return "z"


def fetch_registry_entries(
    *,
    cache_path: Path,
    refresh: bool = False,
    max_pages: int = 250,
    delay_sec: float = 0.30,
) -> tuple[list[dict[str, Any]], int]:
    if cache_path.is_file() and not refresh:
        cached = json.loads(cache_path.read_text(encoding="utf-8"))
        return list(cached.get("servers", [])), int(cached.get("pages_fetched", 0))

    servers: list[dict[str, Any]] = []
    cursor: str | None = None
    pages = 0
    seen_cursors: set[str] = set()

    with httpx.Client(
        headers={"User-Agent": USER_AGENT},
        timeout=25.0,
        follow_redirects=True,
    ) as client:
        while pages < max_pages:
            url = f"{REGISTRY_BASE}?limit=100&version=latest"
            if cursor:
                url += f"&cursor={quote(cursor, safe='')}"
            resp = client.get(url)
            resp.raise_for_status()
            body = resp.json()
            batch = body.get("servers") or []
            pages += 1
            servers.extend(batch)
            nxt = (body.get("metadata") or {}).get("nextCursor")
            if pages % 10 == 0 or not nxt:
                print(
                    f"[registry] page={pages} total_entries={len(servers)} next={str(nxt)[:40]}",
                    flush=True,
                )
            if not nxt or nxt in seen_cursors or not batch:
                break
            seen_cursors.add(nxt)
            cursor = nxt
            time.sleep(delay_sec)

    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(
        json.dumps({"pages_fetched": pages, "servers": servers}, separators=(",", ":")),
        encoding="utf-8",
    )
    return servers, pages


def _extract_candidates_from_registry(
    raw_entries: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    extracted: list[dict[str, Any]] = []
    for item in raw_entries:
        srv = item.get("server") or {}
        meta_root = item.get("_meta") or {}
        official = meta_root.get("io.modelcontextprotocol.registry/official") or {}
        if official and official.get("status", "active") != "active":
            continue
        if official and official.get("isLatest") is False:
            continue

        reg_name = str(srv.get("name", ""))
        repo_url = str((srv.get("repository") or {}).get("url") or "")
        website_url = str(srv.get("websiteUrl") or "")

        for rem in srv.get("remotes") or []:
            if not isinstance(rem, dict):
                continue
            if str(rem.get("type", "")).lower() != "streamable-http":
                continue
            url = str(rem.get("url") or "").strip()
            if not _is_valid_public_http(url):
                continue
            headers = rem.get("headers") or []
            if any(
                isinstance(h, dict)
                and h.get("isRequired")
                and any(tok in str(h.get("name", "")).lower() for tok in ("key", "secret", "auth"))
                for h in headers
            ):
                continue
            extracted.append(
                {
                    "slug": f"{_slugify(_registrable_domain(url))}-http",
                    "ecosystem": "http",
                    "target": url,
                    "args": [],
                    "note": "",
                    "extra_env": [],
                    "source": "registry",
                    "registry_name": reg_name,
                    "repo_url": repo_url,
                    "website_url": website_url,
                }
            )
            break

        for pkg in srv.get("packages") or []:
            if not isinstance(pkg, dict):
                continue
            reg_type = str(pkg.get("registryType", "")).lower()
            transport = (pkg.get("transport") or {}).get("type", "")
            if reg_type not in ("npm", "pypi") or transport != "stdio":
                continue
            identifier = str(pkg.get("identifier") or "").strip()
            if not identifier or any(ch.isspace() for ch in identifier):
                continue
            env_vars = pkg.get("environmentVariables") or []
            if any(isinstance(ev, dict) and ev.get("isRequired") for ev in env_vars):
                continue
            pkg_args = pkg.get("packageArguments") or []
            if any(isinstance(pa, dict) and pa.get("isRequired") for pa in pkg_args):
                continue
            extracted.append(
                {
                    "slug": f"{_slugify(identifier)}-{reg_type}",
                    "ecosystem": reg_type,
                    "target": identifier,
                    "args": [],
                    "note": "",
                    "extra_env": [],
                    "source": "registry",
                    "registry_name": reg_name,
                    "repo_url": repo_url,
                    "website_url": website_url,
                }
            )
            break
    return extracted


def build_stratified_manifest(
    *,
    registry_entries: list[dict[str, Any]],
    pages_fetched: int,
    seed: int = 20261207,
    stdio_limit: int = 210,
    http_limit: int = 260,
    extra_slice: int = 0,
) -> dict[str, Any]:
    rng = random.Random(seed)  # noqa: S311

    used_slugs: set[str] = set()
    seen_pkg: set[tuple[str, str]] = set()
    seen_domains: set[str] = set()
    curated_http_domains: set[str] = set()

    selected: list[dict[str, Any]] = []

    def add_target(spec: dict[str, Any], *, allow_shared_cf: bool = False) -> bool:
        eco = spec["ecosystem"]
        target = spec["target"]
        if eco in ("npm", "pypi"):
            key = (eco, target.lower())
            if key in seen_pkg:
                return False
            seen_pkg.add(key)
        else:
            dom = _registrable_domain(target)
            if not dom:
                return False
            if not allow_shared_cf and dom in seen_domains:
                return False
            seen_domains.add(dom)
            if spec.get("source") == "curated":
                curated_http_domains.add(dom)

        base_slug = spec["slug"]
        slug = base_slug
        n = 2
        while slug in used_slugs:
            slug = f"{base_slug}-{n}"
            n += 1
        used_slugs.add(slug)

        item = {
            "slug": slug,
            "ecosystem": eco,
            "target": target,
            "args": list(spec.get("args") or []),
            "note": str(spec.get("note") or ""),
            "extra_env": list(spec.get("extra_env") or []),
            "source": spec.get("source", "curated"),
            "registry_name": spec.get("registry_name", ""),
            "repo_url": spec.get("repo_url", ""),
            "website_url": spec.get("website_url", ""),
        }
        selected.append(item)
        return True

    # 1. Add curated tier first (Cloudflare subdomains share cloudflare.com cleanly)
    for raw in CURATED_TARGETS:
        spec = dict(raw, source="curated")
        allow_cf = "cloudflare" in spec["slug"]
        add_target(spec, allow_shared_cf=allow_cf)

    curated_stdio_count = sum(1 for x in selected if x["ecosystem"] in ("npm", "pypi"))
    curated_http_count = sum(1 for x in selected if x["ecosystem"] == "http")

    # 2. Extract Registry pool, skipping duplicates and curated HTTP domains
    reg_pool = _extract_candidates_from_registry(registry_entries)
    stdio_pool: list[dict[str, Any]] = []
    http_pool: list[dict[str, Any]] = []
    for item in reg_pool:
        if item["ecosystem"] in ("npm", "pypi"):
            if (item["ecosystem"], item["target"].lower()) not in seen_pkg:
                stdio_pool.append(item)
        else:
            dom = _registrable_domain(item["target"])
            if dom and dom not in curated_http_domains and dom not in seen_domains:
                http_pool.append(item)

    def pick_stratified(
        pool: list[dict[str, Any]],
        quota: int,
        *,
        is_http: bool,
    ) -> None:
        buckets: dict[str, list[dict[str, Any]]] = {}
        local_seen: set[str] = set()
        for item in pool:
            uniq = (
                _registrable_domain(item["target"])
                if is_http
                else f"{item['ecosystem']}:{item['target'].lower()}"
            )
            if uniq in local_seen:
                continue
            local_seen.add(uniq)
            lk = _letter_key(item["ecosystem"], item["target"])
            buckets.setdefault(lk, []).append(item)

        letters = sorted(buckets.keys())
        for lk in letters:
            rng.shuffle(buckets[lk])

        raw_a_cnt = sum(
            1 for x in selected if _raw_first_alpha(x["ecosystem"], x["target"]) == "a"
        )
        max_raw_a = max(6, int(0.11 * (len(selected) + quota)))
        ordered_letters = [lk for lk in letters if lk != "a"] + (["a"] if "a" in buckets else [])
        cursors = {lk: 0 for lk in ordered_letters}

        if extra_slice > 0:
            for lk in ordered_letters:
                b = buckets[lk]
                if len(b) > 1:
                    cursors[lk] = (extra_slice * 3) % len(b)

        added = 0
        made_progress = True
        while added < quota and made_progress:
            made_progress = False
            for lk in ordered_letters:
                if added >= quota:
                    break
                b = buckets[lk]
                idx = cursors[lk]
                while idx < len(b):
                    cand = b[idx]
                    idx += 1
                    is_raw_a = _raw_first_alpha(cand["ecosystem"], cand["target"]) == "a"
                    if is_raw_a and raw_a_cnt >= max_raw_a:
                        continue
                    if add_target(cand):
                        if is_raw_a:
                            raw_a_cnt += 1
                        added += 1
                        made_progress = True
                        break
                cursors[lk] = idx

    pick_stratified(stdio_pool, max(0, stdio_limit - curated_stdio_count), is_http=False)
    pick_stratified(http_pool, max(0, http_limit - curated_http_count), is_http=True)

    stem_dist = Counter(_letter_key(x["ecosystem"], x["target"]) for x in selected)
    raw_dist = Counter(_raw_first_alpha(x["ecosystem"], x["target"]) for x in selected)
    a_stem_pct = round(100.0 * stem_dist.get("a", 0) / max(len(selected), 1), 1)
    a_raw_pct = round(100.0 * raw_dist.get("a", 0) / max(len(selected), 1), 1)

    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seed": seed,
        "extra_slice": extra_slice,
        "registry_pages_fetched": pages_fetched,
        "registry_raw_entries": len(registry_entries),
        "candidates_total": len(selected),
        "stdio_candidates": sum(1 for x in selected if x["ecosystem"] in ("npm", "pypi")),
        "http_candidates": sum(1 for x in selected if x["ecosystem"] == "http"),
        "a_stem_share_pct": a_stem_pct,
        "a_raw_share_pct": a_raw_pct,
        "stem_letter_distribution": dict(sorted(stem_dist.items())),
        "raw_letter_distribution": dict(sorted(raw_dist.items())),
        "targets": selected,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Build stratified A-Z MCP audit manifest.")
    parser.add_argument("--seed", type=int, default=20261207)
    parser.add_argument("--stdio-limit", type=int, default=210)
    parser.add_argument("--http-limit", type=int, default=260)
    parser.add_argument("--extra-slice", type=int, default=0)
    parser.add_argument("--max-pages", type=int, default=250)
    parser.add_argument("--refresh-cache", action="store_true")
    parser.add_argument("--out", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    args = parser.parse_args()

    entries, pages = fetch_registry_entries(
        cache_path=args.cache,
        refresh=args.refresh_cache,
        max_pages=args.max_pages,
    )
    manifest = build_stratified_manifest(
        registry_entries=entries,
        pages_fetched=pages,
        seed=args.seed,
        stdio_limit=args.stdio_limit,
        http_limit=args.http_limit,
        extra_slice=args.extra_slice,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(
        f"DISCOVER_COMPLETE: {manifest['candidates_total']} candidates "
        f"({manifest['stdio_candidates']} stdio + {manifest['http_candidates']} http) "
        f"from {pages} Registry pages ({manifest['registry_raw_entries']} entries); "
        f"a*_stem={manifest['a_stem_share_pct']}%, a*_raw={manifest['a_raw_share_pct']}%"
    )


if __name__ == "__main__":
    main()
