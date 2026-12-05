from __future__ import annotations

import asyncio
import os
import shutil
import socket
import subprocess
from pathlib import Path

import pytest

from mcpsheriff.runner import run_suite
from mcpsheriff.transport.http import HttpSession
from mcpsheriff.transport.stdio import StdioSession

NORMAHUB_MCP_ROOT = Path(
    "/home/user/Documents/ConcurentsNormahub/release-work/video-cleanup/mcp-server-normahub"
)
STDIO_ENTRY = NORMAHUB_MCP_ROOT / "dist" / "index.js"
HTTP_ENTRY = NORMAHUB_MCP_ROOT / "dist" / "sse.js"
NODE_BIN = shutil.which("node", path=f"/home/user/node22/bin:{os.environ.get('PATH', '')}")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.skipif(
    not (STDIO_ENTRY.exists() and NODE_BIN),
    reason="Sibling @normahub/mcp-server dist/index.js not built",
)
async def test_mcpsheriff_against_real_normahub_mcp_server_stdio(monkeypatch):
    monkeypatch.setenv("NORMAHUB_OFFLINE", "1")
    session = StdioSession(
        [str(NODE_BIN), str(STDIO_ENTRY)],
        timeout=10.0,
        pass_env=["NORMAHUB_OFFLINE"],
    )
    report = await run_suite(session, active_security=True)
    failures = [r for r in report.results if r.status in ("fail", "error")]
    assert not failures, f"Unexpected failures on real MCP server: {failures}"
    statuses = {r.name: r.status for r in report.results}
    assert statuses.get("tools.poisoning") == "pass"
    assert statuses.get("tools.leaks") == "pass"
    assert statuses.get("resources.traversal") == "pass"
    assert report.server_info.get("name") == "io.github.normahubcc/mcp-server-normahub"


@pytest.mark.skipif(
    not (HTTP_ENTRY.exists() and NODE_BIN),
    reason="Sibling @normahub/mcp-server dist/sse.js not built",
)
async def test_mcpsheriff_against_real_normahub_mcp_server_http():
    port = _free_port()
    token = "mcpsheriff-live-sdk-test-token"
    env = {
        **os.environ,
        "HOST": "127.0.0.1",
        "PORT": str(port),
        "NORMAHUB_OFFLINE": "1",
        "NORMAHUB_MCP_AUTH_TOKEN": token,
    }
    proc = subprocess.Popen(
        [str(NODE_BIN), str(HTTP_ENTRY)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        # Wait until port accepts TCP connections
        for _ in range(40):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                await asyncio.sleep(0.1)

        url = f"http://127.0.0.1:{port}/mcp"
        headers = {"Authorization": f"Bearer {token}"}
        session = HttpSession(url, timeout=10.0, headers=headers)
        report = await run_suite(
            session,
            extra_headers=headers,
            active_security=True,
        )
        failures = [r for r in report.results if r.status in ("fail", "error")]
        assert not failures, f"Unexpected HTTP failures on real MCP server: {failures}"
        statuses = {r.name: r.status for r in report.results}
        for check_name in (
            "http.origin",
            "http.protocol_version",
            "http.notifications",
            "http.session",
            "http.tls",
            "tools.poisoning",
            "tools.leaks",
            "resources.traversal",
        ):
            assert statuses.get(check_name) == "pass", f"{check_name}={statuses.get(check_name)}"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
