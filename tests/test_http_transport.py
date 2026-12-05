from __future__ import annotations

import pytest

from mcpsheriff.runner import run_suite
from mcpsheriff.transport.base import ProtocolError
from mcpsheriff.transport.http import HttpSession, validate_http_url
from tests.http_servers import MockHttpState, start_mock_http_server


def _by_name(report, name: str):
    return next(r for r in report.results if r.name == name)


def test_http_scheme_validator_blocks_file_and_credentials():
    with pytest.raises(ValueError):
        validate_http_url("file:///etc/passwd")
    with pytest.raises(ValueError):
        validate_http_url("https://user:pass@example.com/mcp")
    assert validate_http_url("https://example.com/mcp") == "https://example.com/mcp"


async def test_secure_http_sse_streaming_session_and_delete_headers():
    state = MockHttpState(mode="streaming_multiline_sse", required_bearer="secret-tok-123")
    url, srv = await start_mock_http_server(state)
    try:
        session = HttpSession(
            url,
            timeout=5.0,
            headers={"Authorization": "Bearer secret-tok-123"},
        )
        report = await run_suite(
            session,
            extra_headers={"Authorization": "Bearer secret-tok-123"},
        )
        assert report.summary["failed"] == 0
        assert report.summary["errors"] == 0
        assert _by_name(report, "stdout.hygiene").status == "skip"
        assert _by_name(report, "http.origin").status == "pass"
        assert _by_name(report, "http.protocol_version").status == "pass"
        assert _by_name(report, "http.notifications").status == "pass"
        assert _by_name(report, "http.session").status == "pass"
        assert _by_name(report, "http.tls").status == "pass"

        # DELETE session close MUST forward custom Authorization + MCP-Protocol-Version
        assert len(state.delete_headers_seen) == 1
        del_hdrs = state.delete_headers_seen[0]
        assert del_hdrs.get("authorization") == "Bearer secret-tok-123"
        assert del_hdrs.get("mcp-protocol-version") == "2025-11-25"
    finally:
        srv.close()
        await srv.wait_closed()


async def test_insecure_http_cors_redirect_bad_notify_and_bad_session():
    state = MockHttpState(mode="redirect")
    url, srv = await start_mock_http_server(state)
    try:
        redir_sess = HttpSession(url, headers={"Authorization": "Bearer supersecret"})
        with pytest.raises(ProtocolError, match="redirect"):
            await redir_sess.request("initialize", {"protocolVersion": "2025-11-25"})
        await redir_sess.close()

        state.mode = "insecure_cors"
        cors_report = await run_suite(HttpSession(url), only=["http.origin"])
        res_origin = _by_name(cors_report, "http.origin")
        assert res_origin.status == "fail"
        assert res_origin.severity == "critical"

        state.mode = "notify_200"
        notif_report = await run_suite(HttpSession(url), only=["http.notifications"])
        assert _by_name(notif_report, "http.notifications").status == "fail"

        state.mode = "accept_bad_proto"
        proto_report = await run_suite(HttpSession(url), only=["http.protocol_version"])
        assert _by_name(proto_report, "http.protocol_version").status == "fail"

        state.mode = "ignore_bad_session"
        sess_report = await run_suite(HttpSession(url), only=["http.session"])
        assert _by_name(sess_report, "http.session").status == "fail"
    finally:
        srv.close()
        await srv.wait_closed()
