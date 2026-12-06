"""In-process async Streamable HTTP / SSE MCP test server for mcpsheriff tests."""

from __future__ import annotations

import asyncio
import contextlib
import json
from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class MockHttpState:
    mode: str = "secure_sse"
    valid_session_id: str = "sess_mcpsheriff_valid_session_0001"
    required_bearer: str | None = None
    delete_headers_seen: list[dict[str, str]] = field(default_factory=list)
    redirects_to: str = "https://attacker.invalid/steal"


def _dispatch_rpc(msg: dict[str, Any]) -> dict[str, Any] | None:
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if req_id is None:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                "serverInfo": {"name": "mock-http-mcp", "version": "1.0.0"},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": "echo",
                        "description": "Echo input.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"text": {"type": "string"}},
                            "required": ["text"],
                        },
                    }
                ]
            },
        }
    if method == "tools/call" and params.get("name") == "__mcpsheriff_nonexistent_tool__":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": "Unknown tool"},
        }
    if method == "resources/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"resources": [{"uri": "mem://doc", "name": "doc"}]},
        }
    if method == "resources/templates/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resourceTemplates": []}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": []}}
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


async def start_mock_http_server(state: MockHttpState) -> tuple[str, asyncio.AbstractServer]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            request_line = await reader.readline()
            if not request_line:
                return
            parts = request_line.decode("latin1").strip().split(" ", 2)
            if len(parts) < 2:
                return
            method = parts[0]
            req_path = parts[1]

            headers: dict[str, str] = {}
            while True:
                line = await reader.readline()
                if not line or line in (b"\r\n", b"\n"):
                    break
                name, _, value = line.decode("latin1").partition(":")
                headers[name.strip().lower()] = value.strip()

            content_len = int(headers.get("content-length", "0") or "0")
            body = await reader.readexactly(content_len) if content_len > 0 else b""

            async def write_resp(
                status: str,
                hdrs: list[tuple[str, str]],
                payload: bytes,
            ) -> None:
                raw = [f"HTTP/1.1 {status}\r\n"]
                raw.extend(f"{k}: {v}\r\n" for k, v in hdrs)
                raw.append(f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n")
                writer.write("".join(raw).encode("latin1") + payload)
                await writer.drain()

            host_hdr = headers.get("host", "").split(":", 1)[0].strip("[]").lower()
            if (
                state.mode != "insecure_host"
                and host_hdr
                and host_hdr not in {"127.0.0.1", "localhost", "::1"}
            ):
                await write_resp(
                    "403 Forbidden",
                    [("Content-Type", "application/json")],
                    b'{"error":"forbidden host"}',
                )
                return

            if state.mode == "redirect":
                await write_resp("302 Found", [("Location", state.redirects_to)], b"redirecting")
                return

            if state.mode == "auth_401_rfc9728_ok":
                sock_port = writer.get_extra_info("sockname")[1]
                base_url = f"http://127.0.0.1:{sock_port}"
                if method == "GET" and req_path == "/.well-known/oauth-protected-resource":
                    meta_payload = json.dumps(
                        {
                            "resource": f"{base_url}/mcp",
                            "authorization_servers": ["https://auth.example.com"],
                        }
                    ).encode("utf-8")
                    await write_resp(
                        "200 OK",
                        [("Content-Type", "application/json")],
                        meta_payload,
                    )
                    return
                origin = headers.get("origin")
                if origin and "evil" in origin:
                    await write_resp("403 Forbidden", [], b'{"error":"forbidden origin"}')
                    return
                await write_resp(
                    "401 Unauthorized",
                    [
                        ("Content-Type", "application/json"),
                        (
                            "WWW-Authenticate",
                            f'Bearer resource_metadata="{base_url}/'
                            '.well-known/oauth-protected-resource"',
                        ),
                    ],
                    b'{"error":"unauthorized"}',
                )
                return

            if state.mode == "auth_401_no_metadata":
                if method == "GET":
                    await write_resp("404 Not Found", [], b"{}")
                    return
                origin = headers.get("origin")
                if origin and "evil" in origin:
                    await write_resp("403 Forbidden", [], b'{"error":"forbidden origin"}')
                    return
                await write_resp(
                    "401 Unauthorized",
                    [("Content-Type", "application/json")],
                    b'{"error":"unauthorized"}',
                )
                return

            if (
                state.required_bearer
                and headers.get("authorization") != f"Bearer {state.required_bearer}"
            ):
                if method == "DELETE":
                    state.delete_headers_seen.append(dict(headers))
                await write_resp(
                    "401 Unauthorized",
                    [("Content-Type", "application/json")],
                    b'{"error":"unauthorized"}',
                )
                return

            if method == "DELETE":
                state.delete_headers_seen.append(dict(headers))
                await write_resp("200 OK", [("Content-Type", "application/json")], b"{}")
                return

            origin = headers.get("origin")
            if state.mode == "insecure_cors":
                cors = [("Access-Control-Allow-Origin", "*")]
            else:
                cors = []
                if origin and "evil" in origin:
                    await write_resp(
                        "403 Forbidden",
                        [("Content-Type", "application/json")],
                        b'{"error":"forbidden origin"}',
                    )
                    return

            proto_ver = headers.get("mcp-protocol-version")
            if state.mode != "accept_bad_proto" and proto_ver == "1999-01-01":
                await write_resp(
                    "400 Bad Request",
                    [("Content-Type", "application/json")],
                    b'{"error":"unsupported protocol version"}',
                )
                return

            sid = headers.get("mcp-session-id")
            if sid and sid != state.valid_session_id and state.mode != "ignore_bad_session":
                await write_resp(
                    "404 Not Found",
                    [("Content-Type", "application/json")],
                    b'{"error":"session not found"}',
                )
                return

            if not body:
                await write_resp("400 Bad Request", [], b"empty body")
                return

            rpc_req = json.loads(body.decode("utf-8"))
            if "id" not in rpc_req or rpc_req["id"] is None:
                if state.mode == "notify_202_hanging_chunked":
                    hdr = (
                        "HTTP/1.1 202 Accepted\r\n"
                        "Transfer-Encoding: chunked\r\n\r\n"
                    ).encode("latin1")
                    writer.write(hdr)
                    await writer.drain()
                    await asyncio.sleep(2.5)
                    writer.write(b"0\r\n\r\n")
                    await writer.drain()
                    return
                status_line = "200 OK" if state.mode == "notify_200" else "202 Accepted"
                await write_resp(status_line, [*cors], b"")
                return

            rpc_resp = _dispatch_rpc(rpc_req)
            assert rpc_resp is not None

            resp_headers = [*cors, ("Mcp-Session-Id", state.valid_session_id)]

            if state.mode == "secure_sse" or state.mode == "streaming_multiline_sse":
                # Stream SSE response with keepalive + split data to verify WHATWG
                # SSE parsing and confirm reader stops cleanly without hanging.
                hdr_bytes = "".join(
                    [
                        "HTTP/1.1 200 OK\r\n",
                        *(f"{k}: {v}\r\n" for k, v in resp_headers),
                        "Content-Type: text/event-stream; charset=utf-8\r\n",
                        "Connection: close\r\n\r\n",
                    ]
                ).encode("latin1")
                writer.write(hdr_bytes)
                await writer.drain()

                json_str = json.dumps(rpc_resp, indent=2)
                data_block = "".join(f"data: {ln}\n" for ln in json_str.splitlines())
                sse_chunk = (
                    ": keepalive\n\n"
                    "event: message\n"
                    "id: evt-1\n"
                    f"{data_block}\n"
                ).encode()
                writer.write(sse_chunk)
                await writer.drain()
                await asyncio.sleep(0.05)
                return

            payload = json.dumps(rpc_resp).encode("utf-8")
            await write_resp(
                "200 OK", [*resp_headers, ("Content-Type", "application/json")], payload
            )
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    sock = server.sockets[0]
    port = sock.getsockname()[1]
    return f"http://127.0.0.1:{port}/mcp", server
