"""Hardened async Streamable HTTP MCP transport powered by httpx."""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import json
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

import httpx

from mcpsheriff.security.sanitize import SecretRedactor
from mcpsheriff.transport.base import (
    AsyncMcpSession,
    HttpAuthRequiredError,
    ProtocolError,
    RawHttpResponse,
    RpcError,
)

MAX_RESPONSE_BYTES = 8 * 1024 * 1024


def validate_http_url(url: str) -> str:
    cleaned = url.strip()
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Unsupported URL {url!r}: whitespace is not allowed.")
    parsed = urlsplit(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError(
            f"Unsupported URL {url!r}: only http:// and https:// endpoints with host are allowed."
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Refusing URL with embedded userinfo credentials.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in URL {url!r}: {exc}") from exc
    return cleaned


class HttpSession(AsyncMcpSession):
    """Async Streamable HTTP MCP session with strict scheme validation and streaming SSE."""

    transport_kind = "http"

    def __init__(
        self,
        url: str,
        *,
        timeout: float = 30.0,
        headers: Mapping[str, str] | None = None,
        redactor: SecretRedactor | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.url = validate_http_url(url)
        self.target_label = self.url
        self._timeout = timeout
        self._extra_headers = {str(k): str(v) for k, v in (headers or {}).items()}
        self._redactor = redactor or SecretRedactor(self._extra_headers.values())
        self._custom_transport = transport

        self.stdout_noise: list[str] = []
        self.stderr_lines: list[str] = []
        self.observed_frames: list[str] = []
        self.server_requests: list[dict[str, Any]] = []
        self._next_id = 1
        self._client: httpx.AsyncClient | None = None

    def _safe_text(self, raw: str) -> str:
        return self._redactor.safe_terminal_text(raw)

    async def start(self) -> None:
        if self._client is None:
            self._client = httpx.AsyncClient(
                follow_redirects=False,
                trust_env=False,
                transport=self._custom_transport,
            )

    def _build_headers(self, *, include_content_type: bool = True) -> dict[str, str]:
        hdrs: dict[str, str] = {
            "Accept": "application/json, text/event-stream",
        }
        if include_content_type:
            hdrs["Content-Type"] = "application/json"
        if self.session_id:
            hdrs["Mcp-Session-Id"] = self.session_id
        if self.protocol_version:
            hdrs["MCP-Protocol-Version"] = self.protocol_version
        hdrs.update(self._extra_headers)
        return hdrs

    async def _require_client(self) -> httpx.AsyncClient:
        if self._client is None:
            await self.start()
        if self._client is None:
            raise ProtocolError("HTTP client failed to initialize")
        return self._client

    def _capture_session_header(self, response: httpx.Response) -> None:
        sid = response.headers.get("mcp-session-id")
        if sid and sid.strip():
            self.session_id = sid.strip()

    async def _read_bounded_body(self, response: httpx.Response) -> bytes:
        chunks: list[bytes] = []
        total = 0
        async for chunk in response.aiter_bytes():
            total += len(chunk)
            if total > MAX_RESPONSE_BYTES:
                raise ProtocolError(
                    f"HTTP response exceeded {MAX_RESPONSE_BYTES} bytes limit from {self.url}"
                )
            chunks.append(chunk)
        return b"".join(chunks)

    def _unwrap_rpc_payload(self, obj: Any, expected_id: int) -> tuple[bool, Any]:
        """Returns (matched, result) or raises RpcError/ProtocolError."""
        if isinstance(obj, list):
            for item in obj:
                if (
                    isinstance(item, dict)
                    and item.get("jsonrpc") == "2.0"
                    and "method" not in item
                    and isinstance(item.get("id"), int)
                    and not isinstance(item.get("id"), bool)
                    and item.get("id") == expected_id
                ):
                    return self._unwrap_rpc_payload(item, expected_id)
            return False, None

        if not isinstance(obj, dict):
            raise ProtocolError(f"Expected JSON-RPC object, got {type(obj).__name__}")

        if obj.get("jsonrpc") != "2.0":
            raise ProtocolError("Response payload missing strict 'jsonrpc': '2.0'")

        if "method" in obj:
            if len(self.server_requests) < 200:
                self.server_requests.append(dict(obj))
            return False, None

        msg_id = obj.get("id")
        if not isinstance(msg_id, int) or isinstance(msg_id, bool) or msg_id != expected_id:
            return False, None

        if "error" in obj and obj["error"] is not None:
            err = obj["error"]
            if not isinstance(err, dict):
                raise ProtocolError(f"Malformed JSON-RPC error payload: {err!r}")
            raw_code = err.get("code", -32603)
            code = (
                raw_code if isinstance(raw_code, int) and not isinstance(raw_code, bool) else -32603
            )
            raise RpcError(code, str(err.get("message", "Unknown JSON-RPC error")), err.get("data"))

        if "result" not in obj:
            raise ProtocolError(
                f"Malformed JSON-RPC response id={msg_id}: missing result and error"
            )

        return True, obj.get("result")

    async def _parse_sse_stream(self, response: httpx.Response, expected_id: int) -> Any:
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        tail = ""
        event_type = "message"
        event_data_lines: list[str] = []
        total_bytes = 0

        def try_dispatch_event() -> tuple[bool, Any]:
            nonlocal event_data_lines, event_type
            cur_event = event_type
            event_type = "message"
            if not event_data_lines:
                return False, None
            payload_str = "\n".join(event_data_lines)
            event_data_lines = []
            if cur_event not in ("message", "") or not payload_str.strip():
                return False, None
            if len(self.observed_frames) < 200:
                self.observed_frames.append(payload_str)
            try:
                parsed = json.loads(payload_str)
            except json.JSONDecodeError as exc:
                raise ProtocolError(
                    self._safe_text(f"Invalid JSON inside SSE data event: {exc}")
                ) from exc
            return self._unwrap_rpc_payload(parsed, expected_id)

        def process_line(raw_line: str) -> tuple[bool, Any]:
            nonlocal event_type
            line = raw_line.rstrip("\r")
            if line == "":
                return try_dispatch_event()
            if line.startswith(":"):
                return False, None
            field_name, sep, raw_val = line.partition(":")
            if not sep:
                return False, None
            value = raw_val[1:] if raw_val.startswith(" ") else raw_val
            if field_name == "event":
                event_type = value.strip() or "message"
            elif field_name == "data":
                event_data_lines.append(value)
            return False, None

        async for chunk in response.aiter_bytes():
            total_bytes += len(chunk)
            if total_bytes > MAX_RESPONSE_BYTES:
                raise ProtocolError(
                    f"SSE stream exceeded {MAX_RESPONSE_BYTES} bytes limit from {self.url}"
                )
            text = tail + decoder.decode(chunk, final=False)
            nl_idx = text.rfind("\n")
            if nl_idx == -1:
                tail = text
                continue
            complete = text[:nl_idx]
            tail = text[nl_idx + 1 :]
            for line in complete.split("\n"):
                matched, result = process_line(line)
                if matched:
                    return result

        tail += decoder.decode(b"", final=True)
        if tail.strip():
            matched, result = process_line(tail)
            if matched:
                return result
        matched, result = try_dispatch_event()
        if matched:
            return result

        raise ProtocolError(f"SSE stream closed before response id={expected_id} arrived")

    async def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        client = await self._require_client()

        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params

        effective_timeout = timeout if timeout is not None else self._timeout
        req_timeout = httpx.Timeout(effective_timeout)
        headers = self._build_headers(include_content_type=True)

        try:
            async with client.stream(
                "POST",
                self.url,
                headers=headers,
                content=json.dumps(payload, separators=(",", ":")),
                timeout=req_timeout,
            ) as response:
                self._capture_session_header(response)

                if 300 <= response.status_code < 400:
                    location = response.headers.get("location", "")
                    raise ProtocolError(
                        self._safe_text(
                            f"Refusing HTTP {response.status_code} redirect "
                            f"on POST {self.url} -> {location}"
                        )
                    )

                if response.status_code == 401:
                    body = await self._read_bounded_body(response)
                    snippet = self._safe_text(body.decode("utf-8", errors="replace")[:300])
                    lowered = {k.lower(): v for k, v in response.headers.items()}
                    raise HttpAuthRequiredError(
                        401,
                        lowered,
                        snippet,
                        f"HTTP 401 from {self.url} on {method}: {snippet}",
                    )

                if response.status_code >= 400:
                    body = await self._read_bounded_body(response)
                    snippet = self._safe_text(body.decode("utf-8", errors="replace")[:300])
                    raise ProtocolError(
                        f"HTTP {response.status_code} from {self.url} on {method}: {snippet}"
                    )

                content_type = response.headers.get("content-type", "").lower()
                if "text/event-stream" in content_type:
                    return await asyncio.wait_for(
                        self._parse_sse_stream(response, req_id),
                        timeout=effective_timeout,
                    )

                mime = content_type.split(";", 1)[0].strip()
                if mime and mime != "application/json" and not mime.endswith("+json"):
                    raise ProtocolError(
                        f"Unexpected HTTP Content-Type {mime!r} on {method} response"
                    )

                body = await self._read_bounded_body(response)
                text = body.decode("utf-8", errors="replace")
                if len(self.observed_frames) < 200:
                    self.observed_frames.append(text)
                try:
                    parsed = json.loads(text)
                except json.JSONDecodeError as exc:
                    raise ProtocolError(
                        self._safe_text(f"Invalid JSON HTTP body on {method}: {text[:200]}")
                    ) from exc
                matched, result = self._unwrap_rpc_payload(parsed, req_id)
                if not matched:
                    raise ProtocolError(
                        f"JSON-RPC response id mismatch on {method} (expected {req_id})"
                    )
                return result
        except (TimeoutError, asyncio.TimeoutError, httpx.TimeoutException) as exc:
            raise ProtocolError(
                f"HTTP request timed out after {effective_timeout:.1f}s on {method}"
            ) from exc
        except httpx.HTTPError as exc:
            raise ProtocolError(
                self._safe_text(f"HTTP transport error on {method}: {exc}")
            ) from exc

    async def notify(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> int | None:
        client = await self._require_client()

        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params

        effective_timeout = timeout if timeout is not None else self._timeout
        req_timeout = httpx.Timeout(effective_timeout)
        headers = self._build_headers(include_content_type=True)

        try:
            async with client.stream(
                "POST",
                self.url,
                headers=headers,
                content=json.dumps(payload, separators=(",", ":")),
                timeout=req_timeout,
            ) as response:
                self._capture_session_header(response)
                if 300 <= response.status_code < 400:
                    raise ProtocolError(
                        f"Refusing HTTP {response.status_code} redirect on notify {method}"
                    )
                if response.status_code in (202, 204):
                    with contextlib.suppress(
                        TimeoutError,
                        asyncio.TimeoutError,
                        ProtocolError,
                        httpx.HTTPError,
                    ):
                        await asyncio.wait_for(
                            self._read_bounded_body(response),
                            timeout=min(0.25, effective_timeout),
                        )
                    return response.status_code
                body = await self._read_bounded_body(response)
                if response.status_code >= 400:
                    snippet = self._safe_text(body.decode("utf-8", errors="replace")[:300])
                    raise ProtocolError(
                        f"HTTP {response.status_code} on notify {method}: {snippet}"
                    )
                return response.status_code
        except httpx.TimeoutException as exc:
            raise ProtocolError(f"HTTP notify timed out on {method}") from exc
        except httpx.HTTPError as exc:
            raise ProtocolError(self._safe_text(f"HTTP notify failed on {method}: {exc}")) from exc

    async def raw_probe(
        self,
        method: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float | None = None,
    ) -> RawHttpResponse:
        return await self.raw_probe_url(
            method,
            self.url,
            headers=headers,
            body=body,
            timeout=timeout,
        )

    async def raw_probe_url(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float | None = None,
    ) -> RawHttpResponse:
        safe_url = validate_http_url(url)
        client = await self._require_client()

        effective_timeout = timeout if timeout is not None else self._timeout
        req_timeout = httpx.Timeout(effective_timeout)
        hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
        try:
            async with client.stream(
                method,
                safe_url,
                headers=hdrs,
                content=body,
                timeout=req_timeout,
            ) as response:
                lowered_headers = {k.lower(): v for k, v in response.headers.items()}
                content_type = lowered_headers.get("content-type", "").lower()
                if "text/event-stream" in content_type:
                    # Persistent SSE streams stay open without sending EOF.
                    chunks: list[bytes] = []
                    total = 0
                    sse_budget = min(1.5, max(0.2, effective_timeout))

                    async def _read_initial_sse() -> None:
                        nonlocal total
                        async for chunk in response.aiter_bytes():
                            total += len(chunk)
                            if total > MAX_RESPONSE_BYTES:
                                break
                            chunks.append(chunk)
                            if total >= 4096 or b"\n\n" in chunk or b"\r\n\r\n" in chunk:
                                break

                    with contextlib.suppress(TimeoutError, asyncio.TimeoutError):
                        await asyncio.wait_for(_read_initial_sse(), timeout=sse_budget)
                    raw_body = b"".join(chunks)
                else:
                    raw_body = await self._read_bounded_body(response)
                return RawHttpResponse(
                    status_code=response.status_code,
                    headers=lowered_headers,
                    body=raw_body,
                )
        except (httpx.TimeoutException, httpx.HTTPError) as exc:
            raise ProtocolError(self._safe_text(f"HTTP probe {method} failed: {exc}")) from exc

    async def close(self) -> None:
        if self._client is None:
            return
        try:
            if self.session_id:
                with contextlib.suppress(Exception):
                    await self._client.delete(
                        self.url,
                        headers=self._build_headers(include_content_type=False),
                        timeout=httpx.Timeout(min(5.0, self._timeout)),
                    )
        finally:
            await self._client.aclose()
            self._client = None
