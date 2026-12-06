"""Transport abstractions and protocol errors."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


class ProtocolError(Exception):
    """Raised when an MCP transport or framing error occurs."""


class RpcError(ProtocolError):
    """Raised when the MCP server returns a JSON-RPC 2.0 error object."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        self.code = code
        self.rpc_message = message
        self.data = data
        super().__init__(f"JSON-RPC error {code}: {message}")


class HttpAuthRequiredError(ProtocolError):
    """Raised when an HTTP MCP endpoint challenges initialize with HTTP 401."""

    def __init__(
        self,
        status_code: int,
        headers: Mapping[str, str],
        snippet: str,
        message: str = "",
    ) -> None:
        self.status_code = status_code
        self.headers = {k.lower(): v for k, v in headers.items()}
        self.snippet = snippet
        super().__init__(message or f"HTTP {status_code}: {snippet}")


@dataclass(frozen=True, slots=True)
class RawHttpResponse:
    status_code: int
    headers: dict[str, str]
    body: bytes


class AsyncMcpSession(ABC):
    """Unified async interface across stdio and Streamable HTTP transports."""

    transport_kind: str
    target_label: str
    protocol_version: str | None = None
    session_id: str | None = None
    stdout_noise: list[str]
    stderr_lines: list[str]
    observed_frames: list[str]

    @abstractmethod
    async def start(self) -> None:
        """Initializes the underlying process or HTTP client."""

    @abstractmethod
    async def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        """Sends a JSON-RPC request and awaits its result."""

    @abstractmethod
    async def notify(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> int | None:
        """Sends a JSON-RPC notification and returns HTTP status code if applicable."""

    @abstractmethod
    async def close(self) -> None:
        """Tears down the transport session and child processes cleanly."""

    async def raw_probe(
        self,
        method: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float | None = None,
    ) -> RawHttpResponse:
        raise NotImplementedError("raw_probe is only supported on HTTP sessions")

    async def raw_probe_url(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float | None = None,
    ) -> RawHttpResponse:
        raise NotImplementedError("raw_probe_url is only supported on HTTP sessions")

    def set_protocol_version(self, version: str) -> None:
        self.protocol_version = version
