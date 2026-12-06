"""Hardened async stdio MCP transport."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import signal
import sys
from collections.abc import Mapping, Sequence
from typing import Any

from mcpsheriff.security.sanitize import SecretRedactor, build_sanitized_env, strip_terminal_escapes
from mcpsheriff.transport.base import AsyncMcpSession, ProtocolError, RpcError

MAX_LINE_BYTES = 4 * 1024 * 1024
MAX_CAPTURED_LINES = 200


class StdioSession(AsyncMcpSession):
    """Async JSON-RPC over stdio client with PGID cleanup and strict hygiene checks."""

    transport_kind = "stdio"

    def __init__(
        self,
        command: Sequence[str],
        *,
        timeout: float = 30.0,
        pass_env: Sequence[str] = (),
        inherit_env: bool = False,
        extra_env: Mapping[str, str] | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        if not command:
            raise ValueError("Stdio command cannot be empty")
        self._command = list(command)
        self.target_label = " ".join(self._command)
        self._timeout = timeout
        self._pass_env = list(pass_env)
        self._inherit_env = inherit_env
        self._extra_env = dict(extra_env or {})
        self._redactor = redactor or SecretRedactor()

        self.stdout_noise: list[str] = []
        self.stderr_lines: list[str] = []
        self.observed_frames: list[str] = []

        self._proc: asyncio.subprocess.Process | None = None
        self._pgid: int | None = None
        self._stdout_task: asyncio.Task[None] | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._bg_tasks: set[asyncio.Task[None]] = set()
        self._write_lock = asyncio.Lock()
        self._pending: dict[int, asyncio.Future[Any]] = {}
        self._next_id = 1
        self._closed = False

    def _safe_text(self, raw: str) -> str:
        return self._redactor.safe_terminal_text(raw)

    def _record_noise(self, raw_line: str) -> None:
        if len(self.stdout_noise) < MAX_CAPTURED_LINES:
            self.stdout_noise.append(self._safe_text(raw_line)[:500])

    def _fail_all_pending(self, reason: str) -> None:
        err_msg = self._safe_text(reason)
        if not self._pending:
            return
        pending = list(self._pending.items())
        self._pending.clear()
        for _, fut in pending:
            if not fut.done():
                fut.set_exception(ProtocolError(err_msg))

    async def start(self) -> None:
        if self._proc is not None:
            return
        env = build_sanitized_env(self._pass_env, inherit_env=self._inherit_env)
        if self._extra_env:
            env.update(self._extra_env)
        try:
            self._proc = await asyncio.create_subprocess_exec(
                *self._command,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,
                env=env,
                limit=MAX_LINE_BYTES,
            )
        except OSError as exc:
            raise ProtocolError(
                self._safe_text(f"Failed to start MCP server {self._command[0]!r}: {exc}")
            ) from exc

        if sys.platform != "win32" and self._proc is not None:
            with contextlib.suppress(ProcessLookupError, OSError):
                self._pgid = os.getpgid(self._proc.pid)

        self._stdout_task = asyncio.create_task(self._read_stdout())
        self._stderr_task = asyncio.create_task(self._read_stderr())

    async def _send_raw(self, payload: dict[str, Any]) -> None:
        if self._proc is None or self._proc.stdin is None or self._closed:
            raise ProtocolError("Stdio process stdin is not open")
        data = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            async with self._write_lock:
                self._proc.stdin.write(data)
                await self._proc.stdin.drain()
        except (BrokenPipeError, ConnectionResetError, OSError) as exc:
            raise ProtocolError(
                self._safe_text(f"Failed writing JSON-RPC frame to stdio stdin: {exc}")
            ) from exc

    async def _handle_server_request(self, msg_id: Any, method: str) -> None:
        with contextlib.suppress(ProtocolError, OSError):
            if method == "ping":
                await self._send_raw({"jsonrpc": "2.0", "id": msg_id, "result": {}})
            else:
                await self._send_raw(
                    {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {
                            "code": -32601,
                            "message": f"Unsupported client method: {method}",
                        },
                    }
                )

    async def _read_stdout(self) -> None:
        if self._proc is None or self._proc.stdout is None:
            return
        stdout = self._proc.stdout
        try:
            while True:
                try:
                    raw_bytes = await stdout.readline()
                except ValueError as exc:
                    self._record_noise(f"[oversized stdout frame > {MAX_LINE_BYTES} bytes: {exc}]")
                    self._fail_all_pending(
                        "Server emitted oversized stdout frame exceeding 4 MiB limit."
                    )
                    break

                if not raw_bytes:
                    tail = "; ".join(self.stderr_lines[-5:]) if self.stderr_lines else "no stderr"
                    self._fail_all_pending(
                        f"MCP server closed stdout unexpectedly ({strip_terminal_escapes(tail)})."
                    )
                    break

                line = raw_bytes.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                if len(self.observed_frames) < MAX_CAPTURED_LINES:
                    self.observed_frames.append(line)

                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    self._record_noise(line)
                    continue

                if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
                    self._record_noise(line)
                    continue

                # Server-initiated JSON-RPC notification (no id)
                if "method" in msg and ("id" not in msg or msg["id"] is None):
                    continue

                # Server-initiated JSON-RPC request
                if "method" in msg and "id" in msg and msg["id"] is not None:
                    req_id = msg["id"]
                    method = str(msg["method"])
                    if len(self._bg_tasks) < 64:
                        task = asyncio.create_task(self._handle_server_request(req_id, method))
                        self._bg_tasks.add(task)
                        task.add_done_callback(self._bg_tasks.discard)
                    continue

                msg_id = msg.get("id")
                if not isinstance(msg_id, int) or isinstance(msg_id, bool):
                    self._record_noise(f"[invalid JSON-RPC response id={msg_id!r}] {line[:200]}")
                    continue

                if "result" not in msg and "error" not in msg:
                    self._record_noise(
                        f"[malformed JSON-RPC response id={msg_id}: missing result and error]"
                    )
                    fut = self._pending.pop(msg_id, None)
                    if fut is not None and not fut.done():
                        fut.set_exception(
                            ProtocolError(
                                f"Malformed JSON-RPC response id={msg_id}: missing result and error"
                            )
                        )
                    continue

                # JSON-RPC response matched to a pending request
                fut = self._pending.pop(msg_id, None)
                if fut is None or fut.done():
                    self._record_noise(f"[unexpected/unmatched JSON-RPC response id={msg_id}]")
                    continue
                if "error" in msg and msg["error"] is not None:
                    err = msg["error"]
                    if isinstance(err, dict):
                        raw_code = err.get("code", -32603)
                        code = (
                            raw_code
                            if isinstance(raw_code, int) and not isinstance(raw_code, bool)
                            else -32603
                        )
                        err_msg = str(err.get("message", "Unknown JSON-RPC error"))
                        fut.set_exception(RpcError(code, err_msg, err.get("data")))
                    else:
                        fut.set_exception(
                            ProtocolError(f"Malformed JSON-RPC error object: {err!r}")
                        )
                else:
                    fut.set_result(msg.get("result"))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._fail_all_pending(f"Stdio reader failed: {exc}")

    async def _read_stderr(self) -> None:
        if self._proc is None or self._proc.stderr is None:
            return
        stderr = self._proc.stderr
        try:
            while True:
                try:
                    raw_bytes = await stderr.readline()
                except ValueError:
                    # Overlong stderr line (> 4 MiB): drain bounded chunks until LF/EOF.
                    drained = 0
                    while drained < MAX_LINE_BYTES * 2:
                        chunk = await stderr.read(65536)
                        if not chunk:
                            break
                        drained += len(chunk)
                        if b"\n" in chunk:
                            break
                    if len(self.stderr_lines) < MAX_CAPTURED_LINES:
                        self.stderr_lines.append("[truncated oversized stderr line > 4 MiB]")
                    continue

                if not raw_bytes:
                    break
                if len(self.stderr_lines) < MAX_CAPTURED_LINES:
                    text = raw_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                    if text:
                        self.stderr_lines.append(self._safe_text(text)[:500])
        except asyncio.CancelledError:
            raise
        except OSError:
            return

    async def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        if self._proc is None:
            raise ProtocolError("Stdio session not started")
        if self._proc.returncode is not None or (
            self._stdout_task is not None and self._stdout_task.done()
        ):
            raise ProtocolError("Stdio stdout stream is closed")
        req_id = self._next_id
        self._next_id += 1
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Any] = loop.create_future()
        self._pending[req_id] = fut

        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params

        try:
            await self._send_raw(payload)
            effective_timeout = timeout if timeout is not None else self._timeout
            return await asyncio.wait_for(fut, timeout=effective_timeout)
        except (TimeoutError, asyncio.TimeoutError) as exc:
            self._pending.pop(req_id, None)
            raise ProtocolError(
                f"Timed out after {timeout or self._timeout:.1f}s waiting for {method}"
            ) from exc
        except BaseException:
            self._pending.pop(req_id, None)
            raise

    async def notify(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> int | None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        try:
            await asyncio.wait_for(
                self._send_raw(payload),
                timeout=timeout if timeout is not None else self._timeout,
            )
        except (TimeoutError, asyncio.TimeoutError, OSError) as exc:
            raise ProtocolError(
                self._safe_text(f"Stdio notify {method} failed: {exc}")
            ) from exc
        return None

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._fail_all_pending("Stdio session closed")

        bg_tasks = list(self._bg_tasks)
        self._bg_tasks.clear()
        for task in bg_tasks:
            task.cancel()
        if bg_tasks:
            with contextlib.suppress(Exception):
                await asyncio.gather(*bg_tasks, return_exceptions=True)

        if self._proc is not None:
            if self._proc.stdin is not None:
                with contextlib.suppress(OSError):
                    self._proc.stdin.close()

            if self._proc.returncode is None:
                self._terminate_process_group()
                try:
                    await asyncio.wait_for(self._proc.wait(), timeout=0.6)
                except (TimeoutError, asyncio.TimeoutError):
                    self._terminate_process_group(force=True)
                    with contextlib.suppress(TimeoutError, asyncio.TimeoutError):
                        await asyncio.wait_for(self._proc.wait(), timeout=0.6)
            else:
                # Direct child already exited, yet grandchildren may still linger in PGID.
                self._terminate_process_group()

        for reader_task in (self._stdout_task, self._stderr_task):
            if reader_task is not None and not reader_task.done():
                reader_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, OSError):
                    await reader_task

    def _terminate_process_group(self, *, force: bool = False) -> None:
        if self._proc is None:
            return
        if sys.platform != "win32" and self._pgid is not None:
            try:
                own_pgid = os.getpgid(0)
                if self._pgid != own_pgid:
                    sig = signal.SIGKILL if force else signal.SIGTERM
                    os.killpg(self._pgid, sig)
                    return
            except (ProcessLookupError, PermissionError, OSError):
                pass
        if self._proc.returncode is not None:
            return
        try:
            if force:
                self._proc.kill()
            else:
                self._proc.terminate()
        except ProcessLookupError:
            pass
