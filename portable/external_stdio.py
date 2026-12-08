"""Persistent STDIO MCP client for the Portable External MCP Manager.

One child process is owned by one dedicated asyncio task. Every pipe read and
write happens inside that task, never split across tasks (anyio/MCP SDK task
scopes are exactly why this client speaks newline-delimited JSON-RPC directly
with ``asyncio.create_subprocess_exec``). Callers submit a coroutine factory
plus a deadline into an ``asyncio.Queue`` and await a future; the owner task
executes one operation at a time.

That ownership preserves upstream in-process state between tool calls: a
local MCP server such as Windows-MCP resolves UI Automation element ids from
a tree cached in its own process, so re-spawning a child per call loses them.

There is no replay. A timeout, EOF, protocol desync or any other transport
failure kills the child, fails the pending operation with a fixed local
error, and ends the owner task. The next submitted operation starts a fresh
child process.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import subprocess
from typing import Any, Awaitable, Callable, TypeVar

from mcp.client.stdio import get_default_environment
from mcp.types import CallToolResult, ListToolsResult, Tool

from . import VERSION
from .external_mcp import public_tool_name

PROTOCOL_VERSION = "2025-11-25"
MAX_LINE = 8 * 1024 * 1024
IDLE_TIMEOUT_SECONDS = 900.0
TERMINATE_TIMEOUT_SECONDS = 3.0
DEFAULT_CALL_TIMEOUT = 60.0
# Extra time a caller waits beyond the deadline it handed to the owner task
# before declaring the owner wedged and killing the session.
CALLER_GRACE_SECONDS = 5.0
CLIENT_NAME = "blazar-portable-external-manager"

# The MCP SDK's default child environment lacks several non-secret Windows
# variables that ordinary GUI applications need (PowerShell ISE, Office and
# other shell-integrated programs fail to create a window without them). The
# owner-enrolled program already runs with the owner's OS permissions; this is
# a fixed system-variable allowlist, never the manager's whole environment, so
# unrelated secrets are still not inherited. Enrolled environment variables
# override these values on top.
STANDARD_SYSTEM_ENV = (
    "WINDIR", "COMSPEC", "SYSTEMDRIVE", "PROGRAMFILES", "PROGRAMFILES(X86)",
    "PROGRAMW6432", "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)",
    "COMMONPROGRAMW6432", "PROGRAMDATA", "ALLUSERSPROFILE", "PUBLIC",
    "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER",
    "OS", "COMPUTERNAME", "USERDOMAIN", "LOGONSERVER", "SESSIONNAME",
    "HOMEDRIVE", "HOMEPATH",
)


def child_environment(enrolled: dict[str, str] | None = None) -> dict[str, str]:
    """Default MCP environment + standard Windows system variables + enrolled."""
    env = dict(get_default_environment())
    for name in STANDARD_SYSTEM_ENV:
        value = os.environ.get(name)
        if value is not None:
            env[name] = value
    if enrolled:
        env.update(enrolled)
    return env

T = TypeVar("T")


class StdioSessionError(RuntimeError):
    """Fixed local error. Never carries raw transport or provider detail.

    The manager maps this to EXTERNAL_CALL_FAILED_OR_UNCERTAIN. The operation
    must not be retried: the child may have executed it before the failure.
    """


class StdioRpcError(RuntimeError):
    """The upstream answered this request with a JSON-RPC error."""


class _TransportFailure(Exception):
    """Internal fatal transport/protocol state; the child must be killed."""


class PersistentStdioClient:
    """A single owner task and (lazily) one child process per generation."""

    def __init__(self, alias: str, executable: Path, args: list[str], *,
                 env: dict[str, str] | None = None, cwd: Path | None = None,
                 timeout: float = DEFAULT_CALL_TIMEOUT):
        public_tool_name(alias, "probe")
        self.alias = alias
        self.executable = Path(executable)
        self.args = list(args)
        self.env = dict(env) if env is not None else None
        self.cwd = Path(cwd) if cwd is not None else None
        self.timeout = timeout
        # Identity snapshot of the enrollment this child was launched for.
        self.connection = None
        self.environment: dict[str, str] = {}

        self._task: asyncio.Task | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._queue: asyncio.Queue | None = None
        self._proc = None
        self._stdin = None
        self._stdout = None
        self._next_id = 1
        self._closed = False
        self._retiring = False
        self._catalog: dict[str, Tool] = {}

    @property
    def pid(self) -> int | None:
        proc = self._proc
        return proc.pid if proc is not None else None

    @property
    def loop(self) -> asyncio.AbstractEventLoop | None:
        return self._loop

    @property
    def closed(self) -> bool:
        return self._closed

    # ---- caller-facing API -------------------------------------------------

    async def list_tools(self, cursor: str | None = None) -> ListToolsResult:
        return await self.request(lambda client: client._list_tools_in_task(cursor))

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
        return await self.request(lambda client: client._call_tool_in_task(name, arguments))

    async def refresh(self) -> dict[str, Tool]:
        """List the whole catalog under the same alias rules as ExternalSession."""
        catalog = await self.request(lambda client: client._refresh_in_task())
        self._catalog = {key: value.model_copy(deep=True) for key, value in catalog.items()}
        return {key: value.model_copy(deep=True) for key, value in self._catalog.items()}

    async def call(self, public_name: str, arguments: dict[str, Any]) -> CallToolResult:
        """Duck-compatible with ExternalSession.call; uses the last refresh."""
        if public_name not in self._catalog:
            raise ValueError("Tool not present in the discovered catalog")
        if not isinstance(arguments, dict):
            raise ValueError("Tool arguments must be an object")
        return await self.call_tool(self._catalog[public_name].name, arguments)

    async def request(self, operation: Callable[["PersistentStdioClient"], Awaitable[T]],
                      *, timeout: float | None = None) -> T:
        """Queue one operation for the owner task and await its result."""
        if self._closed:
            raise StdioSessionError()
        loop = asyncio.get_running_loop()
        queue, _task = self._session()
        future: asyncio.Future = loop.create_future()
        limit = self.timeout if timeout is None else timeout
        queue.put_nowait((operation, loop.time() + limit, future))
        try:
            # The owner enforces the per-operation deadline; this caller-side
            # bound also covers an owner wedged before it started the job.
            return await asyncio.wait_for(future, limit + CALLER_GRACE_SECONDS)
        except asyncio.TimeoutError:
            # The operation may still be queued or in flight. Kill the child
            # rather than let it run after the caller has given up.
            self.request_close()
            raise StdioSessionError() from None
        except asyncio.CancelledError:
            # CANCELLED is not TIMEOUT: the caller is gone, but a queued or
            # in-flight Click/Type must never execute later under a dead
            # request. The child may already have received it, so terminate
            # the session and never replay.
            self.request_close()
            raise

    async def aclose(self) -> None:
        """Stop the owner task and terminate the child; safe in the owner loop."""
        self._closed = True
        task = self._task
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            except Exception:
                pass
        elif self._proc is not None:
            # No owner task (for example after a fatal transport failure) but
            # a pipe may still be referenced; terminate defensively.
            await self._terminate_child()
        self._queue = None

    def request_close(self) -> None:
        """Best-effort close from synchronous code or another thread."""
        self._closed = True
        task = self._task
        loop = self._loop
        if task is None or task.done() or loop is None or loop.is_closed():
            self._kill_now()
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None

        def schedule() -> None:
            try:
                asyncio.ensure_future(self.aclose())
            except Exception:
                self._kill_now()

        if running is loop:
            schedule()
        else:
            try:
                loop.call_soon_threadsafe(schedule)
            except RuntimeError:
                self._kill_now()

    # ---- owner task --------------------------------------------------------

    def _session(self) -> tuple[asyncio.Queue, asyncio.Task]:
        task = self._task
        if task is not None and not task.done() and not self._retiring:
            assert self._queue is not None
            return self._queue, task
        self._retiring = False
        self._queue = asyncio.Queue()
        task = asyncio.get_running_loop().create_task(self._run(self._queue))
        self._task = task
        return self._queue, task

    async def _run(self, queue: asyncio.Queue) -> None:
        self._loop = asyncio.get_running_loop()
        try:
            if self._closed:
                return
            try:
                await self._start_child()
            except asyncio.CancelledError:
                raise
            except Exception:
                return
            while True:
                try:
                    item = await asyncio.wait_for(
                        queue.get(), timeout=max(IDLE_TIMEOUT_SECONDS, 0.001))
                except asyncio.TimeoutError:
                    if not queue.empty():
                        # An operation arrived exactly at the idle boundary;
                        # never drop it on the floor.
                        continue
                    return
                if item is None:
                    return
                if await self._run_job(item):
                    return
        except asyncio.CancelledError:
            raise
        except Exception:
            return
        finally:
            self._retiring = True
            if self._task is asyncio.current_task():
                self._task = None
            await self._terminate_child()
            self._fail_pending(queue)

    async def _run_job(self, item) -> bool:
        operation, deadline, future = item
        if future.done():
            # The caller was cancelled before this queued operation started;
            # never execute it (no Click/Type after a dead request).
            return False
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            self._fail(future, StdioSessionError())
            return True
        try:
            value = await asyncio.wait_for(operation(self), remaining)
        except asyncio.TimeoutError:
            self._fail(future, StdioSessionError())
            return True
        except _TransportFailure:
            self._fail(future, StdioSessionError())
            return True
        except asyncio.CancelledError:
            self._fail(future, StdioSessionError())
            raise
        except Exception as exc:
            self._fail(future, exc)
            return False
        if not future.done():
            future.set_result(value)
        return False

    @staticmethod
    def _fail(future: asyncio.Future, exc: BaseException) -> None:
        if future.done():
            return
        future.set_exception(exc)
        # Mark retrieved: the caller may already be gone (cancelled task).
        try:
            future.exception()
        except Exception:
            pass

    def _fail_pending(self, queue: asyncio.Queue) -> None:
        while True:
            try:
                item = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            if item is None:
                continue
            future = item[2]
            self._fail(future, StdioSessionError())

    # ---- child process -----------------------------------------------------

    async def _start_child(self) -> None:
        env = child_environment(self.env)
        options: dict[str, Any] = {}
        if os.name == "nt":
            # Same contract as the MCP SDK Windows launcher: never flash a
            # console window for a locally enrolled STDIO server.
            options["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self._proc = await asyncio.create_subprocess_exec(
            str(self.executable), *self.args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            env=env,
            cwd=str(self.cwd) if self.cwd is not None else None,
            limit=MAX_LINE + 64,
            **options,
        )
        self._stdin = self._proc.stdin
        self._stdout = self._proc.stdout
        self._next_id = 1
        await asyncio.wait_for(self._initialize_in_task(), self.timeout)

    async def _terminate_child(self) -> None:
        proc = self._proc
        self._proc = None
        self._stdin = None
        self._stdout = None
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
        except Exception:
            pass
        try:
            await asyncio.wait_for(proc.wait(), TERMINATE_TIMEOUT_SECONDS)
            return
        except (asyncio.TimeoutError, OSError):
            pass
        try:
            proc.terminate()
        except (ProcessLookupError, OSError):
            return
        try:
            await asyncio.wait_for(proc.wait(), TERMINATE_TIMEOUT_SECONDS)
            return
        except (asyncio.TimeoutError, OSError):
            pass
        try:
            proc.kill()
        except (ProcessLookupError, OSError):
            return
        try:
            await asyncio.wait_for(proc.wait(), TERMINATE_TIMEOUT_SECONDS)
        except (asyncio.TimeoutError, OSError):
            pass

    def _kill_now(self) -> None:
        proc = self._proc
        self._proc = None
        self._stdin = None
        self._stdout = None
        if proc is None:
            return
        try:
            proc.kill()
        except (ProcessLookupError, OSError):
            pass
        except Exception:
            pass

    # ---- protocol (owner task only) ----------------------------------------

    async def _initialize_in_task(self) -> None:
        result = await self._request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": CLIENT_NAME, "version": VERSION},
        })
        if not isinstance(result, dict):
            raise _TransportFailure()
        version = result.get("protocolVersion")
        if not isinstance(version, str) or not version:
            # The server must negotiate a version; in-process state is reused
            # across calls, so a silent downgrade is not trusted.
            raise _TransportFailure()
        await self._write({"jsonrpc": "2.0", "method": "notifications/initialized"})

    async def _refresh_in_task(self) -> dict[str, Tool]:
        catalog: dict[str, Tool] = {}
        original_names: set[str] = set()
        cursors: set[str] = set()
        cursor = None
        for _ in range(1000):
            page = await self._list_tools_in_task(cursor)
            for tool in page.tools:
                public = public_tool_name(self.alias, tool.name)
                if tool.name in original_names or public in catalog:
                    raise ValueError("Duplicate upstream tool name")
                original_names.add(tool.name)
                catalog[public] = tool.model_copy(deep=True)
            cursor = page.nextCursor
            if cursor is None:
                return catalog
            if cursor in cursors:
                raise ValueError("Upstream catalog pagination cycle")
            cursors.add(cursor)
        raise ValueError("Upstream catalog pagination limit reached")

    async def _list_tools_in_task(self, cursor: str | None = None) -> ListToolsResult:
        params = {} if cursor is None else {"cursor": cursor}
        result = await self._request("tools/list", params)
        try:
            return ListToolsResult.model_validate(result)
        except Exception:
            raise _TransportFailure() from None

    async def _call_tool_in_task(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
        result = await self._request("tools/call", {"name": name, "arguments": arguments})
        try:
            return CallToolResult.model_validate(result)
        except Exception:
            raise _TransportFailure() from None

    async def _request(self, method: str, params: dict[str, Any]) -> Any:
        if self._proc is None or self._stdin is None:
            raise _TransportFailure()
        request_id = self._next_id
        self._next_id += 1
        await self._write({"jsonrpc": "2.0", "id": request_id,
                           "method": method, "params": params})
        while True:
            reply = await self._read()
            if "method" in reply:
                await self._answer(reply)
                continue
            if "id" not in reply or ("result" not in reply and "error" not in reply):
                raise _TransportFailure()
            if reply["id"] != request_id:
                # A response for another request means the stream is
                # desynchronized and cannot be trusted for this operation.
                raise _TransportFailure()
            if "error" in reply:
                raise StdioRpcError()
            return reply["result"]

    async def _answer(self, message: dict[str, Any]) -> None:
        if "id" not in message:
            return  # notification from the server: ignored by design
        await self._write({
            "jsonrpc": "2.0", "id": message["id"],
            "error": {"code": -32601, "message": "Method not found"},
        })

    async def _write(self, message: dict[str, Any]) -> None:
        writer = self._stdin
        if writer is None:
            raise _TransportFailure()
        data = (json.dumps(message, ensure_ascii=False, separators=(",", ":"),
                           allow_nan=False) + "\n").encode("utf-8")
        if len(data) > MAX_LINE + 1:
            raise ValueError("MCP stdio message too large")
        try:
            writer.write(data)
            await writer.drain()
        except (BrokenPipeError, ConnectionResetError, OSError):
            raise _TransportFailure() from None

    async def _read(self) -> dict[str, Any]:
        reader = self._stdout
        if reader is None:
            raise _TransportFailure()
        try:
            line = await reader.readline()
        except (ValueError, asyncio.LimitOverrunError, OSError):
            raise _TransportFailure() from None
        if not line or not line.endswith(b"\n"):
            raise _TransportFailure()
        if len(line) - 1 > MAX_LINE:
            raise _TransportFailure()
        try:
            message = json.loads(line[:-1].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise _TransportFailure() from None
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            raise _TransportFailure()
        return message
