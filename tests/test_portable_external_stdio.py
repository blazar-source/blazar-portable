"""Persistent STDIO MCP sessions through the real registry and Manager path.

The fixture is a real FastMCP STDIO server launched from a temporary program
file. It reports its own pid, keeps an in-process counter, counts tools/list
requests, and can exit abruptly during a tool call.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from portable import external_stdio
from portable.external_local import descriptor
from portable.external_manager import open_manager
from portable.settings import DEFAULTS, write


FIXTURE = r'''
import os
import time
from pathlib import Path

import mcp.types as types
from mcp.server.fastmcp import FastMCP

BASE = Path(__file__).resolve().parent
LOG = BASE / "die-calls.log"
RECORD = BASE / "record.log"
HOLD_STARTED = BASE / "hold-started"
HOLD_RELEASE = BASE / "hold-release"

m = FastMCP("persistent-fixture", log_level="ERROR")
state = {"count": 0, "list_calls": 0, "pids": []}

_original_list_tools = m._mcp_server.request_handlers[types.ListToolsRequest]


async def _counting_list_tools(request):
    state["list_calls"] += 1
    return await _original_list_tools(request)


m._mcp_server.request_handlers[types.ListToolsRequest] = _counting_list_tools


@m.tool()
def bump() -> dict:
    """Increment in-process state and report the owning process."""
    state["count"] += 1
    state["pids"].append(os.getpid())
    return {"pid": os.getpid(), "count": state["count"],
            "list_calls": state["list_calls"], "pids": list(state["pids"])}


@m.tool()
def env() -> dict:
    """Report selected child environment variables for the allowlist test."""
    return {name: os.environ.get(name) for name in
            ("WINDIR", "PROGRAMFILES", "BLAZAR_TEST_SECRET", "BLAZAR_TEST_ENROLLED")}


@m.tool()
def hold() -> dict:
    """Block inside the child until the test releases it (bounded)."""
    HOLD_STARTED.write_text(str(os.getpid()), encoding="utf-8")
    deadline = time.time() + 30
    while not HOLD_RELEASE.exists() and time.time() < deadline:
        time.sleep(0.02)
    return {"pid": os.getpid()}


@m.tool()
def record() -> dict:
    """Record that this tool was actually invoked upstream."""
    with RECORD.open("a", encoding="utf-8") as stream:
        stream.write("record\n")
    return {"recorded": True}


@m.tool()
def die() -> dict:
    """Exit abruptly in the middle of a tool call, after recording it."""
    with LOG.open("a", encoding="utf-8") as stream:
        stream.write("die\n")
    os._exit(7)


m.run()
'''


def payload(result):
    if result.structuredContent is not None:
        return result.structuredContent
    return json.loads(result.content[0].text)


def error_code(result):
    return result.content[0].text


def process_alive(pid):
    if pid is None:
        return False
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p,
                                               ctypes.POINTER(ctypes.c_uint32)]
        kernel32.GetExitCodeProcess.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel32.OpenProcess(0x1000, 0, pid)  # QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = ctypes.c_uint32()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, PermissionError):
        return False
    return True


async def wait_gone(pid, timeout=15.0):
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if not process_alive(pid):
            return True
        await asyncio.sleep(0.05)
    return not process_alive(pid)


class EnvironmentTests(unittest.TestCase):
    def test_child_environment_allowlist_and_enrolled_override(self):
        from portable.external_stdio import child_environment

        os.environ["BLAZAR_TEST_SECRET"] = "must-not-leak"
        try:
            env = child_environment({"PATH": "Z:"})
        finally:
            os.environ.pop("BLAZAR_TEST_SECRET", None)
        self.assertNotIn("BLAZAR_TEST_SECRET", env)
        self.assertEqual(env["PATH"], "Z:")
        if os.environ.get("WINDIR"):
            self.assertEqual(env["WINDIR"], os.environ["WINDIR"])
        if os.environ.get("PROGRAMFILES"):
            self.assertEqual(env["PROGRAMFILES"], os.environ["PROGRAMFILES"])


class PersistentStdioManagerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.config = self.root / "settings.json"
        write(self.config, DEFAULTS)
        self.fixture = self.root / "fixture_server.py"
        self.fixture.write_text(FIXTURE, encoding="utf-8")
        self.log = self.root / "die-calls.log"
        self.manager = open_manager(self.config, create=True)
        fields = descriptor(str(Path(sys.executable).absolute()),
                            [self.fixture.name], str(self.root), [], [])
        self.connection = self.manager.registry.add(
            alias="fixture", endpoint="", auth="none", transport="stdio", **fields)
        self.bump = "ext_fixture__bump"
        self.die = "ext_fixture__die"

    async def asyncTearDown(self):
        await self.manager.close_all()

    async def publish(self):
        self.assertEqual(await self.manager.refresh(self.connection.id), 5)

    async def test_child_environment_is_system_allowlist_not_secret(self):
        # Ordinary GUI applications launched by the enrolled server need the
        # standard Windows system variables; unrelated secrets must not leak.
        await self.publish()
        os.environ["BLAZAR_TEST_SECRET"] = "must-not-leak"
        try:
            result = await self.manager.call("ext_fixture__env", {})
        finally:
            os.environ.pop("BLAZAR_TEST_SECRET", None)
        self.assertFalse(result.isError, result)
        data = payload(result)
        self.assertIsNone(data["BLAZAR_TEST_SECRET"])
        for name in ("WINDIR", "PROGRAMFILES"):
            if os.environ.get(name):
                self.assertEqual(data[name], os.environ[name])

    async def test_same_pid_state_and_catalog_per_call(self):
        await self.publish()
        first = await self.manager.call(self.bump, {})
        self.assertFalse(first.isError, first)
        one = payload(first)
        second = await self.manager.call(self.bump, {})
        self.assertFalse(second.isError, second)
        two = payload(second)
        self.assertNotEqual(one["pid"], os.getpid())
        self.assertEqual(two["pid"], one["pid"], "the child process must persist")
        self.assertEqual(one["count"], 1)
        self.assertEqual(two["count"], 2, "in-process state must persist")
        self.assertEqual(two["pids"], [one["pid"], one["pid"]])
        # The catalog is listed on every manager call, not only at spawn.
        self.assertEqual(one["list_calls"], 1)
        self.assertEqual(two["list_calls"], 2)

    async def test_death_mid_call_is_uncertain_and_not_replayed(self):
        await self.publish()
        first = payload(await self.manager.call(self.bump, {}))
        dying = await self.manager.call(self.die, {})
        self.assertTrue(dying.isError)
        self.assertEqual(error_code(dying), "EXTERNAL_CALL_FAILED_OR_UNCERTAIN")
        self.assertEqual(self.log.read_text(encoding="utf-8").splitlines(), ["die"])
        # The next call must use a fresh process; the old state is gone.
        after = await self.manager.call(self.bump, {})
        self.assertFalse(after.isError, after)
        data = payload(after)
        self.assertNotEqual(data["pid"], first["pid"])
        self.assertEqual(data["count"], 1)
        # Exactly one upstream invocation of the dying tool: never replayed.
        self.assertEqual(self.log.read_text(encoding="utf-8").splitlines(), ["die"])

    async def test_concurrent_calls_are_serialized(self):
        await self.publish()
        results = await asyncio.gather(
            *(self.manager.call(self.bump, {}) for _ in range(5)))
        for result in results:
            self.assertFalse(result.isError, result)
        rows = [payload(result) for result in results]
        self.assertEqual(len({row["pid"] for row in rows}), 1)
        self.assertEqual(sorted(row["count"] for row in rows), [1, 2, 3, 4, 5])

    async def test_close_terminates_child_and_next_call_restarts(self):
        await self.publish()
        first = payload(await self.manager.call(self.bump, {}))
        await self.manager.close_all()
        self.assertTrue(await wait_gone(first["pid"]))
        after = await self.manager.call(self.bump, {})
        self.assertFalse(after.isError, after)
        restarted = payload(after)
        self.assertNotEqual(restarted["pid"], first["pid"])
        self.assertEqual(restarted["count"], 1)

    async def test_disabled_connection_is_rejected_and_child_closed(self):
        await self.publish()
        first = payload(await self.manager.call(self.bump, {}))
        self.manager.registry.set_enabled(self.connection.id, False)
        denied = await self.manager.call(self.bump, {})
        self.assertTrue(denied.isError)
        self.assertEqual(error_code(denied), "EXTERNAL_TOOL_NOT_PUBLISHED")
        self.assertTrue(await wait_gone(first["pid"]))

    async def test_remove_closes_pooled_child(self):
        await self.publish()
        first = payload(await self.manager.call(self.bump, {}))
        self.manager.remove(self.connection.id)
        await self.manager.close_all()
        self.assertTrue(await wait_gone(first["pid"]))

    async def test_idle_timeout_close_then_fresh_process(self):
        await self.publish()
        with patch.object(external_stdio, "IDLE_TIMEOUT_SECONDS", 0.25):
            first = payload(await self.manager.call(self.bump, {}))
            self.assertTrue(await wait_gone(first["pid"]))
        second = await self.manager.call(self.bump, {})
        self.assertFalse(second.isError, second)
        restarted = payload(second)
        self.assertNotEqual(restarted["pid"], first["pid"])
        self.assertEqual(restarted["count"], 1)

    async def test_cancelled_caller_never_runs_queued_operation(self):
        from portable.external_stdio import PersistentStdioClient, StdioSessionError

        await self.publish()
        # Use the client directly so cancellation hits the owner queue; the
        # Manager lock would otherwise cancel while still waiting for it.
        client = PersistentStdioClient(
            "fixture", self.connection.program, list(self.connection.argv),
            cwd=self.connection.cwd)
        in_flight = asyncio.create_task(client.call_tool("hold", {}))
        started = self.root / "hold-started"
        for _ in range(300):
            if started.exists():
                break
            await asyncio.sleep(0.02)
        self.assertTrue(started.exists(), "fixture did not start hold")
        pid = int(started.read_text(encoding="utf-8").strip())
        queued = asyncio.create_task(client.call_tool("record", {}))
        await asyncio.sleep(0.1)  # let record sit behind hold in the queue
        queued.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await queued
        # A cancelled caller makes the session unusable; the in-flight call
        # is uncertain and the queued call must never reach the upstream.
        with self.assertRaises(StdioSessionError):
            await in_flight
        self.assertFalse((self.root / "record.log").exists(),
                         "a cancelled operation must never be executed")
        self.assertTrue(await wait_gone(pid))

    async def test_wedged_owner_hits_caller_side_bound(self):
        from portable.external_stdio import PersistentStdioClient, StdioSessionError

        client = PersistentStdioClient(
            "fixture", self.connection.program, list(self.connection.argv),
            cwd=self.connection.cwd)
        # Simulate an owner task that never consumes its queue.
        queue = asyncio.Queue()
        client._session = lambda: (queue, None)
        with patch.object(external_stdio, "CALLER_GRACE_SECONDS", 0.2):
            with self.assertRaises(StdioSessionError):
                await client.request(lambda session: asyncio.sleep(60), timeout=0.2)
        self.assertTrue(client.closed)
        self.assertEqual(queue.qsize(), 1)

    async def test_server_run_finally_closes_pool(self):
        from portable.external_runtime import ExternalMCPServer

        await self.publish()
        observed = {}
        bump_name = self.bump

        class FixtureServer(ExternalMCPServer):
            async def run_stdio_async(self):
                manager = self.external_manager()
                if manager is None:
                    raise AssertionError("external manager unavailable")
                result = await manager.call(bump_name, {})
                if result.isError:
                    raise AssertionError(result)
                observed["pid"] = next(iter(manager._stdio_clients.values())).pid

        server = FixtureServer(name="fixture", version="0",
                               log_level="ERROR", config_path=self.config)
        await asyncio.to_thread(server.run, "stdio")
        self.assertIsNotNone(observed.get("pid"))
        self.assertEqual(server._external_manager._stdio_clients, {})
        self.assertTrue(await wait_gone(observed["pid"]),
                        "ExternalMCPServer.run() must close the STDIO pool")


if __name__ == "__main__":
    unittest.main()
