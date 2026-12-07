"""Frozen local MCP + real Native Messaging byte transfer; synthetic files only.

No normal Chrome profile, registered extension, external website or owner
credentials are used. The native peer is a test fixture, not a provider.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from portable import chrome_native as native
from portable.settings import write, read


async def run(binary, workspace_parent):
    with tempfile.TemporaryDirectory(prefix="blazar-wide-native-",
                                     dir=Path.home() / "Documents") as base_name:
        with tempfile.TemporaryDirectory(prefix="blazar-wide-files-",
                                         dir=workspace_parent) as file_name:
            base = Path(base_name).resolve()
            work = Path(file_name).resolve()
            config = base / "settings" / "settings.json"
            appdata = base / "appdata"
            mailbox = appdata / "Blazar" / "ChromeBridge"
            settings = {"schema_version": 1, "topology": "local",
                        "enabled_modules": ["core", "chrome"],
                        "permissions": {"allowed_roots": [],
                                        "chrome_file_access": "user_files"}}
            write(config, settings)
            native.provision_root(mailbox, config)
            env = {**os.environ, "LOCALAPPDATA": str(appdata)}
            payload = bytes(range(256)) * 1025
            file = work / "fixture.rpp"
            file.write_bytes(payload)
            protected = work / "credentials.txt"
            protected.write_bytes(b"synthetic denied credential fixture")
            proc = subprocess.Popen([str(binary), native.ORIGIN], env=env,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)

            def exchange(msg):
                native.write_frame(proc.stdin, msg)
                response = native.read_frame(proc.stdout)
                if response is None:
                    raise RuntimeError("Frozen native host exited")
                return response

            try:
                assert exchange({"type": "poll"}) == {"type": "idle"}
                parameters = StdioServerParameters(command=str(binary),
                    args=["--config", str(config), "mcp"], env=env)
                async with stdio_client(parameters) as (reader, writer):
                    async with ClientSession(reader, writer) as session:
                        await session.initialize()
                        tools = (await session.list_tools()).tools
                        assert len(tools) == 13
                        async def call(name, args):
                            result = await session.call_tool(name, args)
                            assert not result.isError, name
                            return result.structuredContent or json.loads(result.content[0].text)
                        args = {"tab_id": 7, "selector": "#file", "path": str(file),
                                "expected_origin": "https://example.org"}
                        queued = await call("chrome_upload", args)
                        assert queued["ok"], queued
                        request = exchange({"type": "poll"})
                        ident = queued["transfer_id"]
                        assert request["id"] == ident
                        meta = request["request"]["args"]
                        assert meta["name"] == file.name and meta["size"] == len(payload)
                        assert "path" not in meta
                        data = bytearray()
                        for seq in range(10):
                            frame = exchange({"type": "upload_next", "id": ident, "seq": seq})
                            assert frame["type"] == "upload_chunk" and frame["seq"] == seq
                            data.extend(base64.b64decode(frame["data"], validate=True))
                            if frame["eof"]:
                                break
                        assert bytes(data) == payload
                        assert exchange({"type": "result", "id": ident, "result": {
                            "ok": True, "state": "selected", "bytes": len(data),
                            "selection_only": True}}) == {"type": "ack"}
                        receipt = await call("chrome_transfer_status", {"transfer_id": ident})
                        assert receipt["state"] == "selected"
                        denied = await call("chrome_upload", {**args, "path": str(protected)})
                        assert not denied["ok"] and denied["execution_state"] == "not_submitted"
                        revoked = read(config)
                        revoked["permissions"]["chrome_file_access"] = "workspaces"
                        write(config, revoked)
                        denied = await call("chrome_upload", args)
                        assert not denied["ok"]
                        assert exchange({"type": "poll"}) == {"type": "idle"}
                proc.stdin.close()
                assert proc.wait(timeout=10) == 0
                print("FROZEN_USER_FILES_NATIVE_PASS", len(payload),
                      "outside_roots=pass protected=denied revoked=denied",
                      "sha256=" + hashlib.sha256(payload).hexdigest(),
                      "config_drive=" + base.drive, "file_drive=" + work.drive)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=10)
                for stream in (proc.stdin, proc.stdout):
                    stream.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--workspace-parent", required=True, type=Path)
    options = parser.parse_args()
    asyncio.run(asyncio.wait_for(run(options.exe.resolve(strict=True),
        options.workspace_parent.resolve(strict=True)), timeout=70))
