"""Clean-room smoke of the real frozen app, wizard and MCP stdio.

Tests only a copied private build inside a temporary directory. The child
starts with no system Python in PATH and never touches the host's config.
"""

from __future__ import annotations

import asyncio
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
from urllib.request import Request, urlopen

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


ROOT = Path(__file__).resolve().parents[1]


def no_python_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = ""  # Exact executable paths; no python, pip or venv lookup.
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    env.pop("LD_LIBRARY_PATH", None)
    env.pop("DYLD_LIBRARY_PATH", None)
    env.pop("VIRTUAL_ENV", None)
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def request_json(url: str, *, body=None, csrf: str = "", port: int = 0) -> dict:
    headers = {"Accept": "application/json"}
    encoded = None
    if body is not None:
        encoded = json.dumps(body).encode("utf-8")
        headers.update({"Content-Type": "application/json", "X-Blazar-CSRF": csrf,
                        "Origin": f"http://127.0.0.1:{port}"})
    with urlopen(Request(url, data=encoded, headers=headers), timeout=2) as response:
        assert response.status == 200, response.status
        return json.loads(response.read())


def temporary_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def check_wizard(exe: Path, config: Path, env: dict[str, str]) -> None:
    port = temporary_port()
    process = subprocess.Popen(
        [str(exe), "--config", str(config), "wizard", "--no-browser", "--port", str(port)],
        cwd=exe.parent, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8",
    )
    try:
        for _ in range(80):
            if process.poll() is not None:
                stdout, stderr = process.communicate(timeout=5)
                raise AssertionError(f"Frozen wizard quit early: {process.returncode} {stdout} {stderr}")
            try:
                state = request_json(f"http://127.0.0.1:{port}/api/state")
                break
            except OSError:
                time.sleep(0.25)
        else:
            raise AssertionError("Frozen wizard did not serve local HTTP within 20 seconds")
        launch = state["launch"]
        assert launch["kind"] == "bundled", launch
        assert Path(launch["command"]) == exe.resolve(), launch
        assert launch["args_prefix"] == [], launch
        assert launch["cwd"] == str(exe.parent.resolve()), launch
        assert not config.exists(), "Read-only HTTP state must not create settings"
        base = f"http://127.0.0.1:{port}"
        preview = request_json(f"{base}/api/preview", body={
            "selection": {"topology": "local", "enabled_modules": ["core", "diagnostics"]},
            "revision": state["revision"],
        }, csrf=state["csrf"], port=port)
        assert preview["tool_count"] == 2, preview
        assert not config.exists(), "Preview must not persist any settings"
        accepted = request_json(f"{base}/api/apply", body={
            "ticket": preview["ticket"],
            "confirmation": "create-portable-local-settings", "replace_existing": False,
        }, csrf=state["csrf"], port=port)
        assert accepted["installed"] and config.is_file(), accepted
        verify = request_json(f"{base}/api/verify", body={}, csrf=state["csrf"], port=port)
        assert verify["tool_count"] == 2, verify
        print("FROZEN_GUI_HTTP_PASS")
    finally:
        process.terminate()
        try:
            process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=5)


async def check_stdio(exe: Path, config: Path, env: dict[str, str]) -> None:
    parameters = StdioServerParameters(
        command=str(exe), args=["--config", str(config), "mcp"], env=env,
    )
    async with stdio_client(parameters) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await asyncio.wait_for(session.initialize(), timeout=30)
            catalog = await asyncio.wait_for(session.list_tools(), timeout=20)
            assert sorted(tool.name for tool in catalog.tools) == ["portable_diagnostics", "portable_status"]
            result = await asyncio.wait_for(session.call_tool("portable_status", arguments={}), timeout=20)
            assert not result.isError, result
    print("FROZEN_MCP_PROTOCOL_PASS")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, default=ROOT / "dist" / "BLAZAR-Portable")
    options = parser.parse_args()
    filename = "BLAZAR-Portable.exe" if os.name == "nt" else "BLAZAR-Portable"
    built = options.bundle.resolve()
    assert (built / filename).is_file(), "Build the private bundle first"
    for name in ("LICENSE", "NOTICE"):
        assert (built / name).read_bytes() == (ROOT / name).read_bytes(), f"Missing or changed project notice: {name}"
    print("BUNDLE_PROJECT_LICENSE_NOTICES_PASS")
    with tempfile.TemporaryDirectory(prefix="blazar-bundle-clean-") as temp:
        directory = Path(temp) / "Portable test with spaces"
        shutil.copytree(built, directory, symlinks=False)
        exe = directory / filename
        env = no_python_env()
        checked = subprocess.run([str(exe), "--package-check"], env=env, cwd=directory,
                                 capture_output=True, text=True, encoding="utf-8", timeout=90)
        assert checked.returncode == 0, (checked.returncode, checked.stdout, checked.stderr)
        receipt = json.loads(checked.stdout)
        assert receipt["ok"] and receipt["frozen"] and receipt["core_tools"] == 1, receipt
        assert receipt["launch"]["command"] == str(exe.resolve()), receipt
        assert receipt["resources"] == "PASS", receipt
        print("FROZEN_NO_PYTHON_PATH_PASS")
        tunnel = subprocess.run([str(exe), "--tunnel-supervisor", "--help"],
                                env=env, cwd=directory, capture_output=True,
                                text=True, encoding="utf-8", timeout=30)
        assert tunnel.returncode == 0, (tunnel.returncode, tunnel.stdout, tunnel.stderr)
        assert "BLAZAR profile tunnel supervisor" in tunnel.stdout, tunnel.stdout
        assert "watchdog" in tunnel.stdout and "--config" in tunnel.stdout, tunnel.stdout
        print("FROZEN_TUNNEL_ENTRYPOINT_NO_PYTHON_PATH_PASS")
        settings = Path(temp) / "settings-private-test.json"
        check_wizard(exe, settings, env)
        asyncio.run(check_stdio(exe, settings, env))
        assert settings.is_file(), "Only test settings created by explicit HTTP consent"
    print("PORTABLE_BUNDLE_ACCEPTED")


if __name__ == "__main__":
    main()
