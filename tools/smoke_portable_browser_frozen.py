"""Real frozen Browser module smoke in a disposable directory, without Python/Node/npm on PATH."""
from __future__ import annotations
import asyncio
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, build_opener, ProxyHandler
from urllib.error import HTTPError
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from smoke_portable_binary import temporary_port
from smoke_portable_browser import result_data

ROOT=Path(__file__).resolve().parents[1]
TOOLS={"portable_status","browser_status","browser_sessions","browser_start",
       "browser_navigate","browser_snapshot","browser_action","browser_screenshot","browser_close"}

def request(base,path,body=None,csrf=None):
    headers={"Accept":"application/json"}
    if body is not None:
        headers.update({"Content-Type":"application/json","Origin":base,"X-Blazar-CSRF":csrf})
    req=Request(base+path, data=None if body is None else json.dumps(body).encode(),headers=headers)
    try:
        with build_opener(ProxyHandler({})).open(req,timeout=90 if body is not None else 3) as r:
            return json.loads(r.read())
    except HTTPError as exc:
        if body is not None:
            detail = exc.read(4096).decode("utf-8", errors="replace")
            raise RuntimeError(f"Frozen wizard {path}: HTTP {exc.code}: {detail}") from exc
        raise

def setup(exe,config,env):
    port=temporary_port()
    base=f"http://127.0.0.1:{port}"
    proc=subprocess.Popen([str(exe),"--config",str(config),"wizard","--no-browser","--port",str(port)],
                          env=env,cwd=exe.parent,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        for _ in range(60):
            if proc.poll() is not None:
                raise RuntimeError("Frozen wizard exited early")
            try:
                state=request(base,"/api/state")
                break
            except OSError:time.sleep(.3)
        else:raise RuntimeError("Frozen wizard unavailable")
        plan=request(base,"/api/preview",{"selection":{"topology":"local","enabled_modules":["core","browser"]},
             "revision":state["revision"]},state["csrf"])
        assert set(plan["tools"])==TOOLS and not config.exists(),plan
        root=config.parent/(config.name+".browser")
        assert not root.exists()
        print("FROZEN_BROWSER_PREVIEW_PASS",flush=True)
        accepted=request(base,"/api/apply",{"ticket":plan["ticket"],
                 "confirmation":"create-portable-local-settings","replace_existing":False},state["csrf"])
        assert accepted["installed"] and set(accepted["tools"])==TOOLS,accepted
        receipt=json.loads((root/"portable-browser.json").read_text(encoding="utf-8"))
        assert receipt["dependency_mode"]=="bundled",receipt
        assert (root/"browser-worker/node.exe").is_file()
        print("FROZEN_BROWSER_OFFLINE_PROVISION_PASS",flush=True)
    finally:
        proc.terminate()
        try:proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:proc.kill();proc.communicate(timeout=5)

async def test_protocol(exe,config,env):
    args=["--config",str(config),"mcp"]
    parameters=StdioServerParameters(command=str(exe),args=args,env=env,cwd=str(exe.parent))
    async with stdio_client(parameters) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await asyncio.wait_for(session.initialize(),timeout=30)
            assert {t.name for t in (await session.list_tools()).tools}==TOOLS
            status=result_data(await session.call_tool("browser_status",{}))
            assert status["state"]=="READY",status
            print("FROZEN_BROWSER_MCP_READY_PASS",flush=True)
            rejected=result_data(await session.call_tool("browser_start",{
                "url":"https://example.org/","profile":"not-provisioned-fixture"}))
            assert not rejected["ok"] and rejected["error"]=="browser start failed: profile_validation (operation_failed)",rejected
            print("FROZEN_BROWSER_PROFILE_FAILURE_DIAGNOSTIC_PASS",flush=True)
            started=result_data(await session.call_tool("browser_start",{"url":"https://example.org/","stream_uploads":True}))
            assert started["ok"],started
            sid=started["data"]["session_id"]
            try:
                busy=subprocess.run([str(exe),"--config",str(config),"repair-browser","--confirm","REPAIR-BROWSER"],
                                    env=env,cwd=exe.parent,capture_output=True,timeout=30)
                assert busy.returncode==2 and b"in use" in busy.stderr,busy.stderr
                print("FROZEN_BROWSER_ACTIVE_LEASE_PASS",flush=True)
                assert started["data"]["profile"]=="default" and started["data"]["hosts"] is None
                tab=result_data(await session.call_tool("browser_action",{"session_id":sid,"action":"tab_new","value":"https://example.com/"}))
                assert tab["ok"],tab
                listing=result_data(await session.call_tool("browser_action",{"session_id":sid,"action":"tab_list"}))
                assert len(listing["data"]["tabs"])==2,listing
                print("FROZEN_BROWSER_MULTI_SITE_PASS",flush=True)
            finally:
                closed=result_data(await session.call_tool("browser_close",{"session_id":sid}))
                assert closed["ok"],closed
            subprocess.run([str(exe),"--config",str(config),"disable","browser"],
                           env=env,cwd=exe.parent,check=True,capture_output=True,timeout=30)
            denied=result_data(await session.call_tool("browser_start",{"url":"https://example.org/"}))
            assert not denied["ok"],denied
            print("FROZEN_BROWSER_DISABLE_PASS",flush=True)
    async with stdio_client(parameters) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await asyncio.wait_for(session.initialize(),timeout=30)
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status"}
            print("FROZEN_BROWSER_CORE_RECONNECT_PASS",flush=True)

def main():
    if os.name!="nt":raise SystemExit("Windows only")
    built=ROOT/"dist/BLAZAR-Portable"
    assert (built/"BLAZAR-Portable.exe").is_file()
    with tempfile.TemporaryDirectory(prefix="blazar-frozen-browser-") as temp:
        # Use the canonical path of the freshly created disposable directory.
        # Windows TEMP may use an abbreviated name; profile policy rejects aliases.
        root=Path(temp).resolve(strict=True);folder=root/"Portable with spaces"
        shutil.copytree(built,folder)
        exe=folder/"BLAZAR-Portable.exe"
        config=root/"config"/"settings.json"
        env=os.environ.copy()
        for k in ("PYTHONPATH","PYTHONHOME","VIRTUAL_ENV","BLAZAR_STDIO_ROLE","NODE_PATH","NODE_OPTIONS"):
            env.pop(k,None)
        system=Path(os.environ["SystemRoot"])/"System32"
        env["PATH"]=os.pathsep.join((str(system),str(system/"WindowsPowerShell/v1.0")))
        # A deliberately invalid inherited path must not prevent the bundled
        # wizard from importing the native Security module or verifying Chrome.
        env["PSModulePath"]=str(root/"incompatible-powershell-core-modules")
        env["npm_config_registry"]="http://127.0.0.1:1"
        for executable in ("python.exe","node.exe","npm.cmd"):
            assert shutil.which(executable,path=env["PATH"]) is None
        checked=subprocess.run([str(exe),"--package-check"],env=env,cwd=folder,check=True,capture_output=True,timeout=90)
        assert json.loads(checked.stdout.decode("utf-8"))["frozen"]
        print("FROZEN_PACKAGE_NO_SYSTEM_RUNTIME_PASS",flush=True)
        setup(exe,config,env)
        asyncio.run(test_protocol(exe,config,env))
        runtime=config.parent/(config.name+".browser")
        marker=runtime/"browser-workspaces/default/chrome-data/synthetic-profile-marker"
        marker.write_bytes(b"test profile state")
        worker=runtime/"browser-worker"
        (worker/"server.cjs").write_bytes(b"damaged fixture")
        (worker/"foreign-note.txt").write_bytes(b"keep")
        def cli(*args):
            return subprocess.run([str(exe),"--config",str(config),*args],env=env,cwd=folder,
                                  check=True,capture_output=True,timeout=90)
        repaired=json.loads(cli("repair-browser","--confirm","REPAIR-BROWSER").stdout.decode("utf-8"))
        assert repaired["ok"] and repaired["profile_preserved"],repaired
        assert (Path(repaired["retained"])/"worker/foreign-note.txt").read_bytes()==b"keep"
        assert marker.read_bytes()==b"test profile state"
        print("FROZEN_BROWSER_REPAIR_PASS",flush=True)
        removed=json.loads(cli("remove-browser","--confirm","REMOVE-BROWSER").stdout.decode("utf-8"))
        assert removed["ok"] and removed["stock_files_removed"]>100 and not worker.exists(),removed
        assert marker.read_bytes()==b"test profile state"
        print("FROZEN_BROWSER_REMOVE_PASS",flush=True)
        cli("enable","browser")
        assert worker.is_dir() and marker.read_bytes()==b"test profile state"
        asyncio.run(test_protocol(exe,config,env))
        print("FROZEN_BROWSER_REENABLE_PASS",flush=True)
    print("PORTABLE_FROZEN_BROWSER_E2E_PASS",flush=True)

if __name__=="__main__":main()
