"""Opt-in source browser module acceptance. Only a disposable local configuration."""
from __future__ import annotations
import argparse
import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from portable.browser import TOOLS, state_root
from portable import browser_deps
from portable.settings import DEFAULTS, write
from portable.wizard import WizardService

def result_data(result):
    if result.isError:
        raise RuntimeError(str(result.content))
    if result.structuredContent is not None:
        return result.structuredContent
    return json.loads(result.content[0].text)

async def smoke(config):
    env={k:v for k,v in os.environ.items() if k!="BLAZAR_STDIO_ROLE"}
    params=StdioServerParameters(command=sys.executable,args=["-m","portable","--config",str(config),"mcp"],cwd=str(ROOT),env=env)
    async with stdio_client(params) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await session.initialize()
            names={t.name for t in (await session.list_tools()).tools}
            assert names=={"portable_status",*TOOLS},names
            status=result_data(await session.call_tool("browser_status",{}))
            assert status["state"]=="READY",status
            print("MCP_BROWSER_READY_AND_NINE_TOOLS_PASS",flush=True)
            start=result_data(await session.call_tool("browser_start",{"url":"https://example.org/","stream_uploads":True}))
            assert start.get("ok"),start
            sid=start["data"]["session_id"]
            assert start["data"]["profile"]=="default" and start["data"]["hosts"] is None,start
            try:
                tab=result_data(await session.call_tool("browser_action",{"session_id":sid,"action":"tab_new","value":"https://example.com/"}))
                assert tab["ok"],tab
                listing=result_data(await session.call_tool("browser_action",{"session_id":sid,"action":"tab_list"}))
                assert len(listing["data"]["tabs"])==2,listing
                snap=result_data(await session.call_tool("browser_snapshot",{"session_id":sid}))
                assert snap["ok"] and snap["data"]["text"],snap
                blocked=result_data(await session.call_tool("browser_action",{"session_id":sid,"action":"tab_new","value":"http://127.0.0.1/"}))
                assert not blocked["ok"],blocked
                print("MCP_DEFAULT_MULTI_SITE_AND_LOCAL_BLOCK_PASS",flush=True)
            finally:
                closed=result_data(await session.call_tool("browser_close",{"session_id":sid}))
                assert closed["ok"],closed
            write(config,DEFAULTS)
            revoked=result_data(await session.call_tool("browser_start",{"url":"https://example.org/"}))
            assert not revoked["ok"],revoked
            print("MCP_RUNNING_CLIENT_REVOCATION_PASS",flush=True)
    async with stdio_client(params) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status"}
            print("MCP_RECONNECTED_CORE_ONLY_PASS",flush=True)

def main():
    if os.name!="nt":raise SystemExit("Windows only")
    parser=argparse.ArgumentParser()
    parser.add_argument("--offline-payload",action="store_true")
    args=parser.parse_args()
    if args.offline_payload:
        import shutil
        browser_deps.check_payload()
        # No global Node/npm in PATH, and poison npm registry to prove setup
        # selects the verified local archive rather than invoking npm.
        system=Path(os.environ["SystemRoot"])/"System32"
        os.environ["PATH"]=os.pathsep.join((str(system),str(system/"WindowsPowerShell/v1.0")))
        os.environ["npm_config_registry"]="http://127.0.0.1:1"
        assert shutil.which("node.exe") is None and shutil.which("npm.cmd") is None
        print("GLOBAL_NODE_AND_NPM_ABSENT_PASS",flush=True)

    with tempfile.TemporaryDirectory(prefix="blazar-portable-browser-smoke-") as d:
        config=Path(d)/"portable.json"
        wizard=WizardService(config)
        plan=wizard.preview({"topology":"local","enabled_modules":["core","browser"]},None)
        assert not state_root(config).exists() and not config.exists()
        print("WIZARD_PREVIEW_READ_ONLY_PASS",flush=True)
        result=wizard.apply(plan["ticket"],"create-portable-local-settings",False)
        assert result["installed"] and len(result["tools"])==9
        print("WIZARD_BROWSER_PROVISION_PASS",flush=True)
        if args.offline_payload:
            receipt=json.loads((state_root(config)/"portable-browser.json").read_text(encoding="utf-8"))
            assert receipt["dependency_mode"]=="bundled",receipt
            browser_deps.verify_installed(state_root(config)/"browser-worker")
            print("OFFLINE_DEPENDENCY_INTEGRITY_PASS",flush=True)

        asyncio.run(smoke(config))
        assert (state_root(config)/"browser-workspaces/default/profile.json").is_file()
    print("PORTABLE_BROWSER_SOURCE_E2E_PASS",flush=True)
if __name__=="__main__":main()
