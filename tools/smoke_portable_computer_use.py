"""Windows GUI module real MCP transport; no physical desktop input/capture."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from portable.computer_use import TOOLS
from portable.settings import DEFAULTS, write
from portable.wizard import WizardService

def data(result):
    if result.isError:raise AssertionError(str(result.content))
    return result.structuredContent or json.loads(result.content[0].text)

async def run(config,exe=None):
    env=os.environ.copy()
    for key in ("BLAZAR_STDIO_ROLE","PYTHONHOME","PYTHONPATH","VIRTUAL_ENV"):
        env.pop(key,None)
    if exe:env["PATH"]=str(Path(os.environ["SystemRoot"])/"System32")
    params=StdioServerParameters(command=str(exe or sys.executable),
        args=([] if exe else ["-m","portable"])+["--config",str(config),"mcp"],
        cwd=str(exe.parent if exe else ROOT),env=env)
    async with stdio_client(params) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status",*TOOLS}
            status=data(await session.call_tool("gui_status",{}))
            assert status["ok"] and status["input_requires_local_confirmation"],status
            bad=data(await session.call_tool("gui_prepare",{"hwnd":0,"kind":"click","x":20,"y":20}))
            assert not bad["ok"],bad
            bad=data(await session.call_tool("gui_commit",{"approval_id":"gui-invalid"}))
            assert not bad["ok"],bad
            write(config,DEFAULTS)
            assert not data(await session.call_tool("gui_status",{}))["ok"]
            print("GUI_MCP_CATALOG_NATIVE_STATUS_DENIAL_REVOCATION_PASS",flush=True)
    async with stdio_client(params) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status"}
    print("GUI_CORE_RECONNECT_PASS",flush=True)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--exe",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="blazar-gui-mcp-") as tmp:
        config=Path(tmp)/"settings.json"
        wizard=WizardService(config)
        app=Path(os.environ["SystemRoot"])/"System32/notepad.exe"
        plan=wizard.preview({"topology":"local","enabled_modules":["core","computer-use"],"gui_apps":[str(app)]},None)
        assert plan["tool_count"]==7 and not config.exists()
        wizard.apply(plan["ticket"],"create-portable-local-settings",False)
        asyncio.run(run(config,args.exe.resolve() if args.exe else None))
    print("COMPUTER_USE_FROZEN_TRANSPORT_PASS" if args.exe else "COMPUTER_USE_SOURCE_TRANSPORT_PASS",flush=True)
if __name__=="__main__":main()
