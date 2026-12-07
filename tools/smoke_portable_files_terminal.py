"""Real SDK local stdio acceptance with a disposable file workspace."""
import argparse
import asyncio
import copy
import json
import os
from pathlib import Path
import sys
import tempfile

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from portable.files_terminal import TOOLS, executable_hash
from portable.settings import DEFAULTS, write
from portable.wizard import WizardService

def data(result):
    if result.isError:raise AssertionError(str(result.content))
    return result.structuredContent or json.loads(result.content[0].text)

async def smoke(config,work,exe=None):
    env=os.environ.copy()
    env.pop("BLAZAR_STDIO_ROLE",None)
    if exe:
        system=Path(os.environ["SystemRoot"])/"System32"
        env["PATH"]=str(system)
    parameters=StdioServerParameters(command=str(exe or sys.executable),args=([] if exe else ["-m","portable"])+["--config",str(config),"mcp"],cwd=str(exe.parent if exe else ROOT),env=env)
    async with stdio_client(parameters) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status",*TOOLS}
            f=work/"fixture.txt"
            async def call(name,**kwargs):return data(await session.call_tool(name,kwargs))
            assert (await call("file_write",path=str(f),content="fixture"))["ok"]
            assert (await call("file_read",path=str(f)))["content"]=="fixture"
            assert (await call("file_patch",path=str(f),old="fixture",new="changed"))["ok"]
            assert (await call("file_info",path=str(f)))["ok"]
            assert (await call("file_list",path=str(work)))["ok"]
            assert (await call("file_search",path=str(work),pattern="*.txt"))["ok"]
            assert not (await call("file_read",path=str(config)))["ok"]
            assert not (await call("file_write",path=str(work/".env"),content="fixture"))["ok"]
            assert not (await call("terminal_exec",command_id="unknown"))["ok"]
            ran=await call("terminal_exec",command_id="fixture")
            assert ran["ok"] and "terminal_fixture" in ran["stdout"],ran
            print("FILES_TERMINAL_MCP_ALL_EIGHT_TOOLS_PASS",flush=True)
            write(config,DEFAULTS)
            assert not (await call("file_read",path=str(f)))["ok"]
            assert not (await call("terminal_exec",command_id="fixture"))["ok"]
            assert f.read_text()=="changed"
            print("FILES_TERMINAL_REVOCATION_PASS",flush=True)
    async with stdio_client(parameters) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status"}
            print("FILES_TERMINAL_CORE_RECONNECT_PASS",flush=True)

def main():
    if os.name!="nt":raise SystemExit("Windows acceptance")
    parser=argparse.ArgumentParser()
    parser.add_argument("--exe",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="blazar-files-mcp-",dir=Path.home()) as temp:
        base=Path(temp);work=base/"workspace";work.mkdir();config=base/"config"/"settings.json"
        wizard=WizardService(config)
        plan=wizard.preview({"topology":"local","enabled_modules":["core","files-terminal"],"allowed_roots":[str(work)]},None)
        assert not config.exists()
        wizard.apply(plan["ticket"],"create-portable-local-settings",False)
        from portable.settings import read
        chosen=read(config)
        exe=str(Path(sys.executable).resolve())
        chosen["permissions"]["terminal_commands"]=[{"id":"fixture","argv":[exe,"-c","import time;time.sleep(.3);print('terminal_fixture')"],"cwd":str(work),"sha256":executable_hash(exe)}]
        write(config,chosen)
        asyncio.run(smoke(config,work,args.exe.resolve() if args.exe else None))
    print("FILES_TERMINAL_FROZEN_E2E_PASS" if args.exe else "FILES_TERMINAL_SOURCE_E2E_PASS",flush=True)

if __name__=="__main__":main()
