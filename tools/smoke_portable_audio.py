"""Real SDK, existing upstream REAPER catalog and native FFmpeg fixture operations."""
from __future__ import annotations
import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from portable.reaper_module import TOOLS as REAPER_TOOLS,REVIEWED
from portable.sfx_module import TOOLS as SFX_TOOLS
from portable.settings import DEFAULTS,write
from portable.wizard import WizardService

def data(result):
    if result.isError:raise AssertionError(str(result.content))
    return result.structuredContent or json.loads(result.content[0].text)

async def smoke(config,exe,work):
    env=os.environ.copy();env.pop("BLAZAR_STDIO_ROLE",None)
    params=StdioServerParameters(command=str(exe or sys.executable),
      args=([] if exe else ["-m","portable"])+["--config",str(config),"mcp"],
      cwd=str(exe.parent if exe else ROOT),env=env)
    async with stdio_client(params) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status",*REAPER_TOOLS,*SFX_TOOLS}
            async def call(name,**kw):return data(await session.call_tool(name,kw))
            status=await call("reaper_status")
            assert status["ok"],status
            catalog=await call("reaper_tools_list")
            assert catalog["ok"] and {x["name"] for x in catalog["tools"]}==set(REVIEWED),catalog
            assert not (await call("reaper_tool_call",tool_name="clear_project",arguments={}))["ok"]
            assert not (await call("reaper_tool_call",tool_name="get_track_count",arguments={"extra":"x"}))["ok"]
            if status["state"]=="reaper_offline":
                assert (await call("reaper_tool_call",tool_name="get_track_count",arguments={}))["state"]=="reaper_offline"
            # Never read or modify the current REAPER project during this test.
            print("REAPER_LIVE_CATALOG_SCOPE_OFFLINE_PASS upstream="+str(catalog["upstream_tool_count"]),flush=True)
            status=await call("sfx_status")
            assert status["ok"] and status["neural_generation"] is False,status
            generated=await call("sfx_generate_procedural",kind="impact",duration_s=1.0,seed=7)
            assert generated["ok"],generated
            source=Path(generated["path"]);before=hashlib.sha256(source.read_bytes()).hexdigest()
            assert source.read_bytes()[:4]==b"RIFF"
            info=await call("sfx_info",path=str(source))
            assert info["ok"] and info["duration_s"]==1 and info["sample_rate"]==24000,info
            measured=await call("sfx_process",path=str(source),operation="measure_loudness")
            assert measured["ok"] and "input_i" in measured["measurement"],measured
            for operation in ("normalize","fade_in","convert_wav","convert_mp3"):
                output=await call("sfx_process",path=str(source),operation=operation)
                assert output["ok"] and Path(output["path"]).is_file(),output
            assert not (await call("sfx_process",path=str(config),operation="normalize"))["ok"]
            assert not (await call("sfx_process",path=str(source),operation="arbitrary"))["ok"]
            assert hashlib.sha256(source.read_bytes()).hexdigest()==before
            print("SFX_NATIVE_GENERATE_MEASURE_NORMALIZE_FADE_CONVERT_PASS",flush=True)
            write(config,DEFAULTS)
            assert not (await call("sfx_status"))["ok"]
            assert not (await call("reaper_status"))["ok"]
            print("AUDIO_MODULE_REVOCATION_PASS",flush=True)
    async with stdio_client(params) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status"}
    print("AUDIO_CORE_RECONNECT_PASS",flush=True)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--reaper-python",type=Path,required=True)
    parser.add_argument("--reaper-server",type=Path,required=True)
    parser.add_argument("--ffmpeg",type=Path,required=True)
    parser.add_argument("--exe",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="blazar-audio-fixture-",dir=Path.home()) as tmp:
        base=Path(tmp);work=base/"audio";work.mkdir()
        config=base/"config"/"settings.json"
        wizard=WizardService(config)
        selection={"topology":"local","enabled_modules":["core","reaper","sfx"],
            "reaper":{"python":str(args.reaper_python.resolve()),"server":str(args.reaper_server.resolve())},
            "sfx":{"exe":str(args.ffmpeg.resolve()),"root":str(work)}}
        plan=wizard.preview(selection,None)
        assert plan["tool_count"]==1+len(REAPER_TOOLS)+len(SFX_TOOLS) and not config.exists()
        wizard.apply(plan["ticket"],"create-portable-local-settings",False)
        asyncio.run(smoke(config,args.exe.resolve() if args.exe else None,work))
    print("AUDIO_FROZEN_E2E_PASS" if args.exe else "AUDIO_SOURCE_E2E_PASS",flush=True)
if __name__=="__main__":main()
