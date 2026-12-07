"""Real MCP project revision and actual FFmpeg stereo mix; not native DAW acceptance."""
from __future__ import annotations
import argparse
import asyncio
import hashlib
import json
import math
import os
from pathlib import Path
import struct
import sys
import tempfile
import wave
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from portable.reaper_module import TOOLS
from portable.settings import DEFAULTS,write
from portable.wizard import WizardService

def data(r):
    if r.isError:raise AssertionError(str(r.content))
    return r.structuredContent or json.loads(r.content[0].text)

def tone(path,freq):
    with wave.open(str(path),"wb") as w:
        w.setparams((1,2,48000,0,"NONE","not compressed"))
        w.writeframes(b"".join(struct.pack("<h",int(6000*math.sin(2*math.pi*freq*i/48000))) for i in range(48000)))

def rms(path):
    with wave.open(str(path),"rb") as w:
        assert w.getnchannels()==2 and w.getframerate()==48000 and w.getsampwidth()==2
        frames=w.getnframes()
        data=struct.unpack("<"+"h"*(frames*2),w.readframes(frames))
        return [math.sqrt(sum(x*x for x in data[i::2])/frames) for i in range(2)]

def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()

async def smoke(config,work,exe):
    env=os.environ.copy();env.pop("BLAZAR_STDIO_ROLE",None)
    params=StdioServerParameters(command=str(exe or sys.executable),
        args=([] if exe else ["-m","portable"])+["--config",str(config),"mcp"],
        cwd=str(exe.parent if exe else ROOT),env=env)
    a=work/"a.wav";b=work/"b.wav";tone(a,440);tone(b,880)
    source_hashes=[sha(a),sha(b)]
    async with stdio_client(params) as (r,w):
        async with ClientSession(r,w) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status",*TOOLS}
            async def call(name,**kw):return data(await session.call_tool(name,kw))
            assert (await call("reaper_status"))["state"]=="project_editor_only"
            assert not (await call("reaper_tool_call",tool_name="clear_project",arguments={}))["ok"]
            tracks=[{"source":str(a),"name":"Left","pan":-1},{"source":str(b),"name":"Right","pan":1}]
            created=await call("reaper_project_create",tracks=tracks)
            assert created["ok"],created
            original=Path(created["project_path"])
            before=sha(original)
            info=await call("reaper_project_inspect",project_path=str(original))
            assert info["ok"] and len(info["tracks"])==2,info
            first=await call("reaper_project_preview_mix",project_path=str(original))
            assert first["ok"] and first["engine"].startswith("FFmpeg"),first
            levels=rms(first["path"])
            assert all(v>1000 for v in levels),levels
            changed=await call("reaper_project_mix",project_path=str(original),changes=[
                {"index":0,"gain_db":-6,"fade_in_s":.1,"fade_out_s":.1},{"index":1,"mute":True}])
            assert changed["ok"] and changed["project_path"]!=str(original),changed
            second=await call("reaper_project_preview_mix",project_path=changed["project_path"])
            assert second["ok"],second
            new=rms(second["path"])
            assert .35<new[0]/levels[0]<.55 and new[1]<1,new
            assert sha(original)==before and [sha(a),sha(b)]==source_hashes
            print("RPP_CREATE_REVISION_NATIVE_FORMAT_SOURCE_PRESERVED_PASS",flush=True)
            print("FFMPEG_REAL_STEREO_GAIN_PAN_MUTE_FADE_PASS",flush=True)
            assert not (await call("reaper_project_create",tracks=[{"source":str(config)}]))["ok"]
            assert not (await call("reaper_project_mix",project_path=str(original),changes=[{"index":0,"gain_db":500}]))["ok"]
            assert not (await call("reaper_project_mix",project_path=str(original),changes=[{"index":0,"fade_in_s":2}]))["ok"]
            original.write_bytes(original.read_bytes()+b"\n")
            assert not (await call("reaper_project_preview_mix",project_path=str(original)))["ok"]
            print("RPP_SCOPE_AND_TAMPER_DENIAL_PASS",flush=True)
            write(config,DEFAULTS)
            assert not (await call("reaper_project_inspect",project_path=changed["project_path"]))["ok"]
            print("REAPER_PROJECT_REVOCATION_PASS",flush=True)
    async with stdio_client(params) as (r,w):
        async with ClientSession(r,w) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status"}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--reaper",required=True,type=Path)
    parser.add_argument("--ffmpeg",required=True,type=Path)
    parser.add_argument("--exe",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="blazar-reaper-projects-",dir=Path.home()) as d:
        root=Path(d);work=root/"projects";work.mkdir();config=root/"cfg"/"settings.json"
        wizard=WizardService(config)
        selection={"topology":"local","enabled_modules":["core","reaper"],"reaper":{"editor":{
            "exe":str(args.reaper.resolve()),"root":str(work),"ffmpeg":str(args.ffmpeg.resolve())}}}
        plan=wizard.preview(selection,None)
        assert plan["tool_count"]==1+len(TOOLS) and not config.exists()
        wizard.apply(plan["ticket"],"create-portable-local-settings",False)
        asyncio.run(smoke(config,work,args.exe.resolve() if args.exe else None))
    print("REAPER_PROJECTS_FROZEN_PASS" if args.exe else "REAPER_PROJECTS_SOURCE_PASS",flush=True)
if __name__=="__main__":main()
