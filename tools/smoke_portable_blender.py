"""Real Blender and MCP acceptance using only a disposable project root."""
import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from portable.blender_module import TOOLS
from portable.settings import DEFAULTS,write
from portable.wizard import WizardService

def data(result):
    if result.isError:raise AssertionError(str(result.content))
    return result.structuredContent or json.loads(result.content[0].text)

async def smoke(config,exe,gpu=False):
    env=os.environ.copy();env.pop("BLAZAR_STDIO_ROLE",None)
    params=StdioServerParameters(command=str(exe or sys.executable),
      args=([] if exe else ["-m","portable"])+["--config",str(config),"mcp"],
      cwd=str(exe.parent if exe else ROOT),env=env)
    async with stdio_client(params) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status",*TOOLS}
            async def call(name,**kw):return data(await session.call_tool(name,kw))
            status=await call("blender_status")
            assert status["ok"],status
            created=await call("blender_create_primitive",kind="cube")
            assert created["ok"],created
            project=Path(created["path"])
            before=hashlib.sha256(project.read_bytes()).hexdigest()
            inspected=await call("blender_asset_inspect",project_path=str(project))
            assert inspected["ok"] and inspected["object_count"]==1 and inspected["objects"][0]["vertices"]==8,inspected
            rendered=await call("blender_render",project_path=str(project),size=64)
            assert rendered["ok"],rendered
            assert Path(rendered["path"]).read_bytes()[:8]==b"\x89PNG\r\n\x1a\n"
            exported=await call("blender_export",project_path=str(project))
            assert exported["ok"],exported
            assert Path(exported["path"]).read_bytes()[:4]==b"glTF"
            assert hashlib.sha256(project.read_bytes()).hexdigest()==before
            assert not (await call("blender_asset_inspect",project_path=str(config)))["ok"]
            print("BLENDER_NATIVE_CREATE_INSPECT_RENDER_EXPORT_PASS",flush=True)
            objects=[{"name":"Mover","kind":"sphere","location":[0,0,0],"rotation":[0,0,0],"scale":[1,1,1],"color":[.1,.4,.8]},
                     {"name":"Floor","kind":"plane","location":[0,0,-1.1],"rotation":[0,0,0],"scale":[3,3,3],"color":[.5,.5,.5]}]
            scene=await call("blender_create_scene",objects=objects)
            assert scene["ok"] and scene["object_count"]==2,scene
            original=Path(scene["path"])
            original_hash=hashlib.sha256(original.read_bytes()).hexdigest()
            keys=[{"frame":1,"location":[0,0,0],"rotation":[0,0,0]},
                  {"frame":12,"location":[1,0,0],"rotation":[0,0,90]}]
            animated=await call("blender_animate",project_path=str(original),object_name="Mover",keyframes=keys)
            assert animated["ok"] and animated["frame_end"]==12,animated
            animation=Path(animated["path"])
            animation_hash=hashlib.sha256(animation.read_bytes()).hexdigest()
            frames=await call("blender_render_frames",project_path=str(animation),frames=[1,12],size=64)
            assert frames["ok"] and len(frames["frames"])==2,frames
            assert all(Path(x).read_bytes()[:8]==b"\x89PNG\r\n\x1a\n" for x in frames["frames"])
            assert Path(frames["frames"][0]).read_bytes()!=Path(frames["frames"][1]).read_bytes()
            assert hashlib.sha256(original.read_bytes()).hexdigest()==original_hash
            assert hashlib.sha256(animation.read_bytes()).hexdigest()==animation_hash
            assert not (await call("blender_create_scene",objects=[objects[0],objects[0]]))["ok"]
            assert not (await call("blender_animate",project_path=str(original),object_name="Mover",keyframes=list(reversed(keys))))["ok"]
            print("BLENDER_SCENE_ANIMATION_FRAME_SEQUENCE_PASS",flush=True)
            devices=await call("blender_devices")
            assert devices["ok"],devices
            print("BLENDER_CYCLES_DEVICES="+json.dumps(devices["devices"],ensure_ascii=True),flush=True)
            if gpu:
                assert any(x["backend"]=="CUDA" for x in devices["devices"]),devices
                render=await call("blender_render",project_path=str(original),size=64,device="CUDA")
                assert render["ok"] and render["render_device"]=="GPU" and render["backend"]=="CUDA",render
                assert Path(render["path"]).read_bytes()[:8]==b"\x89PNG\r\n\x1a\n"
                print("BLENDER_NATIVE_CUDA_RENDER_PASS",flush=True)
            else:
                assert not (await call("blender_render",project_path=str(original),size=64,device="CUDA"))["ok"]
                print("BLENDER_GPU_OPT_IN_DENIAL_PASS",flush=True)
            write(config,DEFAULTS)
            assert not (await call("blender_status"))["ok"]
            print("BLENDER_REVOCATION_PASS",flush=True)
    async with stdio_client(params) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status"}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--blender",type=Path,required=True)
    parser.add_argument("--exe",type=Path)
    parser.add_argument("--gpu",action="store_true")
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="blazar-blender-test-",dir=Path.home()) as tmp:
        base=Path(tmp);work=base/"projects";work.mkdir()
        config=base/"config"/"settings.json"
        wizard=WizardService(config)
        plan=wizard.preview({"topology":"local","enabled_modules":["core","blender"],
            "blender":{"exe":str(args.blender.resolve()),"root":str(work),"allow_gpu":args.gpu}},None)
        assert plan["tool_count"]==1+len(TOOLS) and not config.exists()
        wizard.apply(plan["ticket"],"create-portable-local-settings",False)
        asyncio.run(smoke(config,args.exe.resolve() if args.exe else None,args.gpu))
    print("BLENDER_FROZEN_E2E_PASS" if args.exe else "BLENDER_SOURCE_E2E_PASS",flush=True)
if __name__=="__main__":main()
