"""Native Blender render and approved script queue; no production projects."""
from __future__ import annotations
import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from portable.blender_jobs import BlenderJournal,enroll_script
from portable.blender_module import TOOLS
from portable.settings import DEFAULTS,write

def data(result):
    if result.isError:raise AssertionError(str(result.content))
    return result.structuredContent or json.loads(result.content[0].text)

async def smoke(config,work,script,exe):
    env=os.environ.copy();env.pop("BLAZAR_STDIO_ROLE",None)
    params=StdioServerParameters(command=str(exe or sys.executable),
        args=([] if exe else ["-m","portable"])+["--config",str(config),"mcp"],
        cwd=str(exe.parent if exe else ROOT),env=env)
    async with stdio_client(params) as (r,w):
        async with ClientSession(r,w) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status",*TOOLS}
            created=data(await session.call_tool("blender_create_primitive",{"kind":"cube"}))
            assert created["ok"],created
            project=Path(created["path"])
            before=hashlib.sha256(project.read_bytes()).hexdigest()
            spec={"job_id":"render","project_path":str(project),"frames":[1,2],"size":64,"timeout_s":90}
            queued=data(await session.call_tool("blender_job_start",spec))
            assert queued["ok"],queued
            deadline=time.monotonic()+15
            while time.monotonic()<deadline:
                state=data(await session.call_tool("blender_job_status",{"job_id":"render"}))
                if state.get("state") in {"running","finished"}:break
                await asyncio.sleep(.15)
            else:raise AssertionError(state)
            print("BLENDER_JOB_DISPATCH_PASS",flush=True)
    async with stdio_client(params) as (r,w):
        async with ClientSession(r,w) as session:
            await session.initialize()
            async def call(name,**kwargs):return data(await session.call_tool(name,kwargs))
            async def finish(jid,state):
                deadline=time.monotonic()+100
                while time.monotonic()<deadline:
                    value=await call("blender_job_status",job_id=jid)
                    if value.get("result_verified"):
                        assert value["state"]==state,value
                        return await call("blender_job_result",job_id=jid)
                    await asyncio.sleep(.2)
                raise AssertionError(value)
            rendered=await finish("render","finished")
            files=rendered["result"]["frames"]
            assert len(files)==2 and all(Path(x).read_bytes()[:8]==b"\x89PNG\r\n\x1a\n" for x in files)
            assert hashlib.sha256(project.read_bytes()).hexdigest()==before
            repeat=await call("blender_job_start",**spec)
            assert repeat["idempotent"] and repeat["state"]=="finished",repeat
            assert not (await call("blender_job_start",**{**spec,"size":128}))["ok"]
            print("BLENDER_RENDER_RECONNECT_NO_REPLAY_PASS",flush=True)
            assert not (await call("blender_run_script",job_id="denied",script_id="unknown"))["ok"]
            assert not (await call("blender_job_start",**{**spec,"job_id":"gpu-denied","device":"CUDA"}))["ok"]
            assert (await call("blender_run_script",job_id="script",script_id="fixture",timeout_s=90))["ok"]
            done=await finish("script","finished")
            output=Path(done["result"]["path"])
            inspected=await call("blender_asset_inspect",project_path=str(output))
            assert inspected["ok"] and any(x["name"]=="ApprovedFixture" for x in inspected["objects"]),inspected
            script.write_text("# changed after enrollment\n",encoding="utf-8")
            assert not (await call("blender_run_script",job_id="changed",script_id="fixture"))["ok"]
            print("BLENDER_APPROVED_SCRIPT_HASH_AND_OUTPUT_PASS",flush=True)
            assert (await call("blender_jobs"))["total"]==2
            assert (await call("blender_job_start",**{**spec,"job_id":"cancel","frames":list(range(1,21))}))["ok"]
            assert (await call("blender_job_cancel",job_id="cancel"))["ok"]
            await finish("cancel","cancelled")
            print("BLENDER_CANCEL_PASS",flush=True)
            write(config,DEFAULTS)
            assert not (await call("blender_job_result",job_id="render"))["ok"]
            print("BLENDER_JOBS_REVOCATION_PASS",flush=True)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--blender",type=Path,required=True)
    parser.add_argument("--exe",type=Path)
    args=parser.parse_args()
    exe=args.exe.resolve() if args.exe else None
    with tempfile.TemporaryDirectory(prefix="blazar-blender-jobs-test-",dir=Path.home()) as d:
        base=Path(d);work=base/"workspace";work.mkdir()
        config=base/"config"/"settings.json"
        write(config,{**DEFAULTS,"enabled_modules":["core","blender"],"permissions":{"allowed_roots":[],"blender":{"exe":str(args.blender.resolve()),"root":str(work),"allow_gpu":False}}})
        script=work/"fixture.py"
        script.write_text("import bpy,os\nbpy.ops.wm.read_factory_settings(use_empty=True)\nbpy.ops.mesh.primitive_monkey_add()\nbpy.context.object.name='ApprovedFixture'\nbpy.ops.wm.save_as_mainfile(filepath=os.environ['BLAZAR_OUTPUT_BLEND'])\n",encoding="utf-8")
        # Exercise local CLI grant, not any model-callable enrollment path.
        argv=[str(exe or sys.executable),*([] if exe else ["-m","portable"]),"--config",str(config)]
        subprocess.run(argv+["blender-grant-script","fixture","--path",str(script),"--confirm","ALLOW-BPY-SCRIPT"],
            cwd=str(exe.parent if exe else ROOT),check=True,capture_output=True,timeout=20)
        runner=subprocess.Popen(argv+["blender-job-runner"],cwd=str(exe.parent if exe else ROOT),
            stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+12
            while time.monotonic()<deadline:
                if runner.poll() is not None:raise RuntimeError("Runner exited: "+repr(runner.communicate()))
                if BlenderJournal(config).runner_alive():break
                time.sleep(.15)
            else:raise RuntimeError("Runner not ready")
            asyncio.run(smoke(config,work,script,exe))
            runner.wait(timeout=15)
        finally:
            if runner.poll() is None:
                write(config,DEFAULTS)
                try:runner.wait(timeout=30)
                except subprocess.TimeoutExpired:runner.terminate()
            runner.communicate(timeout=10)
    print("BLENDER_JOBS_FROZEN_PASS" if exe else "BLENDER_JOBS_SOURCE_PASS",flush=True)
if __name__=="__main__":main()
