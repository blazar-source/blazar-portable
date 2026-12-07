"""Actual local Stable Audio Open with disposable workspace and runner."""
import argparse,asyncio,copy,json,os,subprocess,sys,tempfile,time,wave
from pathlib import Path
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from portable.sfx_neural import SfxJournal
from portable.sfx_module import TOOLS
from portable.settings import DEFAULTS,write
from portable.wizard import WizardService

def data(r):
    if r.isError:raise AssertionError(str(r.content))
    return r.structuredContent or json.loads(r.content[0].text)

async def smoke(config,exe):
    params=StdioServerParameters(command=str(exe or sys.executable),
        args=([] if exe else ["-m","portable"])+["--config",str(config),"mcp"],
        cwd=str(exe.parent if exe else ROOT),env={k:v for k,v in os.environ.items() if k!="BLAZAR_STDIO_ROLE"})
    spec={"job_id":"neural-fixture","prompt":"Soft rain droplets on dry leaves, isolated nature sound effect, no music","duration_s":1.0,"seed":42,"steps":10,"timeout_s":240}
    async with stdio_client(params) as (r,w):
        async with ClientSession(r,w) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status",*TOOLS}
            async def call(n,**k):return data(await session.call_tool(n,k))
            status=await call("sfx_neural_status")
            assert status["ok"] and status["runner_alive"],status
            assert not (await call("sfx_neural_start",**{**spec,"duration_s":300}))["ok"]
            queued=await call("sfx_neural_start",**spec)
            assert queued["ok"],queued
            print("NEURAL_SFX_QUEUE_ACCEPTED",flush=True)
    async with stdio_client(params) as (r,w):
        async with ClientSession(r,w) as session:
            await session.initialize()
            async def call(n,**k):return data(await session.call_tool(n,k))
            deadline=time.monotonic()+260
            while time.monotonic()<deadline:
                status=await call("sfx_job_status",job_id=spec["job_id"])
                if status.get("result_verified"):break
                await asyncio.sleep(2)
            else:raise AssertionError(status)
            result=await call("sfx_job_result",job_id=spec["job_id"])
            output=result.get("result",{})
            if status["state"]!="finished":
                log=Path(output.get("diagnostic_path",""))
                if log.is_file():print("ISOLATED_LOG_TAIL",log.read_text(errors="replace")[-3500:],flush=True)
                raise AssertionError(result)
            assert output["engine"].startswith("Stable Audio"),output
            with wave.open(output["path"],"rb") as f:
                assert f.getnchannels()==2 and f.getframerate()==44100 and f.getnframes()>0
                assert any(f.readframes(f.getnframes()))
            print("NEURAL_SFX_REAL_WAV_PASS",json.dumps({k:v for k,v in output.items() if k!="path"}),flush=True)
            repeat=await call("sfx_neural_start",**spec)
            assert repeat["idempotent"] and repeat["state"]=="finished",repeat
            assert not (await call("sfx_neural_start",**{**spec,"seed":43}))["ok"]
            assert (await call("sfx_jobs"))["total"]==1
            print("NEURAL_SFX_RECONNECT_NO_REPLAY_PASS",flush=True)
            write(config,DEFAULTS)
            assert not (await call("sfx_job_result",job_id=spec["job_id"]))["ok"]
            print("NEURAL_SFX_REVOCATION_PASS",flush=True)
def main():
    a=argparse.ArgumentParser()
    for k in ("python","main","models","ffmpeg"):a.add_argument("--"+k,required=True,type=Path)
    a.add_argument("--exe",type=Path);args=a.parse_args()
    exe=args.exe.resolve() if args.exe else None
    with tempfile.TemporaryDirectory(prefix="blazar-sfx-neural-",dir=Path.home()) as d:
        root=Path(d);work=root/"work";work.mkdir();config=root/"cfg"/"settings.json"
        selection={"topology":"local","enabled_modules":["core","sfx"],"sfx":{"exe":str(args.ffmpeg.resolve()),"root":str(work),"neural":{k:str(getattr(args,k).resolve()) for k in ("python","main","models")}}}
        wiz=WizardService(config);plan=wiz.preview(selection,None);wiz.apply(plan["ticket"],"create-portable-local-settings",False)
        argv=[str(exe or sys.executable),*([] if exe else ["-m","portable"]),"--config",str(config),"sfx-job-runner"]
        proc=subprocess.Popen(argv,cwd=str(exe.parent if exe else ROOT),stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+12
            while time.monotonic()<deadline:
                if proc.poll() is not None:raise RuntimeError(repr(proc.communicate()))
                if SfxJournal(config).runner_alive():break
                time.sleep(.15)
            else:raise RuntimeError("Runner unavailable")
            asyncio.run(smoke(config,exe))
            proc.wait(timeout=15)
        finally:
            if proc.poll() is None:
                write(config,DEFAULTS)
                try:proc.wait(timeout=35)
                except subprocess.TimeoutExpired:proc.terminate()
            proc.communicate(timeout=10)
    print("SFX_NEURAL_FROZEN_PASS" if exe else "SFX_NEURAL_SOURCE_PASS",flush=True)
if __name__=="__main__":main()
