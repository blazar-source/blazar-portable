"""Actual native jobs, SDK reconnect, stable id, cancellation and timeout."""
import argparse
import asyncio
import copy
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import time
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from portable.files_terminal import TOOLS,executable_hash
from portable.settings import DEFAULTS,write
from portable.terminal_jobs import Journal

def data(r):
    if r.isError:raise AssertionError(str(r.content))
    return r.structuredContent or json.loads(r.content[0].text)

async def smoke(config,work,exe):
    env=os.environ.copy();env.pop("BLAZAR_STDIO_ROLE",None)
    params=StdioServerParameters(command=str(exe or sys.executable),
      args=([] if exe else ["-m","portable"])+["--config",str(config),"mcp"],
      cwd=str(exe.parent if exe else ROOT),env=env)
    async with stdio_client(params) as (r,w):
        async with ClientSession(r,w) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status",*TOOLS}
            result=data(await session.call_tool("terminal_job_start",{"job_id":"persist","command_id":"persist","timeout_s":20}))
            assert result["ok"],result
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                status=data(await session.call_tool("terminal_job_status",{"job_id":"persist"}))
                if status.get("state")=="running":break
                assert status["ok"],status
                await asyncio.sleep(.15)
            else:raise AssertionError(status)
            print("JOB_NATIVE_WORKER_RUNNING_PASS",flush=True)
    async with stdio_client(params) as (r,w):
        async with ClientSession(r,w) as session:
            await session.initialize()
            async def call(name,**kwargs):return data(await session.call_tool(name,kwargs))
            async def finish(jid,expected):
                deadline=time.monotonic()+25
                while time.monotonic()<deadline:
                    status=await call("terminal_job_status",job_id=jid)
                    if status.get("result_verified"):
                        assert status["state"]==expected,status
                        return status
                    await asyncio.sleep(.15)
                raise AssertionError(status)
            await finish("persist","finished")
            logs=await call("terminal_job_logs",job_id="persist")
            assert "durable_fixture" in logs["stdout"],logs
            repeat=await call("terminal_job_start",job_id="persist",command_id="persist",timeout_s=20)
            assert repeat["idempotent"] and repeat["state"]=="finished",repeat
            conflict=await call("terminal_job_start",job_id="persist",command_id="persist",timeout_s=21)
            assert not conflict["ok"]
            assert (work/"count.txt").read_text()=="one\n"
            print("JOB_RECONNECT_EXACTLY_ONCE_PASS",flush=True)
            assert (await call("terminal_job_start",job_id="cancel",command_id="slow",timeout_s=20))["ok"]
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                if (await call("terminal_job_status",job_id="cancel")).get("state")=="running":break
                await asyncio.sleep(.15)
            else:raise AssertionError("Cancel fixture never ran")
            assert (await call("terminal_job_cancel",job_id="cancel"))["ok"]
            await finish("cancel","cancelled")
            assert (await call("terminal_job_start",job_id="timeout",command_id="slow",timeout_s=1))["ok"]
            await finish("timeout","timed_out")
            assert not (await call("terminal_job_start",job_id="forbidden",command_id="none",timeout_s=2))["ok"]
            assert not (await call("terminal_job_status",job_id="../escape"))["ok"]
            assert (await call("terminal_jobs"))["total"]==3
            print("JOB_CANCEL_TIMEOUT_SCOPE_PASS",flush=True)
            write(config,DEFAULTS)
            assert not (await call("terminal_job_start",job_id="revoked",command_id="persist"))["ok"]
            assert not (await call("terminal_job_logs",job_id="persist"))["ok"]
            print("JOB_REVOCATION_PASS",flush=True)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--exe",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="blazar-jobs-fixture-",dir=Path.home()) as d:
        base=Path(d);work=base/"work";work.mkdir()
        config=base/"config"/"settings.json"
        chosen=copy.deepcopy(DEFAULTS);chosen["enabled_modules"].append("files-terminal")
        chosen["permissions"]["allowed_roots"]=[str(work)]
        python=str(Path(sys.executable).resolve());sha=executable_hash(python)
        chosen["permissions"]["terminal_commands"]=[
            {"id":"persist","argv":[python,"-c","import time;time.sleep(3);open('count.txt','a').write('one\\n');print('durable_fixture')"],"cwd":str(work),"sha256":sha},
            {"id":"slow","argv":[python,"-c","import time;time.sleep(12)"],"cwd":str(work),"sha256":sha}]
        write(config,chosen)
        exe=args.exe.resolve() if args.exe else None
        argv=[str(exe or sys.executable),*([] if exe else ["-m","portable"]),"--config",str(config),"terminal-job-runner"]
        runner=subprocess.Popen(argv,cwd=str(exe.parent if exe else ROOT),stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                if runner.poll() is not None:raise RuntimeError("Runner exited: "+repr(runner.communicate()))
                if Journal(config).runner_alive():break
                time.sleep(.1)
            else:raise RuntimeError("Runner readiness timeout")
            asyncio.run(smoke(config,work,exe))
            runner.wait(timeout=10) # revocation causes idle runner to stop
        finally:
            if runner.poll() is None:
                write(config,DEFAULTS)
                try:runner.wait(timeout=20)
                except subprocess.TimeoutExpired:runner.terminate()
            runner.communicate(timeout=10)
    print("TERMINAL_JOBS_FROZEN_PASS" if args.exe else "TERMINAL_JOBS_SOURCE_PASS",flush=True)
if __name__=="__main__":main()
