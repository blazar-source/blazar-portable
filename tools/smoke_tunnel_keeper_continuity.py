"""Native isolated transport replacement with the real Windows Job Keeper.

Extract only the exact existing job process controller from Agent source,
as in test_agent_journal; do not import/start the full Agent or load pairing.
Use a disposable named Job Object and the pinned keeper helper, and a
separate frozen supervisor/SSH loopback fixture. No live maintenance.
"""
from __future__ import annotations

import argparse
import ast
import ctypes
from ctypes import wintypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import queue
import re
import secrets
import stat
import subprocess
import sys
import threading
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/"tools"))
from smoke_tunnel_recovery import Harness,wait_for
from agents.windows.tunnel_process import process_identity
from agents.windows.workspace_paths import WorkspacePaths
from installers.safe_files import private_staging,private_new_file

def controller(base):
    source=ROOT/"agents/windows/agent.py"
    definitions={"JobStorageError","_win32","_win_error","_plain_path",
                 "_process_created","WindowsJobProcess"}
    constants={"_WIN32","JOB_KEEPER_PROTOCOL","JOB_KEEPER_SHA256"}
    found=set();nodes=[]
    for node in ast.parse(source.read_text(encoding="utf-8")).body:
        if isinstance(node,(ast.FunctionDef,ast.ClassDef)) and node.name in definitions:
            nodes.append(node);found.add(node.name)
        elif isinstance(node,ast.Assign):
            names={target.id for target in node.targets if isinstance(target,ast.Name)}
            if names & constants:
                assert names <= constants
                nodes.append(node);found.update(names)
    assert found==definitions|constants
    ns={"__name__":"isolated_real_job_controller","BASE":base,"_JOB_PATHS":WorkspacePaths([base]),
        "ctypes":ctypes,"wintypes":wintypes,"Path":Path,"os":os,"sys":sys,
        "queue":queue,"stat":stat,"re":re,"time":time,"threading":threading,
        "subprocess":subprocess,"hashlib":hashlib,"json":json}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source),"exec"),ns)
    # Git's Windows checkout can convert LF to CRLF. In this disposable
    # fixture only, restore the pinned source bytes, then require EXACT
    # equality to the Agent's existing digest. No runtime pin is relaxed.
    data=(ROOT/"agents/windows/windows_job_keeper.py").read_bytes().replace(b"\r\n",b"\n")
    assert hashlib.sha256(data).hexdigest()==ns["JOB_KEEPER_SHA256"]
    private_new_file(base/"windows_job_keeper.py",data)
    return ns["WindowsJobProcess"],ns["JOB_KEEPER_SHA256"]

def load_inspector():
    spec=importlib.util.spec_from_file_location("job_continuity_fixture",ROOT/"installers/inspect-windows-job-continuity.py")
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe",required=True,type=Path)
    args=parser.parse_args()
    assert os.name=="nt"
    h=Harness(str(args.exe.resolve(strict=True)));job=None
    start=time.monotonic()
    try:
        base=private_staging(h.base,"keeper-job-")
        cls,keeper_sha=controller(base);m=load_inspector()
        progress_file=base/"progress.txt";stop_file=base/"finish"
        code=(
            "import pathlib,sys,time\n"
            "p=pathlib.Path(sys.argv[1]); stop=pathlib.Path(sys.argv[2])\n"
            "with p.open('x',encoding='ascii') as f:\n"
            " for i in range(600):\n"
            "  if stop.exists():break\n"
            "  f.write(str(i)+'\\n');f.flush();time.sleep(.1)\n"
        )
        with (base/"stdout.log").open("xb") as out,(base/"stderr.log").open("xb") as err:
            job=cls([str(Path(getattr(sys,"_base_executable",sys.executable)).absolute()),
                     "-I","-S","-B","-u","-c",code,str(progress_file),str(stop_file)],
                    str(base),out,err,secrets.token_hex(16))
            job.spawn();job.start_keeper();job.resume()
            record={"job_id":"transport-keeper-fixture","state":"running","spawn_attempted":True,
                    "pid":job.identity["pid"],"process_identity":job.identity,
                    "keeper_identity":job.keeper_identity,"execution_id":job.execution_id,
                    "job_object":job.job_name,"keeper_protocol":m.PROTOCOL}
            original_identity=job.identity.copy();original_keeper=job.keeper_identity.copy()
            def progress():
                if not progress_file.exists():return 0
                return len(progress_file.read_text(encoding="ascii").splitlines())
            def proof(state=None):
                distinct=[] if state is None else [state[k] for k in ("guard","worker","ssh")]
                return m.inspect(record,record["job_id"],m.Native(),separate=distinct)
            wait_for(lambda:progress()>0,"keeper-managed workload progress")
            old=h.start();first=wait_for(h.live_state,"first isolated transport")
            a=proof(first);before=progress()
            old.terminate()
            assert old.active_count()==0 and old.poll() is not None
            old.close()
            wait_for(lambda:progress()>before,"workload advances without transport")
            b=proof();during=progress()
            replacement=h.start()
            second=wait_for(lambda:h.live_state(previous_worker=first["worker"],
                                                previous_ssh=first["ssh"]),
                            "replacement transport")
            assert second["guard"]!=first["guard"]
            wait_for(lambda:progress()>during,"workload advances after replacement")
            c=proof(second);after=progress()
            assert a["root"]==b["root"]==c["root"]==original_identity
            assert a["keeper"]==b["keeper"]==c["keeper"]==original_keeper
            private_new_file(stop_file,b"fixture complete\n")
            result=job.wait()
            assert result==0 and job.active_count()==0 and job.keeper.poll()==0
            print(json.dumps({"result":"NATIVE_KEEPER_TRANSPORT_CONTINUITY_PASS",
                              "root_identity_unchanged":True,"keeper_identity_unchanged":True,
                              "progress":[before,during,after],"keeper_source_sha256":keeper_sha,
                              "old_tree_active_count":0,"new_transport_tree_alive":True,
                              "workload_exit_code":result,"keeper_clean_completion":True,
                              "elapsed_seconds":round(time.monotonic()-start,3),
                              "production_changed":False,"maintenance_authorized":False}),flush=True)
            job.close();job=None
    finally:
        if job is not None:
            # Only the disposable fixture's retained Job Object may be closed.
            if job.proc is not None and job.assigned and job.active_count():
                job.terminate()
            job.close()
        h.close()

if __name__=="__main__":main()
