"""Independent runner/rescue crash test on disposable signed loopback relays.

The parent fixture owns two alternative local transport processes (never
concurrently), a synthetic HMAC Agent and a real Keeper-managed job.
Separate spawned coordinator and rescue processes communicate over their
private inherited Pipe. Killing the coordinator cannot kill these fixtures.
No production SSH, task, adapter, credential or maintenance gate is used.
"""
from __future__ import annotations

import hashlib
import json
import multiprocessing as mp
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import shutil

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/"tools"))
sys.path.insert(0,str(ROOT/"tests"))

from agents.windows.agent_channel import AgentChannelClient
from agents.windows.tunnel_process import OwnedProcess, process_identity
from installers.safe_files import private_staging,private_new_file
from installers.transport_cutover import Transaction,digest,old_healthy,new_healthy
from smoke_tunnel_keeper_continuity import controller,load_inspector
from smoke_tunnel_recovery import wait_for
from test_tunnel_recovery import SignedAgent

RELAY=r"""
import select,socket,socketserver,sys
class Handler(socketserver.BaseRequestHandler):
 def handle(self):
  with socket.create_connection(('127.0.0.1',int(sys.argv[2])),timeout=2) as upstream:
   peers={self.request:upstream,upstream:self.request}
   while True:
    ready,_,_=select.select(list(peers),[],[],3)
    if not ready:return
    for incoming in ready:
     data=incoming.recv(65536)
     if not data:return
     peers[incoming].sendall(data)
class Server(socketserver.ThreadingTCPServer):
 allow_reuse_address=True
 daemon_threads=True
with Server(('127.0.0.1',int(sys.argv[1])),Handler) as server:
 server.serve_forever()
"""

METHODS=frozenset(("observe","preflight","rescue_preflight","activate_policy",
                   "stop_old","start_new","stop_new","restore_policy","restore_old"))


class Proxy:
    def __init__(self, pipe):
        self.pipe=pipe

    def __getattr__(self,name):
        if name not in METHODS:raise AttributeError(name)
        def call(plan):
            self.pipe.send((name,plan))
            ok,data=self.pipe.recv()
            if not ok:raise RuntimeError("Fixture adapter refused: "+data)
            return data
        return call


def child(pipe,directory,sha,mode,point):
    try:
        def fault(name):
            if name==point:os._exit(73)
        tx=Transaction(Path(directory),Proxy(pipe),fault=fault)
        result=tx.execute(sha) if mode=="execute" else tx.recover(sha)
        pipe.send(("finished",result["phase"]))
    finally:
        pipe.close()


def invoke(adapter,directory,sha,mode,point=None):
    ctx=mp.get_context("spawn")
    parent,remote=ctx.Pipe()
    proc=ctx.Process(target=child,args=(remote,str(directory),sha,mode,point))
    proc.start();remote.close();answer=None
    try:
        deadline=time.monotonic()+35
        while time.monotonic()<deadline:
            if parent.poll(.1):
                try:name,plan=parent.recv()
                except EOFError:break
                if name=="finished":
                    answer=plan;break
                assert name in METHODS and plan==adapter.plan
                try:value=getattr(adapter,name)(plan)
                except Exception as exc:parent.send((False,type(exc).__name__+": "+str(exc)))
                else:parent.send((True,value))
            elif not proc.is_alive():
                break
        proc.join(5)
        if proc.is_alive():
            raise AssertionError("Fixture coordinator did not exit")
        if point:
            assert proc.exitcode==73,(point,proc.exitcode,answer)
            return "crashed"
        assert proc.exitcode==0 and answer is not None,(proc.exitcode,answer)
        return answer
    finally:
        parent.close()
        if proc.is_alive():
            proc.terminate();proc.join(5)
        proc.close()


class Adapter:
    def __init__(self,agent,secret,job,record,inspector):
        self.agent,self.client=agent,AgentChannelClient(secret)
        self.job,self.record,self.inspector=job,record,inspector
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1",0));self.port=reserve.getsockname()[1]
        self.plan={"version":1,"id":secrets.token_hex(16),"profile":"fixture-loopback",
                   "before_sha256":hashlib.sha256(b"old-launch-policy").hexdigest(),
                   "after_sha256":hashlib.sha256(b"new-launch-policy").hexdigest(),
                   "continuity_sha256":digest({"root":record["process_identity"],
                                              "keeper":record["keeper_identity"]})}
        self.policy=self.plan["before_sha256"]
        self.old=None;self.new=None;self.new_starts=0;self.old_restores=0
        self.fail_start=False
        self.fail_verify=False
        self.old=self._start()

    def _signed(self):
        try:
            r=self.client.request_json("http://127.0.0.1:"+str(self.port)+"/health",timeout=1)
            return r.get("ok") is True and r.get("channel",{}).get("epoch")==self.agent.channel.epoch
        except Exception:
            return False

    def _start(self):
        p=OwnedProcess([str(Path(getattr(sys,"_base_executable",sys.executable)).absolute()),
                        "-I","-S","-B","-u","-c",RELAY,str(self.port),str(self.agent.port)],
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            wait_for(lambda:p.poll() is None and self._signed(),"fixture authenticated relay",5)
            return p
        except BaseException:
            p.close();raise

    def _stop(self,p):
        p.terminate();assert p.active_count()==0;p.close()

    def observe(self,plan):
        assert plan==self.plan
        running=[p for p in (self.old,self.new) if p is not None]
        if any(p.poll() is not None or p.active_count()<1 for p in running):
            raise RuntimeError("Unexpected relay identity or inactive owned tree")
        r=self.inspector.inspect(self.record,self.record["job_id"],self.inspector.Native(),
                                  separate=[p.identity for p in running])
        signed=self._signed() if running else False
        return {"policy":self.policy,"old_running":self.old is not None,
                "new_running":self.new is not None,
                "old_signed":self.old is not None and signed,
                "new_signed":self.new is not None and signed,
                "continuity_sha256":digest({"root":r["root"],"keeper":r["keeper"]}),
                "ownership_verified":True}

    def preflight(self,plan):
        return old_healthy(self.observe(plan),plan)

    def rescue_preflight(self,plan):
        return self.observe(plan)["ownership_verified"]

    def activate_policy(self,plan):
        assert old_healthy(self.observe(plan),plan)
        self.policy=plan["after_sha256"]

    def stop_old(self,plan):
        s=self.observe(plan)
        assert s["old_running"] and not s["new_running"] and self.policy==plan["after_sha256"]
        self._stop(self.old);self.old=None

    def start_new(self,plan):
        s=self.observe(plan);assert not s["old_running"] and not s["new_running"]
        assert self.policy==plan["after_sha256"]
        self.new_starts+=1
        if self.fail_start:raise OSError("fixture failure before launch")
        self.new=self._start()
        if self.fail_verify:self.agent.available=False

    def stop_new(self,plan):
        s=self.observe(plan);assert s["new_running"] and not s["old_running"]
        self._stop(self.new);self.new=None

    def restore_policy(self,plan):
        s=self.observe(plan);assert not s["new_running"]
        assert self.policy==plan["after_sha256"]
        self.policy=plan["before_sha256"]

    def restore_old(self,plan):
        s=self.observe(plan);assert not s["old_running"] and not s["new_running"]
        assert self.policy==plan["before_sha256"]
        self.agent.available=True
        self.old_restores+=1;self.old=self._start()

    def close(self):
        for p in (self.old,self.new):
            if p is not None:p.close()


def main():
    if os.name!="nt":raise RuntimeError("Windows native Keeper fixture required")
    root=private_staging(Path(tempfile.gettempdir()).resolve(),"blazar-transport-rescue-")
    secret=secrets.token_urlsafe(48);agent=SignedAgent(secret);job=None
    started=time.monotonic()
    try:
        base=private_staging(root,"keeper-");cls,keeper_sha=controller(base);m=load_inspector()
        progress_file=base/"progress.txt";finish=base/"finish"
        code=("import pathlib,sys,time\n"
              "p=pathlib.Path(sys.argv[1]); stop=pathlib.Path(sys.argv[2])\n"
              "with p.open('x',encoding='ascii') as f:\n"
              " for i in range(1200):\n"
              "  if stop.exists():break\n"
              "  f.write(str(i)+'\\n');f.flush();time.sleep(.1)\n")
        with (base/"stdout.log").open("xb") as out,(base/"stderr.log").open("xb") as err:
            job=cls([str(Path(getattr(sys,"_base_executable",sys.executable)).absolute()),
                     "-I","-S","-B","-u","-c",code,str(progress_file),str(finish)],
                    str(base),out,err,secrets.token_hex(16))
            job.spawn();job.start_keeper();job.resume()
            record={"job_id":"transport-rescue-fixture","state":"running","spawn_attempted":True,
                    "pid":job.identity["pid"],"process_identity":job.identity,
                    "keeper_identity":job.keeper_identity,"execution_id":job.execution_id,
                    "job_object":job.job_name,"keeper_protocol":m.PROTOCOL}
            def progress():
                return len(progress_file.read_text(encoding="ascii").splitlines()) if progress_file.exists() else 0
            wait_for(lambda:progress()>0,"keeper workload started")
            cases=[
                ("normal",None,None,False,"committed"),
                ("failed_candidate",None,None,True,"rolled_back"),
                ("failed_signed_verification",None,None,False,"rolled_back"),
                ("lost_runner_after_policy","effect_policy_intent",None,False,"rolled_back"),
                ("lost_runner_after_stop","effect_stop_old_intent",None,False,"rolled_back"),
                ("lost_runner_after_start","effect_start_new_intent",None,False,"rolled_back"),
                ("lost_rescue_after_stop_new","effect_start_new_intent","effect_stop_new_intent",False,"rolled_back"),
                ("lost_rescue_after_restore_old","effect_start_new_intent","effect_restore_old_intent",False,"rolled_back"),
                ("lost_reply_after_commit","after_committed",None,False,"committed")]
            for name,crash,rescue_crash,fail_start,want in cases:
                d=private_staging(root,"transaction-");a=Adapter(agent,secret,job,record,m)
                try:
                    a.fail_start=fail_start;a.fail_verify=(name=="failed_signed_verification");sha=digest(a.plan)
                    tx=Transaction.prepare(d,a.plan,a)
                    before=progress()
                    phase=invoke(a,d,sha,"execute",crash)
                    starts=a.new_starts
                    if crash:
                        assert phase=="crashed"
                        phase=invoke(a,d,sha,"recover",rescue_crash)
                        if rescue_crash:
                            assert phase=="crashed"
                            phase=invoke(a,d,sha,"recover")
                    assert phase==want and tx.status(sha)["phase"]==want
                    assert a.new_starts==starts
                    state=a.observe(a.plan)
                    assert (new_healthy(state,a.plan) if want=="committed" else old_healthy(state,a.plan))
                    assert a.old_restores<=1
                    wait_for(lambda:progress()>before,"workload advances across transaction",3)
                    print(json.dumps({"case":name,"result":phase,"signed_roundtrip":True,
                                      "workload_progress":[before,progress()],
                                      "candidate_starts":a.new_starts,"old_restores":a.old_restores,
                                      "keeper_continuity":True}),flush=True)
                finally:
                    a.close();agent.available=True
            private_new_file(finish,b"done\n");assert job.wait()==0
            assert job.active_count()==0 and job.keeper.poll()==0
            job.close();job=None
        assert len(agent.nonces)==len(set(agent.nonces))
        print(json.dumps({"result":"NATIVE_TRANSPORT_RESCUE_FIXTURE_PASS","cases":len(cases),
                          "fresh_signed_probes":len(agent.nonces),"keeper_clean_completion":True,
                          "keeper_source_sha256":keeper_sha,
                          "elapsed_seconds":round(time.monotonic()-started,3),
                          "transport":"synthetic_loopback_tcp_relay","production_changed":False,
                          "maintenance_authorized":False}),flush=True)
    finally:
        if job is not None:
            if job.proc is not None and job.assigned and job.active_count():job.terminate()
            job.close()
        agent.close();shutil.rmtree(root)

if __name__=="__main__":
    mp.freeze_support()
    main()
