"""Native, isolated Linux acceptance. Never starts the real root service."""
from __future__ import annotations
import base64
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from agents.linux import admin_broker as broker
from agents.linux.admin_relay import relay_admin
from bridge.server import admin_signer as signer

@unittest.skipUnless(sys.platform.startswith("linux") and Path("/usr/bin/ssh-keygen").is_file(), "native Linux OpenSSH required")
class AdminTests(unittest.TestCase):
    def setUp(self):
        # The signer requires protected parent directories, so use HOME rather
        # than a shared /tmp. No pre-existing keys or privileged files are read.
        self.tmp=tempfile.TemporaryDirectory(prefix="blazar-admin-fixture-",dir=Path.home())
        self.base=Path(self.tmp.name)
        self.policy=self.base/"policy";self.runtime=self.base/"run";self.state=self.base/"state"
        for p in (self.policy,self.runtime,self.state):p.mkdir(mode=0o700)
        self.uid=os.getuid()
        self.key=self.base/"signer"
        self.wrong=self.base/"wrong"
        for p in (self.key,self.wrong):
            subprocess.run(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(p)],check=True,capture_output=True)
        key=self.key.with_suffix(".pub").read_text().split()
        self.policy_value={"schema_version":1,"enabled":True,"owner_uid":self.uid,"scope":"full_root"}
        broker.write_json(self.policy/"policy.json",self.policy_value)
        allowed=self.policy/"allowed_signers"
        allowed.write_text('blazar-admin namespaces="blazar-linux-admin-v1" '+key[0]+' '+key[1]+'\n')
        allowed.chmod(0o600)
        self.jobs=broker.AdminJobs(self.state,env={**broker.ENV,"HOME":str(self.base)})
        self.b=broker.Broker(self.policy,self.runtime,self.jobs)
        self.sock=self.runtime/"broker.sock"
        # The fixture executor is the ordinary user running the tests, not root.
        self.server=broker.Server(self.sock,self.b)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.owner={"id":"isolated-owner","role":"operator"}

    def tearDown(self):
        self.jobs.shutdown()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def send(self,envelope):
        return relay_admin(envelope,str(self.sock),expected_uid=self.uid)

    def call(self,**kw):
        return signer.admin_operation(self.send,self.key,self.owner,**kw)

    def terminal(self,jid,seconds=8):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            r=self.call(action="status",job_id=jid)
            self.assertTrue(r["ok"],r)
            if r["state"] in broker.TERMINAL:return self.call(action="logs",job_id=jid)
            time.sleep(.08)
        self.fail("fixture did not finish")

    def test_real_signed_probe_and_owner_identity(self):
        p=self.call(action="probe")
        self.assertTrue(p["ok"],p)
        self.assertEqual(p["executor_uid"],self.uid)
        self.assertEqual(p["protocol"],broker.PROTOCOL)
        e=signer.sign_request(self.key,"probe",{},self.owner["id"])
        self.assertEqual(self.b.handle(e,self.uid+1)["error_code"],"admin_peer_denied")
        # A fake service running as this user is not a real privileged broker.
        if self.uid!=0:
            self.assertFalse(relay_admin(e,str(self.sock))["ok"])

    def test_viewer_and_missing_key_do_not_submit(self):
        def forbidden(_):self.fail("must not submit")
        self.assertFalse(signer.admin_operation(forbidden,self.key,{"role":"viewer","id":"v"},action="probe")["ok"])
        self.assertFalse(signer.admin_operation(forbidden,self.base/"absent",self.owner,action="probe")["ok"])
        self.assertFalse(self.call(command="true")["ok"])

    def test_bad_signature_and_tamper_refused(self):
        bad=signer.sign_request(self.wrong,"probe",{},self.owner["id"])
        self.assertEqual(self.send(bad)["error_code"],"admin_signature_denied")
        good=signer.sign_request(self.key,"probe",{},self.owner["id"])
        raw=json.loads(base64.b64decode(good["payload"]))
        raw["actor"]="forged"
        good["payload"]=base64.b64encode(broker.canonical(raw)).decode()
        self.assertEqual(self.send(good)["error_code"],"admin_signature_denied")
        self.assertFalse(self.send({"command":"true"})["ok"])

    def test_replay_and_expired(self):
        e=signer.sign_request(self.key,"probe",{},self.owner["id"])
        self.assertTrue(self.send(e)["ok"])
        self.assertEqual(self.send(e)["error_code"],"admin_request_replayed")
        from unittest.mock import patch
        with patch.object(signer.time,"time",return_value=time.time()-600):
            e=signer.sign_request(self.key,"probe",{},self.owner["id"])
        self.assertEqual(self.send(e)["error_code"],"admin_request_expired")

    def test_disabled_policy(self):
        broker.write_json(self.policy/"policy.json",{**self.policy_value,"enabled":False})
        self.assertEqual(self.call(action="probe")["error_code"],"admin_disabled")
        self.assertFalse(self.call(command="true",job_id="disabled")["ok"])
        self.assertFalse((self.state/"disabled").exists())

    def test_stdout_stderr_exit_code(self):
        r=self.call(command="printf hello; printf error >&2; exit 7",job_id="output")
        self.assertEqual(r["state"],"failed",r)
        self.assertEqual(r["exit_code"],7)
        self.assertEqual(r["stdout"],"hello")
        self.assertEqual(r["stderr"],"error")
        self.assertTrue(r["result_verified"])

    def test_stable_id_no_replay_and_conflict(self):
        target=self.base/"counter"
        kw=dict(command="printf x >> "+str(target),job_id="once",cwd=str(self.base),timeout_s=5)
        a=self.call(**kw);self.assertEqual(a["exit_code"],0,a)
        b=self.call(**kw);self.assertEqual(b["exit_code"],0,b)
        self.assertEqual(target.read_text(),"x")
        self.assertEqual(self.call(**{**kw,"command":"true"})["error_code"],"job_id_conflict")
        self.assertEqual(self.call(action="list")["total"],1)
        self.assertEqual((self.state/"once"/"request.json").stat().st_mode&0o777,0o600)

    def test_async_and_cancel(self):
        r=self.call(command="sleep 30",job_id="long",action="start",timeout_s=40)
        self.assertTrue(r["ok"])
        end=time.monotonic()+5
        while time.monotonic()<end:
            if self.call(action="status",job_id="long")["state"]=="running":break
            time.sleep(.05)
        self.assertTrue(self.call(action="cancel",job_id="long")["ok"])
        r=self.terminal("long")
        self.assertEqual(r["state"],"cancelled",r)
        self.assertTrue(r["result_verified"])

    def test_timeout(self):
        r=self.call(command="sleep 20",job_id="timeout",timeout_s=1,wait_s=6)
        self.assertEqual(r["state"],"timed_out",r)

    def test_bounded_logs_and_control_bytes(self):
        r=self.call(command="python3 -c 'import sys; sys.stdout.buffer.write(bytes([1])*1200000); sys.stderr.buffer.write(bytes([2])*1200000)'",
                    job_id="big",timeout_s=15,wait_s=15)
        self.assertEqual(r["state"],"finished",r.get("error_code"))
        self.assertTrue(r["logs_truncated"]["stdout"])
        self.assertTrue(r["logs_truncated"]["stderr"])
        self.assertTrue(r["stdout_response_truncated"])
        self.assertEqual(len(r["stdout"]),broker.LOG_RESPONSE)
        self.assertEqual(len(r["stderr"]),broker.LOG_RESPONSE)

    def test_restart_unknown_no_replay(self):
        body={"job_id":"abandoned","command":"touch "+str(self.base/"unexpected"),"cwd":"/","timeout_s":5}
        path=self.state/"abandoned";path.mkdir(mode=0o700)
        h=broker.digest(body)
        broker.write_json(path/"request.json",{"request":body,"request_sha256":h})
        broker.write_json(path/"status.json",{"job_id":"abandoned","state":"running","request_sha256":h})
        r=self.call(action="start",command=body["command"],job_id="abandoned",timeout_s=5)
        self.assertEqual(r["state"],"unknown",r)
        self.assertTrue(r["outcome_unknown"])
        self.assertFalse((self.base/"unexpected").exists())

    def test_transport_loss_does_not_repeat(self):
        calls=[]
        def lost(envelope):
            calls.append(envelope);raise OSError("fixture disconnect")
        r=signer.admin_operation(lost,self.key,self.owner,command="true",job_id="uncertain")
        self.assertTrue(r["outcome_unknown"])
        self.assertEqual(r["job_id"],"uncertain")
        self.assertEqual(len(calls),1)

    def test_installer_public_key_and_root_opt_in(self):
        spec=importlib.util.spec_from_file_location("admin_installer",ROOT/"installers/install-am02-admin.py")
        mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        self.assertEqual(mod.public_line(self.key.with_suffix(".pub")),(self.policy/"allowed_signers").read_bytes())
        self.assertEqual(mod.sha((ROOT/"agents/linux/admin_broker.py").read_bytes()),mod.BROKER_SHA256)
        if self.uid!=0:
            with self.assertRaises(ValueError):mod.require_owner()
        self.assertIn(b"KillMode=control-group",mod.UNIT_BYTES)
        self.assertIn(b"User=root",mod.UNIT_BYTES)


    def test_legacy_stdio_requires_explicit_owner_grant(self):
        grant=self.base/"am02-admin-stdio-owner.json"
        with self.assertRaises(PermissionError):signer.legacy_stdio_principal(self.base)
        broker.write_json(grant,{"schema_version":1,"owner_opt_in":False,"transport":"stdio"})
        with self.assertRaises(PermissionError):signer.legacy_stdio_principal(self.base)
        broker.write_json(grant,{"schema_version":1,"owner_opt_in":True,"transport":"stdio"})
        self.assertEqual(signer.legacy_stdio_principal(self.base)["role"],"operator")
        grant.chmod(0o644)
        with self.assertRaises(PermissionError):signer.legacy_stdio_principal(self.base)

    def test_bridge_patch_preserves_old_tools_and_legacy_is_explicit(self):
        from installers.am02_admin_bridge_patch import transform, tool_nodes
        import ast
        base="""from blazar_runtime import MCPServer
def _am02(): pass
def _ok(): pass
def _err(): pass
def _proxy_error(): pass
@server.tool()
def am02_exec(): pass
@server.tool()
def am02_jobs(): pass
@server.tool()
def am02_git(): pass
"""
        raw=base.encode()
        after=transform(raw)
        old=tool_nodes(ast.parse(raw));new=tool_nodes(ast.parse(after))
        self.assertEqual(set(new)-set(old),{"am02_sudo_exec"})
        self.assertTrue(all(new[k]==v for k,v in old.items()))
        with self.assertRaises(ValueError):transform(after)
        with self.assertRaises(ValueError):transform(raw,legacy_stdio=True)
        legacy=base.replace("from blazar_runtime import MCPServer","from mcp.server.mcpserver import MCPServer")
        legacy+="def main() -> None:\n    server.run(transport='stdio')\n"
        with self.assertRaises(ValueError):transform(legacy.encode())
        self.assertIn(b"legacy_stdio_principal(SECRETS_DIR)",transform(legacy.encode(),legacy_stdio=True))

if __name__=="__main__":unittest.main(verbosity=2)
