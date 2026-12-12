"""Native shared-terminal acceptance with disposable, explicit owner grants."""
import asyncio
import copy
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from portable.files_terminal import Runtime, executable_hash, validate_grants, TOOLS
from portable.settings import DEFAULTS, write
from portable.server import build

ROOT=Path(__file__).resolve().parents[1]

@unittest.skipUnless(os.name=="nt","Windows native acceptance")
class SharedTerminalTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="portable-shared-terminal-",dir=Path.home())
        self.addCleanup(self.temp.cleanup)
        base=Path(self.temp.name)
        self.work=base/"work";self.work.mkdir()
        self.config=base/"cfg"/"settings.json"
        self.settings=copy.deepcopy(DEFAULTS)
        self.settings["enabled_modules"].append("files-terminal")
        self.settings["permissions"]["allowed_roots"]=[str(self.work)]
        exe=str(Path(sys.executable).resolve())
        self.settings["permissions"]["terminal_commands"]=[
            {"id":"plain","argv":[exe,"-c","print('FIXTURE')"],"cwd":str(self.work),"sha256":executable_hash(exe)},
            {"id":"interactive","argv":[exe,"-i"],"cwd":str(self.work),"sha256":executable_hash(exe),"interactive":True},
        ]
        write(self.config,self.settings)
        self.runtime=Runtime(self.config,self.settings)
        self.addCleanup(self.runtime.close_interactive)

    def call(self,action,**args):
        return self.runtime.interactive(action,**args)

    def wait_output(self,sid,marker,timeout=10):
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            r=self.call("output",session_id=sid,offset=0,max_bytes=65536)
            if marker in r.get("data",""):return r["data"]
            time.sleep(.05)
        self.fail("Missing actual fixture marker "+marker+"; last output "+repr(r.get("data","")[-800:].replace("QATestSecret1234","[REDACTED]")))

    def test_catalog_and_grant_separation(self):
        tools=asyncio.run(build(self.settings,self.config).list_tools())
        self.assertEqual({x.name for x in tools},{"portable_status",*TOOLS})
        self.assertFalse(self.call("start",command_id="plain",visible=False)["ok"])
        self.assertFalse(self.call("start",session_id="unknown",visible=False)["ok"])
        self.assertTrue(self.runtime.terminal("plain",10)["ok"])
        self.assertIn({"id":"interactive","interactive":True},self.runtime.commands()["commands"])
        bad=copy.deepcopy(self.settings["permissions"]["terminal_commands"])
        bad[1]["interactive"]="true"
        with self.assertRaises(ValueError):validate_grants(bad)

    def test_hidden_input_reuse_stop_and_revocation(self):
        result=self.call("start",command_id="interactive",client_key="hidden",visible=False)
        self.assertTrue(result["ok"],result);sid=result["session_id"]
        self.assertFalse(result["visible"])
        self.wait_output(sid,">>>")
        self.assertTrue(self.call("input",session_id=sid,text="print('HIDDEN-'+'OK')")["ok"])
        self.wait_output(sid,"HIDDEN-OK")
        r=self.call("start",session_id=sid,visible=False)
        self.assertTrue(r["reused"]);self.assertEqual(r["pid"],result["pid"])
        self.assertTrue(self.call("stop",session_id=sid)["ok"])
        self.assertFalse(self.call("start",command_id="interactive",client_key="hidden",visible=False)["ok"])
        result=self.call("start",command_id="interactive",client_key="revocation",visible=False)
        self.assertTrue(result["ok"],result)
        session=self.runtime.shared_sessions.sessions[result["session_id"]]
        changed=copy.deepcopy(self.settings)
        changed["permissions"]["terminal_commands"]=[]
        write(self.config,changed)
        deadline=time.monotonic()+5
        while session.alive and time.monotonic()<deadline:time.sleep(.1)
        self.assertFalse(session.alive)
        self.assertFalse(self.call("input",session_id=session.sid,text="print('DENIED')")["ok"])

    @unittest.skipUnless(os.environ.get("BLAZAR_VISIBLE_NATIVE_TEST")=="1","explicit native desktop fixture")
    def test_visible_protected_input_and_resume(self):
        r=self.call("start",command_id="interactive",client_key="visible",visible=True)
        self.assertTrue(r["ok"],r);sid=r["session_id"]
        self.assertTrue(r["visible"])
        self.wait_output(sid,">>>")
        s=self.runtime.shared_sessions.sessions[sid]
        def local_input(value):
            subprocess.run([sys.executable,"-I","-B",str(ROOT/"tests/_shared_console_fixture.py"),
                            str(s.console.proc.pid),value],check=True,timeout=8,
                           creationflags=subprocess.CREATE_NO_WINDOW,capture_output=True)
        self.assertTrue(self.call("input",session_id=sid,text="import getpass; value=getpass.getpass('FIXTURE '+'PASSWORD: '); print('PROTECTED-'+'OK' if len(value)==16 else 'BAD')")["ok"])
        self.wait_output(sid,"FIXTURE PASSWORD: ")
        synthetic="QATestSecret1234"
        local_input(synthetic)
        output=self.wait_output(sid,"PROTECTED-OK")
        self.assertNotIn(synthetic,output)
        local_input("print('LOCAL-'+'OK')")
        self.wait_output(sid,"LOCAL-OK")
        self.assertTrue(self.call("input",session_id=sid,text="print('AGENT-'+'RESUMED')")["ok"])
        self.wait_output(sid,"AGENT-RESUMED")
        self.assertTrue(self.call("input",session_id=sid,text="import time; print('LONG-'+'START'); time.sleep(30)")["ok"])
        self.wait_output(sid,"LONG-START")
        self.assertTrue(self.call("input",session_id=sid,keys=["ctrl+c"])["ok"])
        self.wait_output(sid,"KeyboardInterrupt")
        # Let the application complete its own Ctrl+C cleanup/prompt redraw.
        time.sleep(.5)
        s.console.close()
        r2=self.call("start",session_id=sid,visible=True)
        self.assertTrue(r2["ok"],r2);self.assertEqual(r2["pid"],r["pid"])
        self.assertTrue(self.call("input",session_id=sid,text="print('REOPEN-'+'OK')")["ok"])
        self.assertNotIn(synthetic,self.wait_output(sid,"REOPEN-OK"))
        self.assertTrue(self.call("stop",session_id=sid)["ok"])

if __name__=="__main__":unittest.main()
