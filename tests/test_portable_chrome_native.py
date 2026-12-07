"""Native Windows mailbox/stdio and MCP fixture; no real browser/account."""
import asyncio
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from portable import chrome_native as c
from portable.settings import DEFAULTS,write
from portable.server import build

class ChromeNativeTests(unittest.TestCase):
    def test_manifest_and_frame(self):
        m=json.loads((c.EXTENSION/"manifest.json").read_text())
        digest=hashlib.sha256(base64.b64decode(m["key"])).hexdigest()[:32]
        self.assertEqual("".join(chr(97+int(x,16)) for x in digest),c.EXT_ID)
        self.assertEqual(m["incognito"],"not_allowed")
        self.assertEqual(m["optional_host_permissions"],["https://*/*","<all_urls>"])
        self.assertFalse({"cookies","debugger","history","webRequest"}&set(m["permissions"]))
        stream=io.BytesIO();c.write_frame(stream,{"type":"poll"});stream.seek(0)
        self.assertEqual(c.read_frame(stream),{"type":"poll"})
        with self.assertRaises(ValueError):c.read_frame(io.BytesIO(b"\xff\xff\xff\x7f"))
        with self.assertRaises(ValueError):c.read_frame(io.BytesIO(b"\x05\x00\x00\x00{}"))

    @unittest.skipUnless(os.name=="nt","Windows native ACL fixture")
    def test_real_native_process_roundtrip_and_revocation(self):
        with tempfile.TemporaryDirectory(prefix="blazar-native-chrome-test-") as d:
            root=Path(d)/"bridge";cfg=Path(d)/"settings.json"
            chosen={**DEFAULTS,"enabled_modules":["core","chrome"]}
            write(cfg,chosen);c.provision_root(root,cfg)
            names={x.name for x in asyncio.run(build(chosen,cfg).list_tools())}
            self.assertEqual(names,{"portable_status",*c.TOOLS})
            self.assertFalse(c.call(root,cfg,"status")["ok"])
            cmd=[sys.executable,"-c","from pathlib import Path;from portable.chrome_native import serve_native;import sys;raise SystemExit(serve_native(Path(sys.argv[1]),sys.stdin.buffer,sys.stdout.buffer))",str(root)]
            proc=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                def exchange(value):
                    c.write_frame(proc.stdin,value);return c.read_frame(proc.stdout)
                self.assertEqual(exchange({"type":"poll"}),{"type":"idle"})
                result={}
                thread=threading.Thread(target=lambda:result.update(c.call(root,cfg,"open",url="https://example.org/")))
                thread.start()
                deadline=time.monotonic()+8
                while time.monotonic()<deadline:
                    req=exchange({"type":"poll"})
                    if req["type"]=="request":break
                    time.sleep(.1)
                self.assertEqual(req["request"],{"action":"open","args":{"url":"https://example.org/"}})
                self.assertEqual(exchange({"type":"poll"}),{"type":"idle"})
                self.assertEqual(exchange({"type":"result","id":req["id"],"result":{"ok":True,"tab_id":7}}),{"type":"ack"})
                thread.join(10)
                self.assertEqual(result,{"ok":True,"tab_id":7})
                self.assertFalse(list((root/"requests").glob("req-*")))
                self.assertEqual(exchange({"type":"poll"}),{"type":"idle"})
                # A claimed request cannot be picked up by a second poll.
                thread=threading.Thread(target=lambda:c.call(root,cfg,"snapshot",tab_id=7))
                thread.start()
                deadline=time.monotonic()+8
                while time.monotonic()<deadline:
                    req=exchange({"type":"poll"})
                    if req["type"]=="request":break
                    time.sleep(.1)
                self.assertEqual(req["request"]["action"],"snapshot")
                write(cfg,DEFAULTS)
                thread.join(5)
                self.assertFalse(c.call(root,cfg,"status")["ok"])
                c.write_frame(proc.stdin,{"type":"poll"})
                proc.wait(timeout=5)
                self.assertNotEqual(proc.returncode,0)
            finally:
                if proc.poll() is None:proc.terminate();proc.wait(timeout=5)
                proc.stdin.close();proc.stdout.close();proc.stderr.close()
