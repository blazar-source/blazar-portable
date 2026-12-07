"""Transfer protocol, real Windows file handles and durable receipt tests."""
import base64
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from portable import chrome_native as c, chrome_transfer as t
from portable.settings import DEFAULTS, write

def scratch_parent():
    # AppData is deliberately forbidden by the normal workspace policy.
    return Path(os.environ.get("BLAZAR_TEST_WORKSPACE_PARENT",str(Path.home()/"Documents" if os.name=="nt" else Path(tempfile.gettempdir()))))

@unittest.skipUnless(os.name=="nt", "Chrome Native Messaging module is Windows-only")
class Transfers(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="blazar-file-fixture-",dir=scratch_parent())
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.work=self.root/"work";self.work.mkdir()
        self.cfg=self.root/"settings"/"settings.json"
        self.mailbox=self.root/"mailbox"
        write(self.cfg,{**DEFAULTS,"enabled_modules":["core","chrome"],"permissions":{"allowed_roots":[str(self.work)]}})
        c.provision_root(self.mailbox,self.cfg)

    def test_source_policy_and_file_identity(self):
        p=self.work/"image.png";p.write_bytes(b"synthetic")
        with t.open_source(self.cfg,str(p)) as (_,stream,info):
            self.assertEqual(stream.read(),b"synthetic")
            self.assertEqual(info.st_size,9)
        outside=self.root/"other.png";outside.write_bytes(b"outside")
        with self.assertRaises(ValueError):
            with t.open_source(self.cfg,str(outside)):pass
        private=self.work/"credentials.txt";private.write_text("fixture")
        with self.assertRaises(ValueError):
            with t.open_source(self.cfg,str(private)):pass
        wrong=self.work/"data.exe";wrong.write_bytes(b"fixture")
        with self.assertRaises(ValueError):
            with t.open_source(self.cfg,str(wrong)):pass
        with self.assertRaises(ValueError):t.origin("https://example.org/path")
        with self.assertRaises(ValueError):t.origin("http://example.org")
        with self.assertRaises(ValueError):t.page_args(1,"","https://example.org")

    @unittest.skipUnless(os.name=="nt","real Windows Native Messaging lease")
    def test_real_native_upload_chunks_receipt_and_revocation(self):
        data=bytes(range(256))*1025 # three frames, no secret data
        path=self.work/"synthetic.txt";path.write_bytes(data)
        cmd=[sys.executable,"-B","-c","from pathlib import Path;from portable.chrome_native import serve_native;import sys;raise SystemExit(serve_native(Path(sys.argv[1]),sys.stdin.buffer,sys.stdout.buffer))",str(self.mailbox)]
        proc=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            def exchange(value):
                c.write_frame(proc.stdin,value);return c.read_frame(proc.stdout)
            self.assertEqual(exchange({"type":"poll"}),{"type":"idle"})
            queued=t.upload(self.mailbox,self.cfg,7,"#file",str(path),"https://example.org")
            self.assertTrue(queued["ok"],queued)
            self.assertEqual(t.status(self.mailbox,self.cfg,queued["transfer_id"])["state"],"queued")
            # An unrelated browser command cannot interleave with transfer.
            self.assertFalse(c.call(self.mailbox,self.cfg,"tabs")["ok"])
            self.assertFalse(t.upload(self.mailbox,self.cfg,7,"#file",str(path),"https://example.org")["ok"])
            req=exchange({"type":"poll"})
            self.assertEqual(req["id"],queued["transfer_id"])
            self.assertEqual(req["request"]["action"],"upload")
            meta=req["request"]["args"]
            self.assertNotIn("path",meta)
            self.assertEqual(meta["name"],path.name)
            self.assertEqual(meta["size"],len(data))
            self.assertEqual(t.status(self.mailbox,self.cfg,req["id"])["state"],"transferring")
            received=bytearray();seq=0
            while True:
                chunk=exchange({"type":"upload_next","id":req["id"],"seq":seq})
                self.assertEqual(chunk["type"],"upload_chunk")
                self.assertEqual(chunk["seq"],seq)
                received.extend(base64.b64decode(chunk["data"],validate=True));seq+=1
                if chunk["eof"]:break
            self.assertEqual(seq,3)
            self.assertEqual(hashlib.sha256(received).digest(),hashlib.sha256(data).digest())
            result={"ok":True,"state":"selected","bytes":len(data),"selection_only":True}
            self.assertEqual(exchange({"type":"result","id":req["id"],"result":result}),{"type":"ack"})
            self.assertEqual(t.status(self.mailbox,self.cfg,req["id"])["state"],"selected")
            self.assertEqual(exchange({"type":"poll"}),{"type":"idle"})
            next_file=self.work/"changed.txt";next_file.write_text("old")
            next_request=t.upload(self.mailbox,self.cfg,7,"#file",str(next_file),"https://example.org")
            next_file.write_text("changed length")
            self.assertEqual(exchange({"type":"poll"}),{"type":"idle"})
            self.assertEqual(t.status(self.mailbox,self.cfg,next_request["transfer_id"])["state"],"not_submitted")
            # Exercise the native host's normal EOF path so its exclusive
            # Windows connection lease is closed before fixture cleanup.
            # Termination is reserved for a failed or hung test.
            proc.stdin.close()
            proc.wait(timeout=5)
            self.assertEqual(proc.returncode,0)
        finally:
            if proc.poll() is None:proc.terminate();proc.wait(timeout=5)
            for f in (proc.stdin,proc.stdout,proc.stderr):f.close()

    @unittest.skipUnless(os.name=="nt","real Windows safe rename")
    def test_download_copy_hash_no_overwrite_and_receipt_binding(self):
        ident="a"*32
        source=self.root/"downloads"/"BLAZAR-Transfers"/ident/"payload.txt"
        source.parent.mkdir(parents=True);data=b"synthetic download"*100000
        source.write_bytes(data)
        dest=self.work/"asset.txt"
        saved=t.save_download(self.cfg,str(source),str(dest),ident,"payload.txt",len(data))
        self.assertEqual(saved["sha256"],hashlib.sha256(data).hexdigest())
        self.assertEqual(dest.read_bytes(),data)
        with self.assertRaises(OSError):t.save_download(self.cfg,str(source),str(dest),ident,"payload.txt",len(data))
        self.assertEqual(dest.read_bytes(),data)
        self.assertFalse(list(self.work.glob(".blazar-download-*")))
        with self.assertRaises(ValueError):t.save_download(self.cfg,str(source),str(self.work/"new.txt"),"b"*32,"payload.txt",len(data))
        with self.assertRaises(ValueError):t.save_download(self.cfg,str(source),str(self.work/"new.txt"),ident,"payload.txt",len(data)-1)

    @unittest.skipUnless(os.name=="nt","real Windows durable download receipt")
    def test_download_status_is_idempotent(self):
        dest=self.work/"asset.txt"
        with patch.object(c,"call",return_value={"ok":True,"download_id":31}) as rpc:
            result=t.download(self.mailbox,self.cfg,7,"#download",str(dest),"https://example.org")
            self.assertTrue(result["ok"],result)
            args=rpc.call_args.kwargs
            self.assertNotIn("destination",args)
        ident=result["transfer_id"]
        source=self.root/"downloads"/"BLAZAR-Transfers"/ident/"payload.txt"
        source.parent.mkdir(parents=True);source.write_bytes(b"synthetic")
        with patch.object(c,"call",return_value={"ok":True,"state":"complete","filename":str(source),"size":9}) as rpc:
            from threading import Event
            from portable.chrome_download_delivery import deliver
            queued=t.status(self.mailbox,self.cfg,ident)
            self.assertEqual(queued["state"],"save_queued",queued)
            self.assertFalse(dest.exists())
            deliver(self.cfg,t.folder_for(self.mailbox,ident),ident,Event())
            a=t.status(self.mailbox,self.cfg,ident)
            b=t.status(self.mailbox,self.cfg,ident)
            self.assertEqual(a,b)
            self.assertEqual(a["state"],"saved",a)
            self.assertEqual(rpc.call_count,1)
        self.assertEqual(dest.read_bytes(),b"synthetic")

    @unittest.skipUnless(os.name=="nt","real Windows durable terminal receipt")
    def test_terminal_export_failure_persists_without_replaying(self):
        dest=self.work/"asset.txt"
        with patch.object(c,"call",return_value={"ok":True,"download_id":-1,"state":"awaiting_download"}):
            result=t.download(self.mailbox,self.cfg,7,"click:ref:fixture",str(dest),"https://example.org")
        ident=result["transfer_id"]
        # A transport error alone is not proof of terminal browser outcome.
        with patch.object(c,"call",return_value={"ok":False,"error":"request timed out","retry_safe":False}):
            self.assertFalse(t.status(self.mailbox,self.cfg,ident)["ok"])
        self.assertFalse((t.folder_for(self.mailbox,ident)/"result.json").exists())
        terminal={"ok":False,"state":"outcome_unknown","retry_safe":False,"error":"No attributable export observed"}
        with patch.object(c,"call",return_value=terminal) as rpc:
            a=t.status(self.mailbox,self.cfg,ident);b=t.status(self.mailbox,self.cfg,ident)
            self.assertEqual(a,b);self.assertEqual(a["state"],"outcome_unknown")
            self.assertEqual(rpc.call_count,1)
        self.assertTrue((t.folder_for(self.mailbox,ident)/"result.json").is_file())
        self.assertFalse(dest.exists())

    def test_start_failure_is_durable_and_legacy_refusal_is_uncertain(self):
        for i,(response,state,retry) in enumerate((
            ({"ok":False,"error":"bad target","execution_state":"not_submitted"},"not_submitted",True),
            ({"ok":False,"error":"legacy browser refusal"},"outcome_unknown",False),
        )):
            with patch.object(c,"call",return_value=response) as rpc:
                result=t.download(self.mailbox,self.cfg,7,"ref:fixture",str(self.work/f"asset{i}.glb"),"https://example.org")
                self.assertEqual(result["state"],state)
                self.assertIs(result["retry_safe"],retry)
                self.assertRegex(result["transfer_id"],r"^[0-9a-f]{32}$")
                self.assertEqual(t.status(self.mailbox,self.cfg,result["transfer_id"]),result)
                self.assertEqual(rpc.call_count,1)
                self.assertTrue((t.folder_for(self.mailbox,result["transfer_id"])/"result.json").exists())

if __name__=="__main__":unittest.main()
