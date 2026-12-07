"""Asynchronous local browser delivery; synthetic Windows fixtures only."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from portable import chrome_native as native, chrome_transfer as transfer
from portable import chrome_download_delivery as delivery
from portable.resumable_transfer import CHUNK_BYTES, _load, _journal
from portable.settings import write, read
from portable.terminal_jobs import get_json


@unittest.skipUnless(os.name == "nt", "Windows native host delivery")
class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-delivery-test-",
                                              dir=Path.home() / "Documents")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / "settings" / "settings.json"
        self.work = self.root / "work"
        self.work.mkdir()
        self.mailbox = self.root / "mailbox"
        write(self.config, {"schema_version": 1, "topology": "local",
                           "enabled_modules": ["core", "chrome"],
                           "permissions": {"allowed_roots": [str(self.work)]}})
        native.provision_root(self.mailbox, self.config)
        self.dest = self.work / "asset.zip"
        with patch.object(native, "call", return_value={"ok": True, "download_id": 31}):
            started = transfer.download(self.mailbox, self.config, 7,
                                        "#download", str(self.dest), "https://example.org")
        self.assertTrue(started["ok"], started)
        self.ident = started["transfer_id"]
        self.folder = transfer.folder_for(self.mailbox, self.ident)
        self.source = self.root / "downloads" / "BLAZAR-Transfers" / self.ident / "payload.zip"
        self.source.parent.mkdir(parents=True)
        self.source.write_bytes(b"synthetic download" * 1000)

    def complete_reply(self):
        return {"ok": True, "state": "complete",
                "filename": str(self.source), "size": self.source.stat().st_size}

    def queue(self):
        with patch.object(native, "call", return_value=self.complete_reply()):
            result = transfer.status(self.mailbox, self.config, self.ident)
        self.assertEqual(result["state"], "save_queued", result)
        return result

    def state(self):
        return transfer.status(self.mailbox, self.config, self.ident)

    def test_worker_finishes_and_status_never_requeries_browser(self):
        queued = self.queue()
        self.assertEqual(queued["bytes"], 0)
        self.assertFalse(self.dest.exists())
        with patch.object(native, "call", side_effect=AssertionError("No second browser action")):
            delivery.deliver(self.config, self.folder, self.ident, threading.Event())
            done = self.state()
            self.assertEqual(done["state"], "saved")
            self.assertEqual(self.state(), done)
        self.assertEqual(self.dest.read_bytes(), self.source.read_bytes())
        self.assertEqual(done["sha256"], hashlib.sha256(self.source.read_bytes()).hexdigest())

    def test_monitor_automatically_checks_and_saves_without_chat_poll(self):
        runner = delivery.DeliveryRunner(self.mailbox)
        self.addCleanup(runner.close)
        with patch.object(native, "call", return_value=self.complete_reply()) as rpc:
            runner.tick(self.config)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not (self.folder / "result.json").exists():
                time.sleep(.02)
            runner.close()
            self.assertEqual(rpc.call_count, 1)
            self.assertEqual(rpc.call_args.args[2], "download_check")
        self.assertEqual(self.state()["state"], "saved")
        self.assertEqual(self.dest.read_bytes(), self.source.read_bytes())

    def test_changed_attributed_source_never_published(self):
        self.queue()
        self.source.write_bytes(b"modified source")
        delivery.deliver(self.config, self.folder, self.ident, threading.Event())
        self.assertEqual(self.state()["state"], "save_failed")
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.source.read_bytes(), b"modified source")

    def test_collision_preserves_both_files(self):
        self.queue()
        self.dest.write_bytes(b"existing destination")
        delivery.deliver(self.config, self.folder, self.ident, threading.Event())
        self.assertEqual(self.state()["state"], "save_failed")
        self.assertEqual(self.dest.read_bytes(), b"existing destination")
        self.assertTrue(self.source.exists())

    def test_permission_change_prevents_delivery(self):
        self.queue()
        settings = read(self.config)
        settings["permissions"]["allowed_roots"] = []
        write(self.config, settings)
        delivery.deliver(self.config, self.folder, self.ident, threading.Event())
        self.assertEqual(self.state()["state"], "save_failed")
        self.assertFalse(self.dest.exists())
        self.assertTrue(self.source.exists())

    def test_pause_resume_reuses_verified_checkpoint(self):
        self.source.write_bytes(b"x" * (CHUNK_BYTES * 2 + 17))
        self.queue()
        # Simulate a host disconnect after one durable chunk.
        original = delivery.resume_copy
        stop = threading.Event()
        checks = [0]
        def paused(*args, **kwargs):
            def cancelled():
                checks[0] += 1
                return checks[0] >= 3
            kwargs["cancelled"] = cancelled
            kwargs["checkpoint_bytes"] = CHUNK_BYTES
            return original(*args, **kwargs)
        with patch.object(delivery, "resume_copy", side_effect=paused):
            delivery.deliver(self.config, self.folder, self.ident, stop)
        self.assertFalse((self.folder / "result.json").exists())
        self.assertFalse(self.dest.exists())
        checkpoint = _load(_journal(self.config, self.source, self.dest, create=False))
        self.assertEqual(checkpoint["offset"], CHUNK_BYTES)
        self.assertEqual(self.state()["bytes"], CHUNK_BYTES)
        delivery.deliver(self.config, self.folder, self.ident, threading.Event())
        result = self.state()
        self.assertEqual(result["state"], "saved")
        self.assertEqual(result["resumed_bytes"], CHUNK_BYTES)
        self.assertEqual(self.dest.read_bytes(), self.source.read_bytes())

    def test_no_replay_of_legacy_unknown_save_claim(self):
        from portable.terminal_jobs import put
        put(self.folder / "save-claimed.json", {"time": time.time()})
        runner = delivery.DeliveryRunner(self.mailbox)
        with patch.object(native, "call", side_effect=AssertionError("Do not replay")):
            runner.tick(self.config)
            time.sleep(.15)
            runner.close()
        self.assertFalse((self.folder / "delivery.json").exists())
        self.assertFalse(self.dest.exists())

    def test_wrong_owned_route_rejected(self):
        bad = self.source.parent.parent / ("f" * 32) / "payload.zip"
        bad.parent.mkdir()
        bad.write_bytes(b"not the attributed download")
        reply = {**self.complete_reply(), "filename": str(bad), "size": bad.stat().st_size}
        with patch.object(native, "call", return_value=reply):
            self.assertEqual(self.state()["state"], "save_failed")
        self.assertFalse(self.dest.exists())


@unittest.skipUnless(os.name == "nt", "Windows native mailbox priority")
class NativeDeliveryPriorityTests(unittest.TestCase):
    def test_foreground_dispatch_precedes_queued_background_check(self):
        import concurrent.futures
        import subprocess
        import sys
        with tempfile.TemporaryDirectory(prefix="blazar-delivery-priority-",
                                         dir=Path.home()/"Documents") as tmp:
            root=Path(tmp);cfg=root/"settings"/"settings.json";mailbox=root/"mailbox"
            write(cfg,{"schema_version":1,"topology":"local","enabled_modules":["core","chrome"],
                       "permissions":{"allowed_roots":[],"chrome_file_access":"user_files"}})
            native.provision_root(mailbox,cfg)
            cmd=[sys.executable,"-B","-c","from pathlib import Path;from portable.chrome_native import serve_native;import sys;raise SystemExit(serve_native(Path(sys.argv[1]),sys.stdin.buffer,sys.stdout.buffer))",str(mailbox)]
            proc=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            def exchange(row):
                native.write_frame(proc.stdin,row);return native.read_frame(proc.stdout)
            def queued(n):
                deadline=time.monotonic()+5
                while time.monotonic()<deadline:
                    if sum((f/"request.json").exists() for f in (mailbox/"requests").glob("req-*"))==n:return
                    time.sleep(.02)
                self.fail("Native request reservation not found")
            try:
                self.assertEqual(exchange({"type":"poll"}),{"type":"idle"})
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    bg=pool.submit(native.call,mailbox,cfg,"download_check",_background=True,
                                   transfer_id="a"*32,name="payload.txt",download_id=31)
                    queued(1)
                    fg=pool.submit(native.call,mailbox,cfg,"status")
                    queued(2)
                    req=exchange({"type":"poll"})
                    self.assertEqual(req["request"]["action"],"status")
                    self.assertEqual(exchange({"type":"result","id":req["id"],"result":{"ok":True,"connected":True}}),{"type":"ack"})
                    self.assertTrue(fg.result(timeout=5)["connected"])
                    req=exchange({"type":"poll"})
                    self.assertEqual(req["request"]["action"],"download_check")
                    self.assertEqual(exchange({"type":"result","id":req["id"],"result":{"ok":True,"state":"downloading"}}),{"type":"ack"})
                    self.assertEqual(bg.result(timeout=5)["state"],"downloading")
                proc.stdin.close();self.assertEqual(proc.wait(timeout=10),0)
            finally:
                if proc.poll() is None:proc.terminate();proc.wait(timeout=10)
                for stream in (proc.stdin,proc.stdout,proc.stderr):
                    if not stream.closed:stream.close()


if __name__ == "__main__":
    unittest.main()
