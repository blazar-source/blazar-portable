"""Metadata-only picker receipts; real file handles and fixture browser RPC."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from contextlib import nullcontext
from unittest.mock import patch

from portable import chrome_native as native, chrome_picker as picker, chrome_transfer as transfer
from portable.terminal_jobs import get_json


class PickerTests(unittest.TestCase):
    def setUp(self):
        base = Path.home() / "Documents" if os.name == "nt" else None
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-picker-protocol-", dir=base)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.work = self.root / "work"
        self.work.mkdir()
        self.config = self.root / "settings" / "settings.json"
        self.mailbox = self.root / "mailbox"
        self.mailbox.mkdir()
        self.settings = {"enabled_modules": ["core", "chrome"],
                         "permissions": {"allowed_roots": [str(self.work)]}}
        self.conn = "a" * 32
        self.calls = []
        self.reply = {"ok": True, "state": "awaiting_picker"}
        self.source = self.work / "fixture.zip"
        # Sparse fixture: metadata represents a file over the old limit.
        with self.source.open("xb") as f:
            f.truncate(transfer.MAX_UPLOAD + 1)
        for obj, name, value in (
                (transfer, "read", lambda _: self.settings),
                (native, "permitted", lambda *_: self.config),
                (native, "connection", lambda *_: self.conn),
                (native, "call", self.rpc),
                (transfer, "WorkerLease", lambda _: nullcontext())):
            guard = patch.object(obj, name, side_effect=value)
            guard.start()
            self.addCleanup(guard.stop)

    def rpc(self, root, config, action, **args):
        self.calls.append((action, args))
        return dict(self.reply)

    def arm(self):
        return transfer.upload(self.mailbox, self.config, 7, "ref:fixture:1",
                               str(self.source), "https://example.org")

    def test_large_file_uses_metadata_only_and_durable_selection_receipt(self):
        r = self.arm()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["transport"], "native_file_picker")
        self.assertEqual(r["size"], transfer.MAX_UPLOAD + 1)
        ident = r["transfer_id"]
        action, meta = self.calls[-1]
        self.assertEqual(action, "picker_arm")
        self.assertEqual(meta["name"], self.source.name)
        self.assertNotIn("path", meta)
        self.assertNotIn("source", meta)
        self.assertNotIn("data", meta)
        self.assertEqual(meta["mtime_ms"], self.source.stat().st_mtime_ns // 1_000_000)
        folder = transfer.folder_for(self.mailbox, ident)
        self.assertEqual(get_json(folder / "picker.json")["source"], str(self.source))
        self.reply = {"ok": True, "state": "selection_observed"}
        done = transfer.status(self.mailbox, self.config, ident)
        self.assertEqual(done["state"], "selection_observed")
        self.assertFalse(done["path_verified"])
        self.assertEqual(done["provider_completion"], "not_checked")
        before = len(self.calls)
        self.assertEqual(transfer.status(self.mailbox, self.config, ident), done)
        self.assertEqual(len(self.calls), before)

    def test_reconnect_and_source_change_do_not_confirm_selection(self):
        first = self.arm()
        self.reply = {"ok": True, "state": "selection_observed"}
        self.conn = "b" * 32
        self.assertEqual(transfer.status(self.mailbox, self.config,
                                        first["transfer_id"])["state"], "outcome_unknown")
        self.conn = "a" * 32
        with self.source.open("ab") as f:
            f.write(b"x")
        r = transfer.status(self.mailbox, self.config, first["transfer_id"])
        self.assertEqual(r["state"], "outcome_unknown")
        self.assertFalse(r["retry_safe"])

    def test_native_picker_can_be_explicit_for_small_or_empty_file(self):
        self.source.write_bytes(b"")
        result = transfer.upload(self.mailbox, self.config, 7, "picker:ref:fixture:1",
                                 str(self.source), "https://example.org")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["size"], 0)

    def test_invalid_selector_and_protected_source_never_arm(self):
        denied = transfer.upload(self.mailbox, self.config, 7, "#file",
                                 str(self.source), "https://example.org")
        self.assertFalse(denied["ok"])
        self.assertEqual(self.calls, [])
        protected = self.work / "credentials.txt"
        protected.write_bytes(b"synthetic denied fixture")
        denied = transfer.upload(self.mailbox, self.config, 7, "picker:ref:x:1",
                                 str(protected), "https://example.org")
        self.assertFalse(denied["ok"])
        self.assertEqual(self.calls, [])

    def test_cancel_does_not_claim_provider_completion(self):
        result = self.arm()
        self.reply = {"ok": True, "state": "picker_cancelled_or_unchanged"}
        done = transfer.status(self.mailbox, self.config, result["transfer_id"])
        self.assertEqual(done["state"], "picker_cancelled_or_unchanged")
        self.assertFalse(done["retry_safe"])
        self.assertEqual(done["provider_completion"], "not_checked")

    def test_uncertain_arm_keeps_durable_receipt(self):
        self.reply = {"ok": False, "outcome_unknown": True}
        result = self.arm()
        self.assertEqual(result["state"], "outcome_unknown")
        self.assertFalse(result["retry_safe"])
        self.reply = {"ok": True, "state": "awaiting_picker"}
        status = transfer.status(self.mailbox, self.config, result["transfer_id"])
        self.assertEqual(status["state"], "awaiting_picker")


@unittest.skipUnless(os.name == "nt", "real Windows Native Messaging protocol")
class NativePickerWireTests(unittest.TestCase):
    def test_metadata_only_roundtrip(self):
        import concurrent.futures
        import subprocess
        import sys
        import time
        from portable.settings import write
        with tempfile.TemporaryDirectory(prefix="blazar-picker-wire-",
                                       dir=Path.home() / "Documents") as tmp:
            root = Path(tmp)
            work = root / "work"
            work.mkdir()
            cfg = root / "settings" / "settings.json"
            mailbox = root / "mailbox"
            write(cfg, {"schema_version": 1, "topology": "local",
                       "enabled_modules": ["core", "chrome"],
                       "permissions": {"allowed_roots": [],
                                       "chrome_file_access": "user_files"}})
            native.provision_root(mailbox, cfg)
            source = work / "fixture.rpp"
            with source.open("xb") as stream:
                stream.truncate(transfer.MAX_UPLOAD + 1)
            cmd = [sys.executable, "-B", "-c",
                   "from pathlib import Path;from portable.chrome_native import serve_native;import sys;raise SystemExit(serve_native(Path(sys.argv[1]),sys.stdin.buffer,sys.stdout.buffer))",
                   str(mailbox)]
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE)
            def exchange(row):
                native.write_frame(proc.stdin, row)
                result = native.read_frame(proc.stdout)
                if result is None:
                    raise RuntimeError("Native fixture exited")
                return result
            def take_request(action):
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    req = exchange({"type": "poll"})
                    if req["type"] == "request":
                        self.assertEqual(req["request"]["action"], action)
                        return req
                    self.assertEqual(req["type"], "idle")
                    time.sleep(.05)
                self.fail("Native fixture request unavailable")
            try:
                self.assertEqual(exchange({"type": "poll"}), {"type": "idle"})
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    pending = pool.submit(transfer.upload, mailbox, cfg, 7,
                                          "ref:fixture:1", str(source), "https://example.org")
                    req = take_request("picker_arm")
                    meta = req["request"]["args"]
                    self.assertNotIn("path", meta)
                    self.assertNotIn("data", meta)
                    self.assertEqual(meta["size"], transfer.MAX_UPLOAD + 1)
                    self.assertEqual(exchange({"type": "result", "id": req["id"],
                        "result": {"ok": True, "state": "awaiting_picker"}}), {"type": "ack"})
                    armed = pending.result(timeout=10)
                    self.assertEqual(armed["state"], "awaiting_picker")
                    ident = armed["transfer_id"]
                    self.assertEqual(ident, meta["transfer_id"])
                    pending = pool.submit(transfer.status, mailbox, cfg, ident)
                    req = take_request("picker_status")
                    self.assertEqual(req["request"]["args"]["transfer_id"], ident)
                    self.assertEqual(exchange({"type": "result", "id": req["id"],
                        "result": {"ok": True, "state": "selection_observed"}}), {"type": "ack"})
                    done = pending.result(timeout=10)
                    self.assertEqual(done["state"], "selection_observed")
                    self.assertFalse(done["path_verified"])
                    self.assertEqual(done["provider_completion"], "not_checked")
                    self.assertEqual(transfer.status(mailbox, cfg, ident), done)
                proc.stdin.close()
                self.assertEqual(proc.wait(timeout=5), 0)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=5)
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    stream.close()


if __name__ == "__main__":
    unittest.main()
