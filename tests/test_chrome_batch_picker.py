"""Synthetic batch preparation, durable receipts and authorization tests."""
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

from portable import chrome_batch_picker as batch, chrome_native as native, chrome_transfer as transfer
from portable.settings import write, read
from portable.terminal_jobs import get_json


@unittest.skipUnless(os.name == "nt", "Windows native file policy")
class BatchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-batch-picker-", dir=Path.home() / "Documents")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / "settings" / "settings.json"
        write(self.config, {"schema_version": 1, "topology": "local",
                           "enabled_modules": ["core", "chrome"],
                           "permissions": {"allowed_roots": [],
                                           "chrome_file_access": "user_files"}})
        self.mailbox = self.root / "mailbox"
        native.provision_root(self.mailbox, self.config)
        self.folder = self.root / "audio"
        (self.folder / "empty").mkdir(parents=True)
        (self.folder / "nested").mkdir()
        self.a = self.folder / "session.rpp"
        self.b = self.folder / "nested" / ("\u043c\u0443\u0437\u044b\u043a\u0430-" + chr(0x1f3b5) + ".wav")
        self.a.write_bytes(b"synthetic project")
        self.b.write_bytes(b"")
        self.conn = "a" * 32
        self.calls = []
        self.reply = {"ok": True, "state": "awaiting_picker"}
        for name, effect in (("connection", lambda *_: self.conn), ("call", self.rpc)):
            m = patch.object(native, name, side_effect=effect)
            m.start()
            self.addCleanup(m.stop)

    def rpc(self, root, config, action, **args):
        self.calls.append((action, args))
        return dict(self.reply)

    def upload(self, value, selector="ref:fixture:1", tab=7, origin="https://example.org"):
        return transfer.upload(self.mailbox, self.config, tab, selector, value, origin)

    def prepare(self, value):
        queued = self.upload(value)
        self.assertTrue(queued["ok"], queued)
        self.assertEqual(queued["state"], "preparing_batch")
        ident = queued["transfer_id"]
        folder = transfer.folder_for(self.mailbox, ident)
        self.assertEqual(self.calls, [])
        batch.process(self.config, folder, ident, threading.Event())
        return ident, folder

    def status(self, ident):
        return transfer.status(self.mailbox, self.config, ident)

    def test_folder_lifecycle_fresh_ref_and_no_path_metadata(self):
        ident, folder = self.prepare(str(self.folder))
        ready = self.status(ident)
        self.assertEqual(ready["state"], "batch_ready")
        self.assertEqual(ready["files"], 2)
        self.assertEqual(ready["size"], len(b"synthetic project"))
        self.assertEqual(ready["next_path"], "batch:" + ident)
        summary = get_json(folder / "batch-summary.json")
        rows = [batch.canonical(["audio/" + p.relative_to(self.folder).as_posix(),
                                 p.stat().st_size, p.stat().st_mtime_ns // 1_000_000])
                for p in (self.a, self.b)]
        self.assertEqual(summary["metadata_sha256"], batch.digest_rows(rows))
        armed = self.upload(ready["next_path"], "ref:fresh:2")
        self.assertEqual(armed["state"], "awaiting_picker", armed)
        action, meta = self.calls[-1]
        self.assertEqual(action, "picker_arm")
        self.assertEqual(meta["selector"], "ref:fresh:2")
        self.assertNotIn("path", meta)
        self.assertNotIn("paths", meta)
        self.assertEqual(set(meta["batch"]), {"mode", "count", "size", "metadata_sha256"})
        self.reply = {"ok": True, "state": "selection_observed"}
        self.assertEqual(self.status(ident)["state"], "verifying_batch")
        batch.process(self.config, folder, ident, threading.Event())
        result = self.status(ident)
        self.assertEqual(result["state"], "selection_observed")
        self.assertEqual(result["files"], 2)
        self.assertFalse(result["path_verified"])
        self.assertEqual(result["provider_completion"], "not_checked")
        before = len(self.calls)
        self.assertEqual(self.status(ident), result)
        self.assertEqual(len(self.calls), before)

    def test_multiple_file_selection_is_order_independent(self):
        ident, folder = self.prepare(json.dumps([str(self.b), str(self.a)]))
        summary = get_json(folder / "batch-summary.json")
        self.assertEqual(summary["mode"], "multiple")
        self.assertEqual(summary["count"], 2)
        spec = batch.selection(self.config, json.dumps([str(self.a), str(self.b)]))
        self.assertEqual(batch.scan(self.config, spec,
            expected_permission=batch.permission_key(read(self.config)["permissions"])), summary)

    def test_protected_descendant_refused_before_any_browser_request(self):
        (self.folder / "nested" / "credentials.txt").write_bytes(b"synthetic denied")
        ident, folder = self.prepare(str(self.folder))
        self.assertEqual(self.status(ident)["state"], "not_submitted")
        self.assertFalse((folder / "batch-summary.json").exists())
        self.assertEqual(self.calls, [])

    def test_changed_source_after_selection_never_confirmed(self):
        ident, folder = self.prepare(str(self.folder))
        self.assertTrue(self.upload("batch:" + ident)["ok"])
        self.a.write_bytes(b"changed")
        self.reply = {"ok": True, "state": "selection_observed"}
        self.assertEqual(self.status(ident)["state"], "verifying_batch")
        batch.process(self.config, folder, ident, threading.Event())
        self.assertEqual(self.status(ident)["state"], "outcome_unknown")

    def test_different_target_and_uncertain_arm_never_replay(self):
        ident, folder = self.prepare(str(self.folder))
        self.assertFalse(self.upload("batch:" + ident, tab=8)["ok"])
        self.assertFalse(self.upload("batch:" + ident, origin="https://other.example")["ok"])
        self.assertEqual(self.calls, [])
        self.reply = {"ok": False, "outcome_unknown": True}
        result = self.upload("batch:" + ident)
        self.assertEqual(result["state"], "outcome_unknown")
        self.assertEqual(self.upload("batch:" + ident)["state"], "outcome_unknown")
        self.assertEqual(len(self.calls), 1)

    def test_pause_resume_preparation_via_native_worker(self):
        queued = self.upload(str(self.folder))
        ident = queued["transfer_id"]
        folder = transfer.folder_for(self.mailbox, ident)
        stop = threading.Event()
        stop.set()
        batch.process(self.config, folder, ident, stop)
        self.assertEqual(self.status(ident)["state"], "preparing_batch")
        runner = batch.BatchRunner(self.mailbox)
        try:
            runner.tick(self.config)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not (folder / "batch-summary.json").exists():
                time.sleep(.025)
        finally:
            runner.close()
        self.assertEqual(self.status(ident)["state"], "batch_ready")

    def test_revoke_and_duplicate_selection(self):
        self.assertFalse(self.upload(json.dumps([str(self.a), str(self.a)]))["ok"])
        queued = self.upload(str(self.folder))
        folder = transfer.folder_for(self.mailbox, queued["transfer_id"])
        settings = read(self.config)
        settings["permissions"]["chrome_file_access"] = "workspaces"
        write(self.config, settings)
        batch.process(self.config, folder, queued["transfer_id"], threading.Event())
        self.assertEqual(self.status(queued["transfer_id"])["state"], "not_submitted")

    def test_empty_directory_not_representable_in_browser_file_list(self):
        ident, folder = self.prepare(str(self.folder / "empty"))
        self.assertEqual(self.status(ident)["state"], "not_submitted")
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
