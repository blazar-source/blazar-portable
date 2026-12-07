"""Local transfer engine: synthetic bytes, no external site or account."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from agents.windows.workspace_paths import WorkspacePaths
from portable.settings import write, read
from portable.stream_transfer import copy_verified, copy_user_file, CHUNK_BYTES


class StreamTransferTests(unittest.TestCase):
    def setUp(self):
        parent = Path.home() / "Documents" if os.name == "nt" else None
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-stream-test-", dir=parent)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.src = self.root / "source"
        self.dst = self.root / "destination"
        self.src.mkdir()
        self.dst.mkdir()
        self.source = self.src / "fixture.bin"
        self.destination = self.dst / "result.bin"
        self.payload = b"synthetic data" * 100
        self.source.write_bytes(self.payload)
        self.sp = WorkspacePaths([str(self.src)])
        self.dp = WorkspacePaths([str(self.dst)])

    def transfer(self, **kw):
        return copy_verified(self.sp, self.source, self.dp, self.destination, **kw)

    def test_exact_bytes_progress_and_existing_file(self):
        progress = []
        result = self.transfer(progress=lambda n, size: progress.append((n, size)))
        self.assertEqual(self.destination.read_bytes(), self.payload)
        self.assertEqual(result["sha256"], hashlib.sha256(self.payload).hexdigest())
        self.assertEqual(result["provider_completion"], "not_checked")
        self.assertEqual(progress[0], (0, len(self.payload)))
        self.assertEqual(progress[-1], (len(self.payload), len(self.payload)))
        self.source.write_bytes(b"new")
        with self.assertRaises(FileExistsError):
            self.transfer()
        self.assertEqual(self.destination.read_bytes(), self.payload)
        self.assertFalse(list(self.dst.glob(".blazar-transfer-*")))

    def test_cancel_during_stream_does_not_publish(self):
        self.source.write_bytes(b"x" * (CHUNK_BYTES + 101))
        checks = [0]
        def cancelled():
            checks[0] += 1
            return checks[0] >= 3
        with self.assertRaises(InterruptedError):
            self.transfer(cancelled=cancelled)
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.dst.glob(".blazar-transfer-*")))
        self.assertEqual(self.source.stat().st_size, CHUNK_BYTES + 101)
        # Re-running a not-published local copy is safe.
        self.assertTrue(self.transfer()["ok"])

    def test_size_mismatch_and_empty_file(self):
        with self.assertRaises(ValueError):
            self.transfer(expected_size=len(self.payload) + 1)
        self.assertFalse(self.destination.exists())
        self.source.write_bytes(b"")
        self.assertEqual(self.transfer()["bytes"], 0)
        self.assertEqual(self.destination.read_bytes(), b"")

    @unittest.skipUnless(os.name == "nt", "Windows user-files policy")
    def test_existing_permission_mode_and_protected_path(self):
        config = self.root / "settings" / "settings.json"
        settings = {"schema_version": 1, "topology": "local",
                    "enabled_modules": ["core", "chrome"],
                    "permissions": {"allowed_roots": [],
                                    "chrome_file_access": "user_files"}}
        write(config, settings)
        self.assertTrue(copy_user_file(config, self.source, self.destination)["ok"])
        self.assertEqual(self.destination.read_bytes(), self.payload)
        protected = self.src / "credentials.txt"
        protected.write_bytes(b"synthetic protected fixture")
        with self.assertRaises(ValueError):
            copy_user_file(config, protected, self.dst / "other.bin")
        settings["permissions"]["chrome_file_access"] = "workspaces"
        write(config, settings)
        with self.assertRaises(ValueError):
            copy_user_file(config, self.source, self.dst / "other.bin")

    @unittest.skipUnless(os.name == "nt", "Windows user-files policy")
    def test_owner_revocation_before_publication(self):
        config = self.root / "settings" / "settings.json"
        write(config, {"schema_version": 1, "topology": "local",
                       "enabled_modules": ["core", "chrome"],
                       "permissions": {"allowed_roots": [],
                                       "chrome_file_access": "user_files"}})
        def revoke_on_start(n, size):
            if n == 0:
                settings = read(config)
                settings["permissions"]["chrome_file_access"] = "workspaces"
                write(config, settings)
        with self.assertRaises(InterruptedError):
            copy_user_file(config, self.source, self.destination, progress=revoke_on_start)
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.dst.glob(".blazar-transfer-*")))


if __name__ == "__main__":
    unittest.main()
