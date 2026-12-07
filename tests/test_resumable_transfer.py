"""Synthetic owner-local transfer restart and publication tests."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from portable import resumable_transfer as r
from portable.settings import write, read
from portable.stream_transfer import CHUNK_BYTES


@unittest.skipUnless(os.name == "nt", "Windows owner-file access")
class ResumeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-resume-", dir=Path.home() / "Documents")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / "settings" / "settings.json"
        write(self.config, {"schema_version": 1, "topology": "local",
                           "enabled_modules": ["core", "chrome"],
                           "permissions": {"allowed_roots": [],
                                           "chrome_file_access": "user_files"}})
        self.src = self.root / "src"
        self.dst = self.root / "dst"
        self.src.mkdir()
        self.dst.mkdir()
        self.source = self.src / "audio.rpp"
        self.destination = self.dst / "audio.rpp"
        self.payload = b"q" * (CHUNK_BYTES * 2 + 57)
        self.source.write_bytes(self.payload)

    def transfer(self, **kw):
        return r.resume_copy(self.config, self.source, self.destination,
                             checkpoint_bytes=CHUNK_BYTES, **kw)

    def pause(self):
        count = [0]
        def stop():
            count[0] += 1
            return count[0] >= 3
        result = self.transfer(cancelled=stop)
        self.assertEqual(result["state"], "paused")
        self.assertEqual(result["bytes"], CHUNK_BYTES)
        self.assertFalse(self.destination.exists())
        return result

    def part(self):
        rec = r._load(r._journal(self.config, self.source, self.destination))
        return self.dst / rec["part"]

    def test_pause_resume_and_idempotent_publish(self):
        self.pause()
        saved = r.status(self.config, self.source, self.destination)
        self.assertEqual(saved["bytes"], CHUNK_BYTES)
        self.assertEqual(saved["state"], "paused")
        result = self.transfer()
        self.assertEqual(result["state"], "copied")
        self.assertEqual(result["resumed_bytes"], CHUNK_BYTES)
        self.assertEqual(self.destination.read_bytes(), self.payload)
        self.assertEqual(result["sha256"], hashlib.sha256(self.payload).hexdigest())
        self.assertTrue(self.transfer()["idempotent"])
        self.assertFalse(list(self.dst.glob(".blazar-transfer-*")))

    def test_crash_releases_lock_and_resumes(self):
        code = """import os,sys
from pathlib import Path
from portable.resumable_transfer import resume_copy
from portable.stream_transfer import CHUNK_BYTES
n=0
def stop():
    global n
    n+=1
    if n==3: os._exit(73)
    return False
resume_copy(*map(Path,sys.argv[1:]),cancelled=stop,checkpoint_bytes=CHUNK_BYTES)
"""
        result = subprocess.run([sys.executable, "-c", code, str(self.config),
                                 str(self.source), str(self.destination)], timeout=45)
        self.assertEqual(result.returncode, 73)
        self.assertEqual(r.status(self.config, self.source, self.destination)["bytes"], CHUNK_BYTES)
        result = self.transfer()
        self.assertEqual(result["resumed_bytes"], CHUNK_BYTES)
        self.assertEqual(self.destination.read_bytes(), self.payload)

    def test_verified_tail_and_prefix_mismatch(self):
        self.pause()
        part = self.part()
        with part.open("ab") as stream:
            stream.write(b"uncheckpointed tail")
        result = self.transfer()
        self.assertEqual(result["resumed_bytes"], CHUNK_BYTES)
        self.assertEqual(self.destination.read_bytes(), self.payload)

    def test_changed_prefix_rejected_without_overwrite(self):
        self.pause()
        part = self.part()
        with part.open("r+b") as stream:
            stream.write(b"!")
        with self.assertRaisesRegex(ValueError, "prefix"):
            self.transfer()
        self.assertFalse(self.destination.exists())
        with part.open("rb") as stream:
            self.assertEqual(stream.read(1), b"!")

    def test_staging_replacement_and_existing_destination(self):
        self.pause()
        part = self.part()
        part.rename(self.dst / "previous.part")
        part.write_bytes(b"other file")
        with self.assertRaisesRegex(ValueError, "identity"):
            self.transfer()
        self.assertEqual(part.read_bytes(), b"other file")
        self.destination.write_bytes(b"existing destination")
        with self.assertRaises(FileExistsError):
            self.transfer()
        self.assertEqual(self.destination.read_bytes(), b"existing destination")

    def test_source_change_rejected(self):
        self.pause()
        with self.source.open("ab") as stream:
            stream.write(b"changed")
        with self.assertRaisesRegex(ValueError, "identity"):
            self.transfer()
        self.assertFalse(self.destination.exists())

    def test_recover_after_rename_before_final_receipt(self):
        save = r._save
        def fail_final(path, record):
            if record["phase"] == "copied":
                raise OSError("injected final receipt failure")
            return save(path, record)
        with patch.object(r, "_save", fail_final):
            with self.assertRaises(OSError):
                self.transfer()
        self.assertEqual(self.destination.read_bytes(), self.payload)
        self.assertEqual(r.status(self.config, self.source, self.destination)["state"], "publishing")
        result = self.transfer()
        self.assertTrue(result["idempotent"])
        self.assertEqual(result["state"], "copied")

    def test_revocation_and_zero_length(self):
        self.source.write_bytes(b"")
        self.assertEqual(self.transfer()["bytes"], 0)
        self.assertTrue(self.destination.exists())
        settings = read(self.config)
        settings["permissions"]["chrome_file_access"] = "workspaces"
        write(self.config, settings)
        with self.assertRaises(ValueError):
            self.transfer()


if __name__ == "__main__":
    unittest.main()
