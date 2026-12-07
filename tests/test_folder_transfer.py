"""Folder batches reuse the resumable file engine; no live data."""
import os
from pathlib import Path
import tempfile
import unittest

from portable.folder_transfer import copy_tree, folder_status
from portable.settings import write


@unittest.skipUnless(os.name == "nt", "Windows user-files mode")
class FolderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-folder-", dir=Path.home() / "Documents")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / "settings" / "settings.json"
        write(self.config, {"schema_version": 1, "topology": "local",
                           "enabled_modules": ["core", "chrome"],
                           "permissions": {"allowed_roots": [],
                                           "chrome_file_access": "user_files"}})
        self.source = self.root / "source"
        self.destination = self.root / "destination"
        self.source.mkdir()
        (self.source / "empty").mkdir()
        (self.source / "audio").mkdir()
        self.files = {"project.rpp": b"project", "audio/track.wav": b"audio",
                      "audio/empty.bin": b"", "notes.txt": b"notes"}
        for name, payload in self.files.items():
            (self.source / name).write_bytes(payload)

    def transfer(self, **kw):
        return copy_tree(self.config, self.source, self.destination, **kw)

    def test_batch_keeps_structure_and_reuses_completed_receipts(self):
        result = self.transfer()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["files"], len(self.files))
        self.assertEqual(result["directories"], 3)
        self.assertTrue((self.destination / "empty").is_dir())
        for name, payload in self.files.items():
            self.assertEqual((self.destination / name).read_bytes(), payload)
        before = (self.destination / "project.rpp").stat().st_mtime_ns
        result = self.transfer()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["already_copied"], len(self.files))
        self.assertEqual((self.destination / "project.rpp").stat().st_mtime_ns, before)
        self.assertTrue(folder_status(self.config, self.source, self.destination)["historical_receipt"])

    def test_pause_then_resume(self):
        def stop():
            return any(self.destination.glob("*.rpp")) or any(self.destination.glob("*.txt"))
        first = self.transfer(cancelled=stop)
        self.assertEqual(first["state"], "paused")
        self.assertGreater(first["files"], 0)
        final = self.transfer()
        self.assertTrue(final["ok"], final)
        self.assertGreaterEqual(final["already_copied"], 1)
        self.assertEqual(final["files"], len(self.files))

    def test_collision_and_overlap(self):
        self.destination.mkdir()
        (self.destination / "project.rpp").write_bytes(b"existing")
        result = self.transfer()
        self.assertEqual(result["state"], "blocked")
        self.assertEqual((self.destination / "project.rpp").read_bytes(), b"existing")
        with self.assertRaises(ValueError):
            copy_tree(self.config, self.source, self.source / "nested")

    def test_protected_file_not_silently_disclosed(self):
        (self.source / "credentials.txt").write_bytes(b"synthetic credential")
        result = self.transfer()
        self.assertEqual(result["state"], "blocked")
        self.assertFalse((self.destination / "credentials.txt").exists())


if __name__ == "__main__":
    unittest.main()
