"""Package-root regression for the reviewed Windows Recovery pair."""
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
from tools.build_pilot_zip import validate_bundle_root

class BundleRootTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "_internal").mkdir()
        for name in ("LICENSE", "NOTICE", "BLAZAR-Portable.exe"):
            (self.root / name).write_bytes(b"fixture")
        data = bytearray(256)
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 0x3c, 0x40)
        data[0x40:0x44] = b"PE\0\0"
        struct.pack_into("<H", data, 0x40 + 24 + 68, 2)
        self.helper = self.root / "BLAZAR-Portable-Recovery.exe"
        self.helper.write_bytes(data)
        self.receipt = self.root / "portable-recovery-package.json"
        self.receipt.write_text(json.dumps({"entrypoint": "portable.recovery_entry",
            "sha256": hashlib.sha256(data).hexdigest()}), encoding="utf-8")
    def test_exact_recovery_pair(self):
        self.assertEqual(validate_bundle_root(self.root, "Windows"), "BLAZAR-Portable.exe")
    def test_foreign_root_refused(self):
        (self.root / "foreign.txt").touch()
        with self.assertRaises(ValueError):
            validate_bundle_root(self.root, "Windows")
    def test_missing_receipt_refused(self):
        self.receipt.unlink()
        with self.assertRaises(ValueError):
            validate_bundle_root(self.root, "Windows")
    def test_changed_helper_refused(self):
        self.helper.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            validate_bundle_root(self.root, "Windows")
    def test_console_helper_refused_even_with_matching_receipt(self):
        data = bytearray(self.helper.read_bytes())
        struct.pack_into("<H", data, 0x40 + 24 + 68, 3)
        self.helper.write_bytes(data)
        self.receipt.write_text(json.dumps({"entrypoint": "portable.recovery_entry",
            "sha256": hashlib.sha256(data).hexdigest()}), encoding="utf-8")
        with self.assertRaises(ValueError):
            validate_bundle_root(self.root, "Windows")
    def test_linux_without_windows_recovery(self):
        self.helper.unlink()
        self.receipt.unlink()
        (self.root / "BLAZAR-Portable.exe").rename(self.root / "BLAZAR-Portable")
        self.assertEqual(validate_bundle_root(self.root, "Linux"), "BLAZAR-Portable")
