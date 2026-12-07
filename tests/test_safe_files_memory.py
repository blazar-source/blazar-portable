"""Regression: ctypes must not retain a new type for each private file check."""
import ctypes
import gc
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from installers.safe_files import private_staging, private_new_file, read_regular, atomic_json

@unittest.skipUnless(os.name == "nt" and hasattr(ctypes, "_pointer_type_cache"),
                     "Windows CPython ctypes cache regression")
class PrivateFileMemoryTests(unittest.TestCase):
    def exercise(self, operation, iterations):
        operation()
        gc.collect()
        before = len(ctypes._pointer_type_cache)
        for _ in range(iterations):
            operation()
        gc.collect()
        self.assertEqual(len(ctypes._pointer_type_cache), before,
                         "Private file checks retained new ctypes pointer types")

    def test_repeated_private_read(self):
        with tempfile.TemporaryDirectory(prefix="blazar-private-read-") as tmp:
            root = private_staging(Path(tmp), "private-")
            path = root / "receipt.json"
            data = b'{"fixture":true}'
            private_new_file(path, data)
            self.exercise(lambda: self.assertEqual(read_regular(path, private=True), data), 1000)

    def test_repeated_atomic_replace(self):
        with tempfile.TemporaryDirectory(prefix="blazar-private-replace-") as tmp:
            root = private_staging(Path(tmp), "private-")
            path = root / "receipt.json"
            private_new_file(path, b'{}')
            def replace():
                current = read_regular(path, private=True)
                atomic_json(path, {"fixture": True}, hashlib.sha256(current).hexdigest())
                self.assertIn(b'"fixture": true', read_regular(path, private=True))
            self.exercise(replace, 200)

if __name__ == "__main__":
    unittest.main(verbosity=2)
