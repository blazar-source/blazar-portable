"""Native private creation/replacement regression; no real credentials."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from installers.safe_files import (
    InstallError, atomic_json, private_new_file, private_staging, read_regular,
)


class PrivateFilesTests(unittest.TestCase):
    def test_private_stage_create_and_atomic_replacement(self):
        with tempfile.TemporaryDirectory(prefix="blazar-private-fixture-") as temp:
            stage = private_staging(Path(temp).resolve(), "private-")
            target = stage / "record.json"
            original = b'{"value":1}\n'
            private_new_file(target, original)
            self.assertEqual(read_regular(target, private=True), original)
            with self.assertRaises(InstallError):
                private_new_file(target, b"not allowed")
            self.assertEqual(read_regular(target, private=True), original)
            with self.assertRaises(InstallError) as err:
                atomic_json(target, {"value":2}, "0"*64)
            self.assertEqual(err.exception.code, "CONCURRENT_CHANGE")
            self.assertEqual(read_regular(target, private=True), original)
            atomic_json(target, {"value":2}, hashlib.sha256(original).hexdigest())
            self.assertEqual(json.loads(read_regular(target, private=True)), {"value":2})
            self.assertEqual(list(stage.iterdir()), [target])


if __name__ == "__main__":
    unittest.main()
