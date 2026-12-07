"""Build-time refusal of incomplete executable-side recovery installers."""
from pathlib import Path
import os
import tempfile
import unittest

from tools.build_portable_binary import TUNNEL_DATA, tunnel_data_arguments


class FrozenTunnelPayloadTests(unittest.TestCase):
    def test_inspectable_installers_are_mandatory_in_frozen_distribution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in TUNNEL_DATA:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("fixture payload\n", encoding="utf-8")
            args = tunnel_data_arguments(root)
            for name in TUNNEL_DATA:
                self.assertIn(f"{root / name}{os.pathsep}{Path(name).parent.as_posix()}", args)
            for name in TUNNEL_DATA:
                path = root / name
                content = path.read_bytes()
                path.unlink()
                with self.subTest(missing=name), self.assertRaises(ValueError):
                    tunnel_data_arguments(root)
                path.write_bytes(content)


if __name__ == "__main__":
    unittest.main()
