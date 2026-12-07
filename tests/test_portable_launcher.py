"""Avoid handing an invalid Python command to a model for frozen binaries."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from portable.launcher import client_launch


class LaunchSpecTests(unittest.TestCase):
    def test_checkout_uses_python_module(self):
        with patch.object(sys, "executable", "/opt/example/bin/python3"):
            with patch.object(sys, "frozen", False, create=True):
                plan = client_launch()
        self.assertEqual(plan["kind"], "source")
        self.assertEqual(plan["args_prefix"], ["-m", "portable"])
        self.assertEqual(plan["command"], str(Path("/opt/example/bin/python3").resolve()))

    def test_frozen_invokes_exe_without_python_module(self):
        with patch.object(sys, "executable", "/tmp/example with spaces/BLAZAR-Portable.exe"):
            with patch.object(sys, "frozen", True, create=True):
                plan = client_launch()
        self.assertEqual(plan["kind"], "bundled")
        self.assertEqual(plan["args_prefix"], [])
        self.assertEqual(plan["cwd"], str(Path(plan["command"]).parent))
        self.assertNotIn("-m", plan["args_prefix"])


if __name__ == "__main__":
    unittest.main()
