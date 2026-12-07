"""Synthetic packaging regression: independent windowed PE, receipt and NSIS manifest.

Actual Windows PyInstaller frozen smoke is a separate local acceptance step.
No Task Scheduler changes, no credentials, no live tunnels.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from tools import build_recovery_windowed as maker
from tools.build_portable_installer import generate_manifest
from portable.tunnel_startup import WindowsProvider
from portable.tunnel_profile_check import _invoke as invoke_doctor
from portable import tunnel_lifecycle as life


def synthetic_pe(subsystem=2):
    data = bytearray(120_000)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x80 + 24 + 68, subsystem)
    return bytes(data)


class PackagingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        (self.bundle / "BLAZAR-Portable.exe").write_bytes(b"SYNTHETIC CORE")
        self.work = self.root / "work"
        self.source = Path(maker.__file__).resolve().parents[1]

    def test_pe_gui_subsystem_validation(self):
        self.assertTrue(maker.gui_pe(synthetic_pe(2)))
        self.assertFalse(maker.gui_pe(synthetic_pe(3)))
        self.assertFalse(maker.gui_pe(b"MZ" + b"\0" * 150))
        self.assertFalse(maker.gui_pe(b"not-a-pe"))
        self.assertFalse(maker.gui_pe(b""))

    def test_build_uses_onefile_windowed_and_no_console(self):
        args = maker.command(self.source, self.work, self.work,
                             interpreter="python.exe")
        self.assertIn("--onefile", args)
        self.assertIn("--windowed", args)
        self.assertIn("--disable-windowed-traceback", args)
        self.assertIn("--noupx", args)
        self.assertEqual(args[0], "python.exe")
        self.assertTrue(str(args[-1]).endswith("recovery_entry.py"))
        self.assertIn("--collect-data", args)
        self.assertIn("--copy-metadata", args)
        self.assertNotIn("--console", args)

    def test_manifest_includes_owned_helper_and_receipt(self):
        (self.bundle / maker.NAME).write_bytes(synthetic_pe())
        (self.bundle / maker.RECEIPT).write_text("{}")
        (self.bundle / "LICENSE").write_text("synthetic license")
        count, _ = generate_manifest(self.bundle, self.root / "nsis")
        self.assertEqual(count, 4)
        installs = (self.root / "nsis/install-files.nsh").read_text()
        removes = (self.root / "nsis/uninstall-files.nsh").read_text()
        for name in (maker.NAME, maker.RECEIPT):
            self.assertIn(name, installs)
            self.assertIn(name, removes)

    @unittest.skipUnless(os.name == "nt", "Windows PE builder and provider")
    def test_bundle_build_creates_gui_pe_and_provider_accepts(self):
        calls = []
        def fake_runner(argv, **kwargs):
            calls.append(argv)
            if "--distpath" in argv:
                folder = Path(argv[argv.index("--distpath") + 1])
                folder.mkdir(parents=True, exist_ok=True)
                (folder / maker.NAME).write_bytes(synthetic_pe())
            else:
                self.assertIn("tunnel-recovery-run", argv)
                self.assertIn("--config", argv)
                self.assertFalse(Path(argv[argv.index("--config") + 1]).exists())
            return subprocess.CompletedProcess(argv, 0)
        report = maker.build(self.bundle, self.work, root=self.source,
                             runner=fake_runner, verify_smoke=True)
        self.assertEqual(report["smoke"], "PASS")
        self.assertEqual(report["subsystem"], "Windows GUI")
        self.assertEqual(len(calls), 2)
        actual = (self.bundle / maker.NAME).read_bytes()
        manifest = json.loads((self.bundle / maker.RECEIPT).read_text())
        self.assertEqual(manifest, {"entrypoint": maker.ENTRYPOINT,
                                     "sha256": hashlib.sha256(actual).hexdigest()})
        preview = WindowsProvider(self.root / "settings.json",
                {"kind": "bundled", "args_prefix": [],
                 "command": str(self.bundle / "BLAZAR-Portable.exe")}).preview()
        self.assertTrue(preview["available"])
        with self.assertRaises(ValueError):
            maker.build(self.bundle, self.work, root=self.source,
                        runner=fake_runner, verify_smoke=True)

    @unittest.skipUnless(os.name == "nt", "Windows PE builder")
    def test_bad_console_pe_never_yields_installable_helper(self):
        def fake_runner(argv, **kwargs):
            folder = Path(argv[argv.index("--distpath") + 1])
            folder.mkdir(parents=True, exist_ok=True)
            (folder / maker.NAME).write_bytes(synthetic_pe(3))
            return subprocess.CompletedProcess(argv, 0)
        with self.assertRaises(RuntimeError):
            maker.build(self.bundle, self.work, root=self.source,
                        runner=fake_runner, verify_smoke=False)
        self.assertFalse((self.bundle / maker.RECEIPT).exists())

    @unittest.skipUnless(os.name == "nt", "Windows native flags")
    def test_official_doctor_uses_create_no_window(self):
        result = Mock(returncode=1, stdout="[]", stderr="")
        runner = Mock(return_value=result)
        invoke_doctor(runner, ["synthetic", "profiles", "list"], 3)
        self.assertEqual(runner.call_args.kwargs["creationflags"],
                         subprocess.CREATE_NO_WINDOW)

    @unittest.skipUnless(os.name == "nt", "Windows native flags")
    def test_official_init_uses_create_no_window(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0))
        with patch.object(life.subprocess, "run", runner):
            life._run_init(["synthetic.exe"], env={"PATH": ""})
        self.assertEqual(runner.call_args.kwargs["creationflags"],
                         subprocess.CREATE_NO_WINDOW)


if __name__ == "__main__":
    unittest.main()
