"""Safe lifecycle acceptance; never installs packages or touches real venvs."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from portable.bootstrap import (BootstrapError, BootstrapManager, OWNER_MARKER,
                                RUNTIME_NAME, _python_of)
from portable.settings import DEFAULTS, write


class FakeRunner:
    def __init__(self):
        self.commands: list[list[str]] = []
        self.fail_pip = False

    def __call__(self, command, **kwargs):
        assert kwargs.get("shell") is None, "bootstrap must never execute a shell"
        self.commands.append(list(command))
        if command[1:3] == ["-m", "venv"]:
            root = Path(command[3])
            _python_of(root).parent.mkdir(parents=True)
            _python_of(root).write_bytes(b"fake runtime executable")
            (root / "pyvenv.cfg").write_text("home = fake\n", encoding="utf-8")
        if "pip" in command and self.fail_pip:
            return SimpleNamespace(returncode=4)
        return SimpleNamespace(returncode=0)


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "portable-checkout"
        (self.root / "portable").mkdir(parents=True)
        (self.root / "portable" / "__init__.py").write_text("", encoding="utf-8")
        (self.root / "requirements-portable.txt").write_text("# alpha lock\nmcp==1.30.0\nPillow==13.0.0; sys_platform == 'win32'\npywinpty==3.1.2; sys_platform == 'win32'\n", encoding="utf-8")
        self.runner = FakeRunner()
        self.manager = BootstrapManager(self.root, runner=self.runner)

    def tearDown(self):
        self.tmp.cleanup()

    def test_install_only_after_explicit_consent_and_no_writes_in_preview(self):
        self.assertEqual(self.manager.status().state, "MISSING")
        plan = self.manager.preview("INSTALL")
        self.assertEqual(plan["system_services"], "UNTOUCHED")
        self.assertFalse(self.manager.runtime.exists())
        with self.assertRaises(BootstrapError):
            self.manager.install_or_repair("INSTALL", "")
        self.assertFalse(self.manager.runtime.exists())
        receipt = self.manager.install_or_repair("INSTALL", "INSTALL")
        self.assertTrue(receipt["ok"])
        self.assertTrue((self.manager.runtime / OWNER_MARKER).is_file())
        self.assertEqual(self.manager.status().state, "READY")
        self.assertGreaterEqual(len(self.runner.commands), 4)
        self.assertTrue(all("shell" not in command for command in self.runner.commands))

    def test_uninstall_only_owned_runtime_keeps_user_data_and_other_venvs(self):
        other = self.root / ".venv"
        other.mkdir()
        sentinel = other / "keep.txt"
        sentinel.write_text("important", encoding="utf-8")
        self.manager.install_or_repair("INSTALL", "INSTALL")
        with self.assertRaises(BootstrapError):
            self.manager.uninstall("NO")
        self.assertTrue(self.manager.runtime.is_dir())
        result = self.manager.uninstall("REMOVE")
        self.assertTrue(result["settings_preserved"])
        self.assertEqual(self.manager.status().state, "MISSING")
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "important")

    def test_foreign_directory_and_symlink_are_refused(self):
        self.manager.runtime.mkdir()
        foreign = self.manager.runtime / "my-project.txt"
        foreign.write_text("do not delete", encoding="utf-8")
        self.assertEqual(self.manager.status().state, "FOREIGN")
        with self.assertRaises(BootstrapError):
            self.manager.preview("REPAIR")
        with self.assertRaises(BootstrapError):
            self.manager.uninstall("REMOVE")
        self.assertEqual(foreign.read_text(encoding="utf-8"), "do not delete")
        self.manager.runtime.rename(self.root / "foreign-preserved")
        try:
            self.manager.runtime.symlink_to(self.root / "foreign-preserved", target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Platform restricts symlink creation")
        self.assertEqual(self.manager.status().state, "FOREIGN")
        with self.assertRaises(BootstrapError):
            self.manager.preview("INSTALL")

    def test_repair_failure_rolls_back_and_success_keeps_settings(self):
        self.manager.install_or_repair("INSTALL", "INSTALL")
        before = json.loads((self.manager.runtime / OWNER_MARKER).read_text(encoding="utf-8"))
        self.runner.fail_pip = True
        with self.assertRaises(BootstrapError):
            self.manager.install_or_repair("REPAIR", "REPAIR")
        self.runner.fail_pip = False
        self.assertEqual(self.manager.status().state, "READY")
        self.assertEqual(json.loads((self.manager.runtime / OWNER_MARKER).read_text(encoding="utf-8")), before)
        self.assertFalse(list(self.root.glob(f"{RUNTIME_NAME}.stage-*")))
        receipt = self.manager.install_or_repair("REPAIR", "REPAIR")
        self.assertEqual(receipt["status"], "READY")
        self.assertFalse(list(self.root.glob(f"{RUNTIME_NAME}.backup-*")))

    def test_pinned_requirements_and_lock_fails_closed(self):
        self.manager.install_or_repair("INSTALL", "INSTALL")
        (self.root / "requirements-portable.txt").write_text("mcp>=1.0\n", encoding="utf-8")
        self.assertEqual(self.manager.status().state, "BROKEN")
        with self.assertRaises(BootstrapError):
            self.manager.preview("REPAIR")
        (self.root / "requirements-portable.txt").write_text("# alpha lock\nmcp==1.30.0\nPillow==13.0.0; sys_platform == 'win32'\npywinpty==3.1.2; sys_platform == 'win32'\n", encoding="utf-8")
        (self.root / ".blazar-portable-install.lock").write_text("busy", encoding="utf-8")
        with self.assertRaises(BootstrapError):
            self.manager.install_or_repair("REPAIR", "REPAIR")
        self.assertEqual(self.manager.status().state, "READY")

    def test_real_reviewed_dependency_manifest_and_reject_unreviewed_changes(self):
        manifest = (Path(__file__).resolve().parents[1] / "requirements-portable.txt").read_bytes()
        self.manager.requirements.write_bytes(manifest)
        self.manager.preview("INSTALL")
        for changed in (
                manifest + b"unreviewed-package==1.0\n",
                manifest.replace(b"Pillow==13.0.0", b"Pillow==13.0.1"),
                manifest.replace(b"pywinpty==3.1.2", b"pywinpty==3.1.3"),
                manifest.replace(b"; sys_platform == 'win32'", b"")):
            with self.subTest(changed=changed):
                self.manager.requirements.write_bytes(changed)
                with self.assertRaises(BootstrapError):
                    self.manager.preview("INSTALL")
                self.assertFalse(self.manager.runtime.exists())

    def test_archive_settings_preserves_backup_copy(self):
        self.manager.install_or_repair("INSTALL", "INSTALL")
        config = self.root / "user-config" / "settings.json"
        write(config, DEFAULTS)
        with patch("portable.settings.default_path", return_value=config):
            receipt = self.manager.uninstall("REMOVE", archive_settings=True)
        self.assertFalse(config.exists())
        self.assertIsNotNone(receipt["settings_backup"])
        backup = Path(receipt["settings_backup"])
        self.assertTrue(backup.is_file())
        self.assertEqual(json.loads(backup.read_text(encoding="utf-8"))["enabled_modules"], ["core"])

    def test_archive_rolls_back_when_runtime_cannot_be_removed(self):
        self.manager.install_or_repair("INSTALL", "INSTALL")
        config = self.root / "user-config" / "settings.json"
        write(config, DEFAULTS)
        with patch("portable.settings.default_path", return_value=config):
            with patch("portable.bootstrap.shutil.rmtree", side_effect=OSError("locked")):
                with self.assertRaises(BootstrapError):
                    self.manager.uninstall("REMOVE", archive_settings=True)
        self.assertTrue(config.is_file())
        self.assertFalse(list(config.parent.glob("settings.json.blazar-backup-*")))
        self.assertTrue(self.manager.runtime.is_dir())

    def test_non_utf8_console_does_not_crash(self):
        """GitHub Windows CI defaults to cp1252 even for Russian instructions."""
        env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONDONTWRITEBYTECODE="1")
        result = subprocess.run([sys.executable, "-m", "portable.bootstrap", "status"],
                                cwd=Path(__file__).resolve().parents[1], env=env,
                                capture_output=True, timeout=20, check=False)
        self.assertIn(b"BLAZAR Portable:", result.stdout)
        self.assertNotIn(b"UnicodeEncodeError", result.stderr)


if __name__ == "__main__":
    unittest.main()
