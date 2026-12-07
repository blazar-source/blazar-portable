"""Opt-in ordinary user file transfers. All data is synthetic and local."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

from portable import chrome_transfer as transfer
from portable.chrome_file_access import mode, user_file_paths
from portable.files_terminal import policy
from portable.settings import read, validate, write
from portable.wizard import WizardService, WizardError


@unittest.skipUnless(os.name == "nt", "ordinary Chrome uses Windows local files")
class ChromeUserFilesTests(unittest.TestCase):
    def setUp(self):
        parent = Path.home() / "Documents"
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-user-files-qa-", dir=parent)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / "settings" / "settings.json"
        self.work = self.root / "approved"
        self.other = self.root / "other"
        self.work.mkdir()
        self.other.mkdir()
        self.settings = {"schema_version": 1, "topology": "local",
                         "enabled_modules": ["core", "chrome"],
                         "permissions": {"allowed_roots": [str(self.work)]}}
        write(self.config, self.settings)

    def set_mode(self, value):
        settings = read(self.config)
        settings["permissions"]["chrome_file_access"] = value
        write(self.config, settings)

    def test_unused_missing_root_does_not_disable_user_files(self):
        self.set_mode("user_files")
        old = self.work
        old.rmdir()
        settings = read(self.config)
        self.assertEqual(settings["permissions"]["allowed_roots"], [str(old)])
        file = self.other / "ordinary.txt"
        file.write_bytes(b"fixture")
        with transfer.open_source(self.config, str(file)) as (_, stream, _):
            self.assertEqual(stream.read(), b"fixture")
        settings["permissions"]["chrome_file_access"] = "workspaces"
        with self.assertRaises(ValueError):
            validate(settings)
        settings["permissions"]["chrome_file_access"] = "user_files"
        settings["enabled_modules"].append("files-terminal")
        with self.assertRaises(ValueError):
            validate(settings)

    def test_existing_mode_and_revocation(self):
        file = self.other / "audio.wav"
        file.write_bytes(b"synthetic audio")
        with self.assertRaises(ValueError):
            with transfer.open_source(self.config, str(file)):
                pass
        self.set_mode("user_files")
        with transfer.open_source(self.config, str(file)) as (_, stream, _):
            self.assertEqual(stream.read(), b"synthetic audio")
        self.set_mode("workspaces")
        with self.assertRaises(ValueError):
            with transfer.open_source(self.config, str(file)):
                pass

    def test_ordinary_project_and_archive_extensions(self):
        self.set_mode("user_files")
        for name in ("session.rpp", "archive.7z", "document.docx", "README"):
            file = self.other / name
            file.write_bytes(b"fixture")
            with transfer.open_source(self.config, str(file)) as (path, stream, info):
                self.assertEqual(path, file)
                self.assertEqual(stream.read(), b"fixture")
                self.assertEqual(info.st_size, 7)

    def test_protected_files_and_configuration_still_denied(self):
        self.set_mode("user_files")
        folder = self.other / "secrets"
        folder.mkdir()
        for file in (self.other / ".env", self.other / "credentials.txt",
                     self.other / "signing.jks", folder / "data.txt", self.config):
            if file != self.config:
                file.write_bytes(b"synthetic secret")
            with self.assertRaises(ValueError):
                with transfer.open_source(self.config, str(file)):
                    pass
        with self.assertRaises(ValueError):
            user_file_paths(self.config, str(Path(os.environ["WINDIR"]) / "fixture.txt"))
        with self.assertRaises(ValueError):
            user_file_paths(self.config, str(self.other) + "\\..\\fixture.txt")

    def test_destination_in_other_workspace_no_overwrite(self):
        self.set_mode("user_files")
        file = self.other / "new.wav"
        path, suffix = transfer.destination_path(self.config, str(file))
        self.assertEqual((path, suffix), (file, ".wav"))
        self.assertFalse(file.exists())
        file.write_bytes(b"existing")
        with self.assertRaises(ValueError):
            transfer.destination_path(self.config, str(file))
        self.assertEqual(file.read_bytes(), b"existing")

    def test_files_terminal_grants_do_not_expand(self):
        self.set_mode("user_files")
        paths = policy(self.config, read(self.config)["permissions"]["allowed_roots"])
        with self.assertRaises(ValueError):
            paths.check(str(self.other / "new.txt"))

    def test_wizard_requires_owner_confirmation_and_saves_mode(self):
        w = WizardService(self.config)
        _, rev = w._snapshot()
        selection = {"topology": "local", "enabled_modules": ["core", "chrome"],
                     "chrome_file_access": "user_files"}
        plan = w.preview(selection, rev)
        self.assertEqual(plan["chrome_file_access"], "user_files")
        self.assertEqual(mode(read(self.config)["permissions"]), "workspaces")
        with self.assertRaises(WizardError):
            w.apply(plan["ticket"], "not-confirmed", True)
        plan = w.preview(selection, rev)
        w.apply(plan["ticket"], "create-portable-local-settings", True)
        actual = read(self.config)
        self.assertEqual(mode(actual["permissions"]), "user_files")
        self.assertEqual(actual["permissions"]["allowed_roots"], [str(self.work)])
        self.assertEqual(set(actual["enabled_modules"]), {"core", "chrome"})
        with self.assertRaises(ValueError):
            validate({**actual, "permissions": {**actual["permissions"], "chrome_file_access": "unrestricted"}})


if __name__ == "__main__":
    unittest.main()
