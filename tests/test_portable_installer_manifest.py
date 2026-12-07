"""Static safety checks for the Windows per-user installer manifest."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from tools.build_portable_installer import generate_manifest


class InstallerManifestTests(unittest.TestCase):
    def test_exact_file_deletion_and_nonrecursive_directories(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bundle = root / "bundle"
            (bundle / "_internal" / "portable").mkdir(parents=True)
            (bundle / "BLAZAR-Portable.exe").write_bytes(b"frozen")
            (bundle / "_internal" / "portable" / "index.html").write_bytes(b"<html>")
            (bundle / "_internal" / "python311.dll").write_bytes(b"python")
            (bundle / "_internal" / "python._pth").write_bytes(b"modules")
            count, folders = generate_manifest(bundle, root / "out")
            self.assertEqual(count, 4)
            self.assertEqual(folders, 2)
            installed = (root / "out" / "install-files.nsh").read_text(encoding="utf-8")
            removed = (root / "out" / "uninstall-files.nsh").read_text(encoding="utf-8")
            preflight = (root / "out" / "preflight-files.nsh").read_text(encoding="utf-8")
            self.assertEqual(preflight.count("!insertmacro PREFLIGHT_MANAGED"), 4)
            self.assertEqual(preflight.count("!insertmacro DENY_REPARSE"), 2)
            self.assertIn('!insertmacro PREFLIGHT_MANAGED "$INSTDIR\\BLAZAR-Portable.exe"', preflight)
            self.assertEqual(installed.count("IfErrors install_failed"), 8)
            self.assertIn('File "', installed)
            self.assertIn('SetOutPath "$INSTDIR\\_internal\\portable"', installed)
            self.assertIn('Delete "$INSTDIR\\_internal\\portable\\index.html"', removed)
            self.assertIn('RMDir "$INSTDIR\\_internal\\portable"', removed)
            self.assertNotIn("RMDir /r", removed)
            self.assertNotIn("user-note", removed)
            self.assertNotIn("settings.json", removed)

    def test_symlink_refused_without_following(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bundle = root / "bundle"
            bundle.mkdir()
            (bundle / "BLAZAR-Portable.exe").write_bytes(b"frozen")
            target = root / "foreign"
            target.mkdir()
            (target / "secret.txt").write_text("keep", encoding="utf-8")
            try:
                (bundle / "foreign-link").symlink_to(target, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation unavailable on this Windows host")
            with self.assertRaises(ValueError):
                generate_manifest(bundle, root / "out")
            self.assertEqual((target / "secret.txt").read_text(encoding="utf-8"), "keep")

    def test_simulated_interruption_is_compile_time_only_after_ten_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bundle = root / "bundle"
            bundle.mkdir()
            (bundle / "BLAZAR-Portable.exe").write_bytes(b"frozen")
            for i in range(11):
                (bundle / f"payload-{i:02d}.dll").write_bytes(b"test")
            count, _ = generate_manifest(bundle, root / "generated")
            self.assertEqual(count, 12)
            manifest = (root / "generated" / "install-files.nsh").read_text(encoding="utf-8")
            self.assertEqual(manifest.count("!ifdef BLAZAR_CI_ABORT_AFTER_TEN_FILES"), 1)
            self.assertEqual(manifest.count('Abort "CI-only simulated interruption'), 1)
            self.assertLess(manifest.index('File "'), manifest.index("!ifdef BLAZAR_CI_ABORT_AFTER_TEN_FILES"))
            self.assertLess(manifest.index("!endif"), manifest.rindex('File "'))

    def test_preflight_precedes_every_payload_mutation(self):
        nsis = (Path(__file__).resolve().parents[1] / "packaging/windows/portable-installer.nsi").read_text(encoding="utf-8")
        section = nsis.split('Section "BLAZAR Portable Core', 1)[1].split('SectionEnd', 1)[0]
        self.assertIn("SetOverwrite try", nsis)
        self.assertIn("CreateFileW", nsis)
        self.assertIn("0x40000000, i 0", nsis)
        self.assertIn("SetErrorLevel 9", section)
        self.assertLess(section.index("preflight-files.nsh"), section.index('FileOpen $0'))
        self.assertLess(section.index("preflight-files.nsh"), section.index('install-files.nsh'))
        self.assertIn("IfErrors install_failed", section)
        self.assertIn("preflight-non-recovery.nsh", section)
        self.assertLess(section.index("preflight-non-recovery.nsh"), section.index("upgrade-prepare"))
        self.assertLess(section.index("upgrade-prepare"), section.index("preflight-files.nsh"))
        self.assertLess(section.index("install-files.nsh"), section.index("upgrade-resume"))
        self.assertIn("StrCpy $UpgradePrepared 2", section)
        self.assertIn("CLAIM_INSTALLER", nsis)

    def test_nsis_preserves_quoted_uninstall_string_and_early_marker(self):
        nsis = (Path(__file__).resolve().parents[1] / "packaging/windows/portable-installer.nsi").read_text(encoding="utf-8")
        self.assertIn("\"UninstallString\" '\"$INSTDIR\\Uninstall-BLAZAR-Portable.exe\"'", nsis)
        self.assertIn("\"QuietUninstallString\" '\"$INSTDIR\\Uninstall-BLAZAR-Portable.exe\" /S'", nsis)
        self.assertLess(
            nsis.index('FileOpen $0 "$INSTDIR\\${OWNER_FILE}" w'),
            nsis.index('!include "${PROJECT_ROOT}\\build\\portable-nsis\\install-files.nsh"'),
        )


if __name__ == "__main__":
    unittest.main()
