import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / "agents/windows/agent_settings.py"
spec = importlib.util.spec_from_file_location("portable_agent_settings", SOURCE)
settings = importlib.util.module_from_spec(spec)
spec.loader.exec_module(settings)


class AgentSettingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.base = self.root / "runtime"
        self.base.mkdir()
        self.work = self.root / "project"
        self.work.mkdir()
        self.profile = self.root / "user-profile"
        self.profile.mkdir()

    def config(self, roots=None, port=7000, scope=None):
        value = {"allowed_roots": roots if roots is not None else [str(self.work)], "port": port}
        if scope is not None: value["scope"] = scope
        (self.base / "agent_config.json").write_text(json.dumps(value))

    def test_explicit_root(self):
        self.config()
        self.assertEqual(settings.load_settings(self.base, self.profile)["allowed_roots"], [str(self.work)])

    def test_legacy_config_remains_folders_and_cannot_authorize_a_drive(self):
        self.config()
        self.assertEqual(settings.load_settings(self.base, self.profile)["scope"], "folders")
        self.config(["C:\\"])
        with self.assertRaises((OSError, ValueError)): settings.load_settings(self.base, self.profile)

    @staticmethod
    def facts(root="C:\\"):
        return {"root": root, "drive_type": 3, "filesystem": "NTFS", "partition_style": 2,
                "mbr_type": 0, "gpt_type": "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", "bus_type": 17,
                "offline": False, "fixed_media": True, "has_location": True, "virtual_device": False}

    def test_explicit_drives_model_load_and_revalidate_without_enumeration(self):
        roots = ["C:\\", "D:\\", "E:\\"]
        self.config(roots, scope="drives")
        with mock.patch.object(settings, "_drive_facts", side_effect=self.facts) as probe:
            result = settings.load_settings(self.base, self.profile)
            self.assertEqual(result, {"allowed_roots": roots, "scope": "drives", "port": 7000})
            self.assertEqual(probe.call_args_list, [mock.call(root) for root in roots])
            settings.load_settings(self.base, self.profile)
            self.assertEqual(probe.call_count, 6, "Every load revalidates selected drives")

    def test_drive_syntax_and_duplicate_refused_before_probe(self):
        invalid = ["*", "C:*", "C:", "C:\\folder", "C:\\..\\", "C:\\:stream", r"\\server\share", "C:\\\\", "C:\\ ", "/", "relative", "C:\\;command", "C:\\\n"]
        with mock.patch.object(settings, "_drive_facts") as probe:
            for root in invalid:
                self.config([root], scope="drives")
                with self.subTest(root=root), self.assertRaises(ValueError): settings.load_settings(self.base)
            self.config(["C:\\", "c:/"], scope="drives")
            with self.assertRaises(ValueError): settings.load_settings(self.base)
            probe.assert_not_called()

    def test_unsupported_or_virtual_drive_metadata_rejected(self):
        for key, bad in [("drive_type", 2), ("drive_type", 4), ("filesystem", "FAT32"), ("filesystem", "ReFS"),
                         ("partition_style", 0), ("gpt_type", "af9b60a0-1431-4f62-bc68-3311714a69ad"),
                         ("bus_type", 7), ("bus_type", 9), ("bus_type", 12), ("bus_type", 14), ("bus_type", 15), ("bus_type", 16),
                         ("offline", True), ("fixed_media", False), ("has_location", False), ("virtual_device", True),
                         ("root", "G:\\"), ("bus_type", "17"), ("offline", 0)]:
            facts = self.facts(); facts[key] = bad
            with self.subTest(key=key, bad=bad), mock.patch.object(settings, "_drive_facts", return_value=facts):
                with self.assertRaises(ValueError): settings.verify_drive_root("C:\\")
        for facts in [None, {}, {**self.facts(), "unrecognized": True}]:
            with mock.patch.object(settings, "_drive_facts", return_value=facts), self.assertRaises(ValueError): settings.verify_drive_root("C:\\")

    def test_mbr_basic_fixed_ntfs_is_supported(self):
        facts = self.facts(); facts.update(partition_style=1, mbr_type=7, gpt_type="", bus_type=11)
        with mock.patch.object(settings, "_drive_facts", return_value=facts):
            self.assertEqual(settings.verify_drive_root("c:/"), "C:\\")

    def test_metadata_unavailable_fails_closed_without_permissions_change(self):
        self.config(["C:\\"], scope="drives")
        with mock.patch.object(settings, "_drive_facts", side_effect=ValueError("unavailable")):
            with self.assertRaises(ValueError): settings.load_settings(self.base)

    def test_native_probe_uses_fixed_read_only_script_with_selected_root_data(self):
        output = json.dumps(self.facts()).encode()
        with mock.patch.object(settings.os, "name", "nt"), mock.patch.object(settings.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True), mock.patch.object(settings.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=output)) as run:
            self.assertEqual(settings._drive_facts("C:\\"), self.facts())
        args, kwargs = run.call_args
        self.assertEqual(args[0][1:4], ["-NoProfile", "-NonInteractive", "-Command"])
        self.assertEqual(args[0][4], settings.DRIVE_PROBE)
        self.assertEqual(kwargs["env"]["BLAZAR_DRIVE_ROOT"], "C:\\")
        self.assertIn("Get-Partition -DriveLetter $letter", settings.DRIVE_PROBE)
        self.assertIn("$styles.ContainsKey([string]$disk.PartitionStyle)", settings.DRIVE_PROBE)
        self.assertIn("$buses.ContainsKey([string]$disk.BusType)", settings.DRIVE_PROBE)
        self.assertIn("@('IFS','7')", settings.DRIVE_PROBE)
        self.assertFalse(kwargs["check"])
        self.assertEqual(kwargs["creationflags"], 0x08000000)
        for command in ["Set-Acl", "Set-Partition", "New-Partition", "Format-Volume", "RunAs", "-ExecutionPolicy"]:
            self.assertNotIn(command, settings.DRIVE_PROBE)

    def test_probe_failure_does_not_return_unverified_success(self):
        failures = [mock.Mock(returncode=26, stdout=b""), mock.Mock(returncode=0, stdout=b"not-json")]
        with mock.patch.object(settings.os, "name", "nt"):
            for result in failures:
                with mock.patch.object(settings.subprocess, "run", return_value=result), self.assertRaises(ValueError): settings._drive_facts("C:\\")
            with mock.patch.object(settings.subprocess, "run", side_effect=subprocess.TimeoutExpired("fixture", 20)), self.assertRaises(ValueError): settings._drive_facts("C:\\")

    def test_invalid_scope_and_folders_runtime_overlap_still_rejected(self):
        for scope in ["all", "*", [], 1]:
            self.config(scope=scope)
            with self.subTest(scope=scope), self.assertRaises(ValueError): settings.load_settings(self.base)
        self.config([str(self.root)], scope="folders")
        with self.assertRaises(ValueError): settings.load_settings(self.base)

    def test_missing_config_does_not_create_defaults(self):
        with self.assertRaises(OSError): settings.load_settings(self.base)
        self.assertFalse((self.base / "agent_config.json").exists())

    def test_invalid_roots_fail_closed(self):
        candidates = [[], [str(self.root)], [str(self.base)], [str(self.profile)], ["relative"],
                      [str(self.work), str(self.work)], [str(self.root / "absent")]]
        for roots in candidates:
            with self.subTest(roots=roots):
                self.config(roots)
                with self.assertRaises((ValueError, OSError)): settings.load_settings(self.base, self.profile)

    def test_corrupt_or_unknown_config(self):
        for body in ("{", '{"allowed_roots": [], "port":7000,"debug":true}'):
            (self.base / "agent_config.json").write_text(body)
            with self.assertRaises(ValueError): settings.load_settings(self.base)

    def test_explicit_nonprivileged_port_and_legacy_7000(self):
        for port in (1024, 7000, 7001, 65535):
            with self.subTest(port=port):
                self.config(port=port)
                result = settings.load_settings(self.base, self.profile)
                self.assertEqual(result["port"], port)
                self.assertEqual(result["allowed_roots"], [str(self.work)])

    def test_invalid_port_types_and_bounds_fail_closed(self):
        for port in (None, True, False, 7000.0, "7000", [], {}, -1, 0, 1023, 65536):
            with self.subTest(port=port):
                self.config(port=port)
                with self.assertRaises(ValueError): settings.load_settings(self.base, self.profile)

    def test_links_rejected(self):
        linked = self.root / "linked"
        try: linked.symlink_to(self.work, target_is_directory=True)
        except OSError: self.skipTest("symlink creation not permitted")
        self.config([str(linked)])
        with self.assertRaises(ValueError): settings.load_settings(self.base)

    def test_pairing_never_generated_implicitly(self):
        with self.assertRaises(ValueError): settings.read_pairing(self.base)
        self.assertFalse((self.base / "token.txt").exists())

    def test_pairing_valid_format_only(self):
        path = self.base / "token.txt"
        path.write_text("short")
        with self.assertRaises(ValueError): settings.read_pairing(self.base)
        path.write_text("fixture_" + "x" * 48)
        self.assertEqual(settings.read_pairing(self.base), "fixture_" + "x" * 48)

    def test_projects_in_configured_root_without_links(self):
        (self.work / ".git").mkdir()
        child = self.work / "child"
        child.mkdir()
        (child / ".git").write_text("gitdir: fixture")
        excluded = self.work / "node_modules" / "ignored"
        excluded.mkdir(parents=True)
        (excluded / ".git").mkdir()
        result = settings.list_projects([str(self.work)], lambda p: True)
        self.assertEqual(set(result["projects"]), {str(self.work), str(child)})
        self.assertFalse(result["truncated"])
        self.assertEqual(settings.list_projects([str(self.work)], lambda p: False)["count"], 0)

    def test_projects_bounded(self):
        for i in range(4):
            directory = self.work / str(i)
            directory.mkdir()
            (directory / ".git").mkdir()
        result = settings.list_projects([str(self.work)], lambda p: True, limit=1)
        self.assertEqual(result["count"], 1)
        self.assertTrue(result["truncated"])


if __name__ == "__main__": unittest.main()
