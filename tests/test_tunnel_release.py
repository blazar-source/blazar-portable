"""Standalone recovery-kit closure, privacy and reproducibility tests.

All source fixtures and archives are synthetic and live in temporary folders.
No installed task, SSH session, Agent, real key, Git index or live host is used.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zipfile

from tools import build_tunnel_recovery as kit


class TunnelReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-recovery-release-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "source"; self.root.mkdir()
        for name in kit.REQUIRED_FILES:
            path = self.root / name; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"# synthetic recovery source\n")
        self.revision = {"commit": "a" * 40, "selected_paths_dirty": True, "kind": "working_tree_snapshot"}
        patcher = mock.patch.object(kit, "revision_info", return_value=self.revision)
        patcher.start(); self.addCleanup(patcher.stop)

    def build(self, name="recovery.zip"):
        return kit.build(self.base / "output" / name, self.root)

    def test_exact_allowlist_omits_private_tree_and_full_distribution(self):
        excluded = ["personal/keys/private-key.txt", "clients/qwen-desktop/qwen_adapter.py",
                    "docs/operations/owner.md", "README.md", "installers/install.py",
                    "tests/test_tunnel_distribution.py", ".git/config", "agents/windows/token.txt"]
        secret = "-----" + "BEGIN OPENSSH PRIVATE KEY-----"
        for name in excluded:
            path = self.root / name; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(secret, encoding="utf-8")
        self.assertEqual({name for name, _ in kit.source_files(self.root)}, kit.REQUIRED_FILES)
        result = self.build()
        with zipfile.ZipFile(result["archive"]) as archive:
            names = {name.removeprefix(kit.ARCHIVE_PREFIX) for name in archive.namelist()}
            self.assertEqual(names, kit.REQUIRED_FILES | {"README.md", "BUILD-RECEIPT.json", "SHA256SUMS"})
            self.assertNotIn(secret.encode(), archive.read(kit.ARCHIVE_PREFIX + "README.md"))
            for name in excluded:
                if name != "README.md": self.assertNotIn(name, names)

    def test_every_mandatory_file_is_required_before_any_output(self):
        for name in sorted(kit.REQUIRED_FILES):
            path = self.root / name; before = path.read_bytes(); path.unlink()
            with self.subTest(missing=name), self.assertRaisesRegex(ValueError, "missing recovery files"):
                self.build()
            self.assertFalse((self.base / "output").exists())
            self.assertFalse((self.root / "SHA256SUMS").exists())
            path.write_bytes(before)

    def test_optional_package_initializers_are_included_only_when_present(self):
        before = self.build("before.zip")
        initializer = self.root / "installers/__init__.py"
        initializer.write_bytes(b'"""Synthetic package marker."""\n')
        after = self.build("after.zip")
        self.assertNotEqual(before["payload_sha256"], after["payload_sha256"])
        with zipfile.ZipFile(after["archive"]) as archive:
            self.assertIn(kit.ARCHIVE_PREFIX + "installers/__init__.py", archive.namelist())
            self.assertNotIn(kit.ARCHIVE_PREFIX + "agents/__init__.py", archive.namelist())

    def test_repeated_build_is_byte_identical_and_every_hash_matches(self):
        first, second = self.build("first.zip"), self.build("second.zip")
        self.assertEqual(first["sha256"], second["sha256"])
        self.assertEqual(Path(first["archive"]).read_bytes(), Path(second["archive"]).read_bytes())
        with zipfile.ZipFile(first["archive"]) as archive:
            entries = {name.removeprefix(kit.ARCHIVE_PREFIX): archive.read(name) for name in archive.namelist()}
            self.assertTrue(all(name.startswith(kit.ARCHIVE_PREFIX) for name in archive.namelist()))
            manifest = dict(line.split("  ", 1)[::-1] for line in entries["SHA256SUMS"].decode().splitlines())
            self.assertEqual(set(manifest), set(entries) - {"SHA256SUMS"})
            for name, digest in manifest.items():
                self.assertEqual(hashlib.sha256(entries[name]).hexdigest(), digest)
            receipt = json.loads(entries["BUILD-RECEIPT.json"])
            self.assertEqual(set(receipt["files"]), kit.REQUIRED_FILES | {"README.md"})
            for name, metadata in receipt["files"].items():
                self.assertEqual(metadata, {"bytes": len(entries[name]), "sha256": hashlib.sha256(entries[name]).hexdigest()})
            self.assertEqual(receipt["source"], self.revision)
            self.assertEqual(receipt["payload_sha256"], first["payload_sha256"])
            self.assertEqual({item.date_time for item in archive.infolist()}, {kit.ZIP_TIMESTAMP})
            self.assertEqual({item.external_attr >> 16 for item in archive.infolist()}, {0o100644})
            self.assertEqual({item.create_system for item in archive.infolist()}, {3})
            self.assertNotIn(str(self.root), entries["BUILD-RECEIPT.json"].decode())

    def test_revision_metadata_does_not_change_payload_identity(self):
        first = self.build("main.zip")
        self.revision["commit"] = "b" * 40
        self.revision["selected_paths_dirty"] = False
        second = self.build("portable.zip")
        self.assertEqual(first["payload_sha256"], second["payload_sha256"])
        self.assertNotEqual(first["sha256"], second["sha256"])

    def test_unsafe_duplicate_or_extra_paths_fail_before_output(self):
        source = kit.source_files(self.root)
        invalid = ["../escape.py", "tools\\escape.py", "/escape.py", "tools/a:stream.py",
                   "tools/a\n.py", "tools/con.txt", "tools/trailing. ", "tools//a.py",
                   "AGENTS/windows/tunnel_runtime.py", "tools/unreviewed.py"]
        for name in invalid:
            with self.subTest(path=name), mock.patch.object(kit, "source_files", return_value=source + [(name, b"fixture")]), self.assertRaises(ValueError):
                self.build()
            self.assertFalse((self.base / "output").exists())

    def test_symlink_source_and_symlink_directory_are_refused(self):
        path = self.root / "agents/windows/tunnel_runtime.py"
        body = path.read_bytes(); path.unlink()
        outside = self.base / "outside.py"; outside.write_bytes(body)
        try: path.symlink_to(outside)
        except OSError:
            path.write_bytes(body); self.skipTest("symlink creation unavailable")
        with self.assertRaisesRegex(ValueError, "link or reparse"):
            self.build()
        path.unlink(); path.write_bytes(body)
        directory = self.root / "templates"
        moved = self.base / "templates-real"; directory.rename(moved)
        directory.symlink_to(moved, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "link or reparse"):
            self.build()
        self.assertFalse((self.base / "output").exists())

    def test_hardlinked_source_is_refused(self):
        path = self.root / "agents/windows/tunnel_runtime.py"
        outside = self.base / "outside.py"; outside.write_bytes(path.read_bytes()); path.unlink()
        try: os.link(outside, path)
        except OSError:
            path.write_bytes(b"# fixture\n"); self.skipTest("hardlinks unavailable")
        with self.assertRaisesRegex(ValueError, "single-link"):
            self.build()
        self.assertFalse((self.base / "output").exists())

    def test_keys_credentials_and_personal_endpoints_are_refused(self):
        path = self.root / "docs/TUNNEL_RECOVERY.md"
        # Public fixture address only; these strings are never resolved/contacted.
        bad = ["-----" + "BEGIN OPENSSH PRIVATE KEY-----", "ghp_" + "x" * 30,
               "ssh-ed25519 " + "A" * 100, "1." + "1.1.1",
               "1-1-" + "1-1.sslip.io", "private-owner." + "private-account.workers.dev"]
        for content in bad:
            path.write_text(content, encoding="utf-8")
            with self.subTest(kind=bad.index(content)), self.assertRaises(ValueError):
                self.build()
            self.assertFalse((self.base / "output").exists())

    def test_source_snapshot_change_prevents_output(self):
        source = kit.source_files(self.root)
        changed = [(name, b"# changed\n" if name == "agents/windows/tunnel_runtime.py" else data) for name, data in source]
        with mock.patch.object(kit, "source_files", side_effect=[source, changed]), self.assertRaisesRegex(ValueError, "source changed"):
            self.build()
        self.assertFalse((self.base / "output").exists())

    def test_existing_destination_and_inside_source_are_never_overwritten(self):
        result = self.build(); output = Path(result["archive"]); before = output.read_bytes()
        with self.assertRaisesRegex(ValueError, "already exists"): self.build()
        self.assertEqual(output.read_bytes(), before)
        with self.assertRaisesRegex(ValueError, "outside the source tree"):
            kit.build(self.root / "generated/recovery.zip", self.root)
        self.assertFalse((self.root / "generated").exists())

    def test_failed_zip_write_removes_only_its_partial_output(self):
        with mock.patch.object(zipfile.ZipFile, "writestr", side_effect=OSError("injected disk failure")), self.assertRaises(OSError):
            self.build()
        self.assertFalse((self.base / "output/recovery.zip").exists())
        self.assertFalse((self.root / "SHA256SUMS").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
