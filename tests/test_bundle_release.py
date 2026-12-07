"""Release ZIP safety/reproducibility regressions; all writes remain temporary."""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock
import zipfile

from tools.build_bundle import build, source_files, REQUIRED_FILES
from tools.run_checks import summarize_result

ROOT = Path(__file__).resolve().parents[1]


class BundleReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)

    def fixture(self):
        root = self.folder / "source"
        for rel in REQUIRED_FILES:
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("# synthetic fixture\n", encoding="utf-8")
        return root

    def test_reproducible_archive_and_manifest(self):
        root = self.fixture()
        first = self.folder / "one.zip"
        second = self.folder / "two.zip"
        a, b = build(first, root), build(second, root)
        self.assertEqual(a["sha256"], b["sha256"])
        self.assertEqual(first.read_bytes(), second.read_bytes())
        with zipfile.ZipFile(first) as archive:
            names = set(archive.namelist())
            self.assertIn("blazar-bundle/SHA256SUMS", names)
            self.assertTrue(all(name.startswith("blazar-bundle/") for name in names))
            manifest = archive.read("blazar-bundle/SHA256SUMS").decode("utf-8")
            entries = [line.split("  ", 1) for line in manifest.splitlines()]
            self.assertEqual({name for _, name in entries},
                             {name.removeprefix("blazar-bundle/") for name in names if not name.endswith("/SHA256SUMS")})
            for digest, name in entries:
                self.assertEqual(hashlib.sha256(archive.read("blazar-bundle/" + name)).hexdigest(), digest)
            self.assertEqual({archive.getinfo(name).date_time for name in names}, {(2026, 11, 12, 0, 0, 0)})
            self.assertEqual({archive.getinfo(name).create_system for name in names}, {3})

    def test_missing_component_helper_blocks_all_outputs(self):
        root = self.fixture()
        for rel in ("agents/linux/git_ops.py", "agents/linux/_pty_child.py", "setup/install_controller.py",
                    "agents/windows/playwright-worker/package-lock.json", "agents/windows/windows_job_keeper.py",
                    "requirements-server.txt"):
            path = root / rel
            previous = path.read_bytes(); path.unlink()
            with self.subTest(path=rel), self.assertRaisesRegex(ValueError, "missing distribution files"):
                build(self.folder / "incomplete.zip", root)
            self.assertFalse((self.folder / "incomplete.zip").exists())
            self.assertFalse((root / "SHA256SUMS").exists())
            path.write_bytes(previous)

    def test_unsafe_or_duplicate_paths_never_create_manifest_or_zip(self):
        root = self.fixture()
        entries = source_files(root)
        for extra in ("../outside.py", "setup\\outside.py", "setup/a:stream.py", "setup/a\n.py", "README.MD", "SHA256SUMS"):
            with self.subTest(path=extra), mock.patch("tools.build_bundle.source_files", return_value=entries + [(extra, b"fixture")]), self.assertRaises(ValueError):
                build(self.folder / "unsafe.zip", root)
            self.assertFalse((root / "SHA256SUMS").exists())
            self.assertFalse((self.folder / "unsafe.zip").exists())

    def test_deflate_level_is_explicit_for_each_entry(self):
        root = self.fixture()
        original = zipfile.ZipFile.writestr
        levels = []
        def write(archive, name, data, *args, **kwargs):
            levels.append((kwargs.get("compress_type"), kwargs.get("compresslevel")))
            return original(archive, name, data, *args, **kwargs)
        with mock.patch.object(zipfile.ZipFile, "writestr", new=write):
            result = build(self.folder / "level.zip", root)
        self.assertEqual(len(levels), result["files"])
        self.assertEqual(set(levels), {(zipfile.ZIP_DEFLATED, 9)})

    def test_never_overwrites_existing_release(self):
        root = self.fixture()
        output = self.folder / "release.zip"
        build(output, root)
        with self.assertRaises(ValueError): build(output, root)

    def test_channel_helpers_are_mandatory_for_release(self):
        root = self.fixture()
        for rel in ("bridge/server/agent_channel.py", "agents/windows/agent_channel.py"):
            path = root / rel
            previous = path.read_bytes()
            path.unlink()
            with self.subTest(path=rel), self.assertRaisesRegex(ValueError, "missing distribution files"):
                build(self.folder / "missing.zip", root)
            path.write_bytes(previous)

    def test_mismatched_channel_helpers_never_produce_release(self):
        root = self.fixture()
        (root / "agents/windows/agent_channel.py").write_text("# different fixture\n")
        output = self.folder / "mismatch.zip"
        with self.assertRaisesRegex(ValueError, "byte-identical"):
            build(output, root)
        self.assertFalse(output.exists())

    def test_reject_private_runtime_name(self):
        root = self.fixture()
        private = root / "bridge" / "token.txt"
        private.write_text("synthetic-redacted\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unexpected file type/name"):
            source_files(root)

    def test_reject_generated_owner_settings(self):
        # Runtime settings may contain personal paths and must never be
        # included just because they have an allowed .json extension.
        for rel in ("agents/windows/agent_config.json", "agents/windows/gui_apps.json",
                    "agents/windows/codex_policy.json", "bridge/config/config.json"):
            root = self.fixture()
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text('{"allowed_roots": ["X:/Fixture"]}\n', encoding="utf-8")
            with self.subTest(filename=rel), self.assertRaises(ValueError):
                source_files(root)
            target.unlink()

    def test_secret_signatures_are_not_bundled(self):
        root = self.fixture()
        src = root / "setup" / "private.py"
        src.write_text("x = " + "ghp_" + "x" * 30, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "possible secret"):
            source_files(root)

    def test_public_infrastructure_address_rejected(self):
        root = self.fixture()
        address = "185." + "23.45.67"
        src = root / "setup" / "address.py"
        src.write_text("test_address='" + address + "'", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "hard-coded public address"):
            source_files(root)

    def test_network_policy_constants_are_only_allowed_in_the_policy_files(self):
        root = self.fixture()
        target = root / "agents/windows/playwright-worker/worker_network.cjs"
        target.parent.mkdir(parents=True, exist_ok=True)
        address = "224." + "0.0.0"
        target.write_text('const denied = "' + address + '";\n')
        self.assertIn(target.relative_to(root).as_posix(), [name for name, _ in source_files(root)])
        other = root / "setup/unexpected-host.py"
        other.write_text('host = "' + address + '"\n')
        with self.assertRaisesRegex(ValueError, "hard-coded public address"):
            source_files(root)

    def test_unlisted_secret_file_not_copied(self):
        root = self.fixture()
        path = root / ".env"
        path.write_text("NOT_A_REAL_TOKEN=synthetic\n", encoding="utf-8")
        names = [name for name, _ in source_files(root)]
        self.assertNotIn(".env", names)

    def test_symlinks_not_bundled(self):
        root = self.fixture()
        target = root / "README.md"
        linked = root / "setup" / "shortcut.md"
        try:
            linked.symlink_to(target)
        except OSError:
            self.skipTest("symlink creation unavailable")
        with self.assertRaisesRegex(ValueError, "symlink forbidden"):
            source_files(root)

    def test_readme_local_links_exist(self):
        # No network: only internal Markdown links, including docs/ACCEPTANCE.md.
        for page in (ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))):
            content = page.read_text(encoding="utf-8")
            for dest in re.findall(r"(?<!!)\[[^\]]+\]\(([^)]+)\)", content):
                path = dest.split("#", 1)[0].strip()
                if not path or re.match(r"^[a-z][a-z0-9+.-]*:", path, re.I):
                    continue
                self.assertTrue((page.parent / path).exists(), f"broken link {page}: {path}")

    def test_runner_does_not_report_no_tests_as_pass(self):
        for stdout in ("", "Ran 0 tests in 0.000s\n\nOK\n"):
            with self.subTest(output=stdout):
                row = summarize_result("empty-suite", 0, stdout)
                self.assertEqual(row["status"], "NO_TESTS")
                self.assertEqual(row["tests"], 0)

    def test_runner_rejects_all_skipped_suite(self):
        row = summarize_result("skipped-suite", 0, "Ran 3 tests in 0.001s\n\nOK (skipped=3)\n")
        self.assertEqual(row["status"], "SKIPPED")
        self.assertEqual(row["skipped"], 3)

    def test_runner_accepts_partial_skip_but_reports_count(self):
        row = summarize_result("partial-suite", 0, "Ran 9 tests in 0.008s\n\nOK (skipped=2)\n")
        self.assertEqual(row["status"], "PASS")
        self.assertEqual(row["tests"], 9)
        self.assertEqual(row["skipped"], 2)

    def test_runner_nonzero_exit_fails_even_with_test_count(self):
        row = summarize_result("failing-suite", 1, "Ran 7 tests in 0.010s\n\nFAILED (failures=1)\n")
        self.assertEqual(row["status"], "FAIL")
        self.assertIn("FAILED", row["last_output"])

    def test_runner_counts_node_tap_tests(self):
        row = summarize_result("node-suite", 0, "TAP version 13\n# tests 7\n# pass 6\n# fail 0\n# skipped 1\n")
        self.assertEqual((row["status"], row["tests"], row["skipped"]), ("PASS", 7, 1))

    def test_runner_rejects_empty_or_skipped_node_tap(self):
        for count, skipped, expected in ((0, 0, "NO_TESTS"), (3, 3, "SKIPPED")):
            row = summarize_result("node-suite", 0, f"# tests {count}\n# skipped {skipped}\n")
            self.assertEqual(row["status"], expected)


if __name__ == "__main__":
    unittest.main()
