"""Disposable file-boundary fixtures; never import or start the full Agent.

Run natively on Windows too: junction and native sharing gates are deliberately
skipped elsewhere. BLAZAR_PATHS_REVIEW_SOURCE can point to an immutable older
agent.py to demonstrate that the three test_review_* regressions fail there.
Only exact AST file-method definitions are executed from that source.
"""
from __future__ import annotations

import ast
from contextlib import contextmanager
from datetime import datetime, timezone
import io
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "agents/windows"))
import workspace_paths as paths

SOURCE = Path(os.environ.get("BLAZAR_PATHS_REVIEW_SOURCE", ROOT / "agents/windows/agent.py"))
MODULE = ast.parse(SOURCE.read_text(encoding="utf-8"))
DENIED = next(ast.literal_eval(node.value) for node in MODULE.body
              if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name)
                  and t.id == "DENY_PATTERNS" for t in node.targets))


def handler_for(policy, roots):
    selected = []
    for item in MODULE.body:
        if isinstance(item, ast.FunctionDef) and item.name == "is_allowed":
            selected.append(item)
        if isinstance(item, ast.ClassDef) and item.name == "Handler":
            selected.append(ast.ClassDef(name="FileMethods", bases=[], keywords=[],
                body=[node for node in item.body if isinstance(node, ast.FunctionDef)
                      and node.name in {"fs_list", "fs_read", "fs_write", "fs_patch", "fs_search", "fs_info"}],
                decorator_list=[]))
    namespace = {"FILE_PATHS": policy, "Path": Path, "re": re, "os": os,
                 "WorkspacePathError": paths.WorkspacePathError,
                 "ALLOWED_ROOTS": roots, "DENY_PATTERNS": DENIED,
                 "MAX_READ_BYTES": 1_000_000, "MAX_WRITE_BYTES": 5_000_000,
                 "datetime": datetime, "timezone": timezone}
    exec(compile(ast.fix_missing_locations(ast.Module(body=selected, type_ignores=[])),
                 str(SOURCE), "exec"), namespace)
    return namespace["FileMethods"](), namespace["is_allowed"]


def set_junction_on_existing_directory(link, target):
    """Native adversarial fixture: mutate reparse metadata without renaming."""
    import ctypes
    import struct
    from ctypes import wintypes
    substitute = ("\\??\\" + str(target)).encode("utf-16-le")
    printable = str(target).encode("utf-16-le")
    names = substitute + b"\0\0" + printable + b"\0\0"
    body = struct.pack("<HHHH", 0, len(substitute), len(substitute) + 2, len(printable)) + names
    blob = struct.pack("<IHH", 0xA0000003, len(body), 0) + body
    api = paths._windows()
    handle = api.CreateFileW(str(link), 0x40000000, 7, None, 3, 0x02200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        api.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p,
            wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
        api.DeviceIoControl.restype = wintypes.BOOL
        raw, returned = ctypes.create_string_buffer(blob), wintypes.DWORD()
        if not api.DeviceIoControl(handle, 0x900A4, raw, len(blob), None, 0, ctypes.byref(returned), None):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        api.CloseHandle(handle)


class WorkspacePathTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-path-tests-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.work = self.root / "workspace"
        self.work.mkdir()
        self.outside = self.root / "outside"
        self.outside.mkdir()
        self.private = self.outside / "private-document.txt"
        self.private.write_text("OUTSIDE DUMMY DATA\n", encoding="utf-8")
        self.roots = [str(self.work)]
        self.api = paths.WorkspacePaths(self.roots, DENIED)
        self.handler, self.allowed = handler_for(self.api, self.roots)

    def symlink(self, link, target, *, directory=False):
        try:
            link.symlink_to(target, target_is_directory=directory)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink fixture unavailable: {type(exc).__name__}")

    def hardlink(self, link, target):
        try:
            os.link(target, link)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"hardlink fixture unavailable: {type(exc).__name__}")

    def assert_denied(self, result):
        self.assertFalse(result["ok"], result)
        self.assertIn("error", result)

    def test_review_search_traversal_rejected(self):
        self.assert_denied(self.handler.fs_search({"path": str(self.work), "pattern": "../outside/*.txt"}))

    def test_review_hardlink_alias_rejected_without_outside_write(self):
        alias = self.work / "innocent.txt"
        self.hardlink(alias, self.private)
        read = self.handler.fs_read(str(alias))
        write = self.handler.fs_write({"path": str(alias), "content": "outside overwritten through alias\n"})
        self.assertEqual(self.private.read_text(encoding="utf-8"), "OUTSIDE DUMMY DATA\n")
        self.assert_denied(read)
        self.assert_denied(write)

    def test_review_root_symlink_retarget_rejected(self):
        self.work.rename(self.root / "original-workspace")
        self.symlink(self.work, self.outside, directory=True)
        self.assert_denied(self.handler.fs_read(str(self.work / self.private.name)))

    def test_legitimate_create_read_patch_list_info_search(self):
        target = self.work / "src" / "greeting.txt"
        self.assertTrue(self.handler.fs_write({"path": str(target), "content": "Hello, Гена!\n"})["ok"])
        self.assertEqual(self.handler.fs_read(str(target))["content"], "Hello, Гена!\n")
        self.assertTrue(self.handler.fs_patch({"path": str(target), "old": "Hello", "new": "Привет"})["ok"])
        self.assertEqual(target.read_text(encoding="utf-8"), "Привет, Гена!\n")
        self.assertEqual(self.handler.fs_list(str(self.work))["items"], [{"name": "src", "type": "dir", "size": None}])
        self.assertTrue(self.handler.fs_info(str(self.work))["is_dir"])
        self.assertEqual(self.handler.fs_info(str(target))["size"], len(target.read_bytes()))
        self.assertEqual(self.handler.fs_search({"path": str(self.work), "pattern": "*.txt"})["hits"], [str(target)])

    def test_missing_descendant_check_does_not_create_anything(self):
        target = self.work / "not-created" / "nested" / "file.txt"
        self.assertTrue(self.allowed(str(target))[0])
        self.assertEqual(list(self.work.iterdir()), [])

    def test_absolute_path_and_exact_root_boundary_required(self):
        sibling = self.root / "workspace-sibling"
        sibling.mkdir()
        for path in ("relative.txt", "", str(sibling / "text.txt"), str(self.private)):
            with self.subTest(path=path):
                self.assertFalse(self.allowed(path)[0])
                self.assert_denied(self.handler.fs_write({"path": path, "content": "not written"}))
        self.assertFalse((sibling / "text.txt").exists())

    @unittest.skipIf(os.name == "nt", "Windows filesystem names are case-insensitive")
    def test_case_different_sibling_is_not_an_allowed_root(self):
        sibling = self.root / "WORKSPACE"
        sibling.mkdir()
        self.assertFalse(self.allowed(str(sibling / "file.txt"))[0])

    def test_authority_does_not_follow_mutated_root_list(self):
        self.roots.append(str(self.outside))
        self.assertFalse(self.allowed(str(self.private))[0])

    def test_root_plain_directory_replacement_fails_closed(self):
        self.work.rename(self.root / "original-workspace")
        self.work.mkdir()
        (self.work / "changed.txt").write_text("replacement", encoding="utf-8")
        self.assertFalse(self.allowed(str(self.work))[0])
        for result in (self.handler.fs_info(str(self.work)), self.handler.fs_list(str(self.work)),
                       self.handler.fs_read(str(self.work / "changed.txt")),
                       self.handler.fs_write({"path": str(self.work / "new.txt"), "content": "not written"})):
            self.assert_denied(result)
        self.assertFalse((self.work / "new.txt").exists())

    def test_missing_root_is_not_recreated_by_write(self):
        self.work.rmdir()
        self.assertFalse(self.allowed(str(self.work / "new.txt"))[0])
        self.assert_denied(self.handler.fs_write({"path": str(self.work / "new.txt"), "content": "not written"}))
        self.assertFalse(self.work.exists())

    def test_initial_symlink_root_rejected(self):
        linked = self.root / "linked-root"
        self.symlink(linked, self.work, directory=True)
        with self.assertRaises((OSError, paths.WorkspacePathError)):
            paths.WorkspacePaths([linked], DENIED)

    def test_symlink_file_denied_by_all_methods(self):
        alias = self.work / "alias.txt"
        self.symlink(alias, self.private)
        self.assertFalse(self.allowed(str(alias))[0])
        for result in (self.handler.fs_read(str(alias)), self.handler.fs_info(str(alias)),
                       self.handler.fs_write({"path": str(alias), "content": "not written"}),
                       self.handler.fs_patch({"path": str(alias), "old": "DUMMY", "new": "not written"})):
            self.assert_denied(result)
        self.assertEqual(self.handler.fs_list(str(self.work))["items"], [])
        self.assertEqual(self.handler.fs_search({"path": str(self.work), "pattern": "*.txt"})["hits"], [])
        self.assertEqual(self.private.read_text(encoding="utf-8"), "OUTSIDE DUMMY DATA\n")

    def test_symlink_directory_never_traversed_or_created_through(self):
        linked = self.work / "linked"
        self.symlink(linked, self.outside, directory=True)
        self.assert_denied(self.handler.fs_list(str(linked)))
        self.assert_denied(self.handler.fs_read(str(linked / self.private.name)))
        self.assert_denied(self.handler.fs_write({"path": str(linked / "new" / "file.txt"), "content": "not written"}))
        self.assertEqual(self.handler.fs_search({"path": str(self.work), "pattern": "*.txt"})["hits"], [])
        self.assertFalse((self.outside / "new").exists())

    def test_ancestor_symlink_swap_rejected(self):
        ancestor = self.root / "container"
        nested = ancestor / "project"
        nested.mkdir(parents=True)
        other = self.outside / "project"
        other.mkdir()
        (other / "file.txt").write_text("outside", encoding="utf-8")
        api = paths.WorkspacePaths([nested], DENIED)
        ancestor.rename(self.root / "original-container")
        self.symlink(ancestor, self.outside, directory=True)
        with self.assertRaises((OSError, paths.WorkspacePathError)):
            api.read(nested / "file.txt", max_bytes=100)

    def test_hardlinks_are_omitted_from_info_list_search_and_patch(self):
        alias = self.work / "alias.txt"
        self.hardlink(alias, self.private)
        self.assertFalse(self.allowed(str(alias))[0])
        self.assert_denied(self.handler.fs_info(str(alias)))
        self.assert_denied(self.handler.fs_patch({"path": str(alias), "old": "DUMMY", "new": "changed"}))
        self.assertEqual(self.handler.fs_list(str(self.work))["items"], [])
        self.assertEqual(self.handler.fs_search({"path": str(self.work), "pattern": "*.txt"})["hits"], [])

    def test_denylist_applies_to_every_list_and_search_entry(self):
        for name in ("token.txt", "credentials.yaml", ".env", "allowed.txt"):
            (self.work / name).write_text("fixture", encoding="utf-8")
        denied = self.work / "secrets"
        denied.mkdir()
        (denied / "innocent.txt").write_text("fixture", encoding="utf-8")
        for name in ("token.txt", "credentials.yaml", ".env"):
            self.assert_denied(self.handler.fs_read(str(self.work / name)))
        self.assertEqual([item["name"] for item in self.handler.fs_list(str(self.work))["items"]], ["allowed.txt"])
        self.assertEqual(self.handler.fs_search({"path": str(self.work), "pattern": "*"})["hits"], [str(self.work / "allowed.txt")])

    def test_sensitive_chromium_user_data_files_denied(self):
        vendors = ("Google/Chrome", "Microsoft/Edge", "Yandex/YandexBrowser", "Chromium")
        stores = ("Default/Login Data", "Default/Login Data For Account", "Default/Web Data",
                  "Default/Account Web Data", "Default/Cookies", "Default/Network/Cookies", "Local State")
        for vendor in vendors:
            browser = self.work / "Users/Fixture/AppData/Local" / vendor / "User Data"
            denied_files = []
            browser_stores = stores + (("Default/Ya Login Data", "Default/Ya Passman Data",
                                        "Default/Ya Credit Cards", "Default/Ya Autofill Data")
                                       if vendor == "Yandex/YandexBrowser" else ())
            for store in browser_stores:
                for sidecar in ("", "-journal", "-wal", "-shm"):
                    target = browser / (store + sidecar)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text("SYNTHETIC DUMMY ONLY\n", encoding="utf-8")
                    denied_files.append(str(target))
                    with self.subTest(vendor=vendor, store=store, sidecar=sidecar):
                        self.assertFalse(self.allowed(str(target))[0])
                        self.assert_denied(self.handler.fs_read(str(target)))
                        self.assert_denied(self.handler.fs_info(str(target)))
                        self.assert_denied(self.handler.fs_write({"path": str(target), "content": "not written"}))
                        self.assert_denied(self.handler.fs_patch({"path": str(target), "old": "DUMMY", "new": "changed"}))
                        self.assertEqual(target.read_text(encoding="utf-8"), "SYNTHETIC DUMMY ONLY\n")
            hits = self.handler.fs_search({"path": str(browser), "pattern": "*"})["hits"]
            self.assertTrue(set(hits).isdisjoint(denied_files))
            self.assertEqual(self.handler.fs_list(str(browser / "Default"))["items"],
                             [{"name": "Network", "type": "dir", "size": None}])

    def test_sensitive_firefox_profile_stores_denied(self):
        for relative in ("Users/Fixture/AppData/Roaming/Mozilla/Firefox/Profiles/fixture.default-release",
                         "Users/Fixture/.mozilla/firefox/fixture.default"):
            profile = self.work / relative
            profile.mkdir(parents=True)
            names = ["logins.json", "logins-backup.json"] + [
                name + suffix for name in ("key4.db", "key3.db", "cookies.sqlite", "signons.sqlite")
                for suffix in ("", "-journal", "-wal", "-shm")]
            for name in names:
                target = profile / name
                target.write_text("SYNTHETIC DUMMY ONLY\n", encoding="utf-8")
                with self.subTest(profile=relative, name=name):
                    self.assertFalse(self.allowed(str(target))[0])
                    self.assert_denied(self.handler.fs_read(str(target)))
                    self.assert_denied(self.handler.fs_write({"path": str(target), "content": "not written"}))
            self.assertEqual(self.handler.fs_list(str(profile))["items"], [])
            self.assertEqual(self.handler.fs_search({"path": str(profile), "pattern": "*"})["hits"], [])

    def test_native_codex_auth_is_denied_but_configs_remain_accessible(self):
        profile = self.work / "Users/Fixture/.codex"
        profile.mkdir(parents=True)
        auth = profile / "auth.json"
        auth.write_text("SYNTHETIC DUMMY ONLY\n", encoding="utf-8")
        self.assertFalse(self.allowed(str(auth))[0])
        self.assert_denied(self.handler.fs_read(str(auth)))
        self.assert_denied(self.handler.fs_info(str(auth)))
        self.assert_denied(self.handler.fs_write({"path": str(auth), "content": "not written"}))
        self.assert_denied(self.handler.fs_patch({"path": str(auth), "old": "DUMMY", "new": "changed"}))
        for name in ("config.toml", "config.json"):
            target = profile / name
            self.assertTrue(self.handler.fs_write({"path": str(target), "content": "ordinary config"})["ok"])
            self.assertEqual(self.handler.fs_read(str(target))["content"], "ordinary config")
        self.assertNotIn(str(auth), self.handler.fs_search({"path": str(profile), "pattern": "*"})["hits"])

    def test_normal_appdata_comfyui_and_browser_configs_remain_accessible(self):
        ordinary = ("Users/Fixture/AppData/Roaming/ExamplePlugin/config.json",
                    "Users/Fixture/AppData/Local/ExampleApp/auth.json",
                    "Users/Fixture/AppData/Local/ComfyUI/custom_nodes/example/config.json",
                    "ComfyUI/custom_nodes/example/plugin.py",
                    "Users/Fixture/AppData/Local/Google/Chrome/User Data/Default/Preferences",
                    "Users/Fixture/AppData/Local/Microsoft/Edge/User Data/Default/Bookmarks",
                    "Users/Fixture/AppData/Roaming/Mozilla/Firefox/Profiles/fixture.default/prefs.js",
                    "project-data/Login Data", "project-data/Cookies", "project-data/key4.db")
        for name in ordinary:
            target = self.work / name
            with self.subTest(name=name):
                self.assertTrue(self.allowed(str(target))[0])
                self.assertTrue(self.handler.fs_write({"path": str(target), "content": "ordinary fixture"})["ok"])
                self.assertEqual(self.handler.fs_read(str(target))["content"], "ordinary fixture")

    def test_sensitive_patterns_match_windows_separators_and_case(self):
        examples = ("C:/Users/Fixture/AppData/Local/Google/Chrome SxS/User Data/Profile 2/Network/Cookies-wal",
                    "C:/Users/Fixture/AppData/Local/Google/Chrome for Testing/User Data/Local State",
                    "C:/Users/Fixture/AppData/Local/Microsoft/Edge Dev/User Data/Default/Login Data-shm",
                    "C:/Users/Fixture/AppData/Local/Yandex/YandexBrowser/User Data/Default/Web Data-journal",
                    "C:/Users/Fixture/AppData/Local/Yandex/YandexBrowser/User Data/Default/Ya Passman Data-wal",
                    "C:/Users/Fixture/AppData/Local/Chromium/User Data/Default/Cookies",
                    "C:/Users/Fixture/AppData/Roaming/Mozilla/Firefox/Profiles/f.default/key4.db-wal",
                    "C:/Users/Fixture/.codex/auth.json")
        for name in examples:
            for candidate in (name, name.replace("/", "\\"), name.upper()):
                with self.subTest(candidate=candidate):
                    self.assertTrue(any(re.search(pattern, candidate, re.IGNORECASE) for pattern in DENIED))

    def test_legacy_secret_deny_rules_are_not_weakened(self):
        for name in (".ssh/id_rsa", ".aws/credentials", ".git-credentials", "credentials.yaml",
                     "secrets/ordinary.json", "token.txt", ".env"):
            with self.subTest(name=name):
                self.assertFalse(self.allowed(str(self.work / name))[0])

    def test_traversal_alternate_stream_and_device_path_variants_denied(self):
        for suffix in ("../outside/private-document.txt", "nested/../../outside/file.txt",
                       "file.txt:stream", "file.txt.", "file.txt ", "NUL", "CON.txt", "COM1", "LPT\u00b2.txt"):
            with self.subTest(suffix=suffix):
                target = str(self.work) + os.sep + suffix
                self.assertFalse(self.allowed(target)[0])
                self.assert_denied(self.handler.fs_write({"path": target, "content": "not written"}))

    def test_invalid_globs_rejected_before_any_scan(self):
        for pattern in ("", "../outside/*.txt", "sub/../../outside/*", r"..\outside\*.txt", "/absolute/*",
                        r"C:\outside\*.txt", "C:relative", "a//b", "a/./b", "a/**x", "a\x00b", ["*.txt"]):
            with self.subTest(pattern=pattern), mock.patch.object(paths.os, "scandir", side_effect=AssertionError("must not scan")):
                self.assert_denied(self.handler.fs_search({"path": str(self.work), "pattern": pattern}))

    def test_nested_and_recursive_globs_remain_supported(self):
        names = ("src/a.py", "other/src/b.py", "src/nested/c.py", "other/readme.txt")
        for name in names:
            target = self.work / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("fixture", encoding="utf-8")
        for pattern, expected in (("src/*.py", names[:2]), ("src/**/*.py", names[:3]), ("*.py", names[:3])):
            with self.subTest(pattern=pattern):
                result = self.handler.fs_search({"path": str(self.work), "pattern": pattern})
                self.assertEqual(set(result["hits"]), {str(self.work / name) for name in expected})

    def test_search_result_cap_is_explicit(self):
        for number in range(205):
            (self.work / f"file-{number:03}.txt").write_text("fixture", encoding="utf-8")
        result = self.handler.fs_search({"path": str(self.work), "pattern": "*.txt"})
        self.assertEqual(len(result["hits"]), 200)
        self.assertTrue(result["truncated"])
        self.assertLessEqual(result["visited"], 205)

    def test_scan_visit_depth_and_time_limits(self):
        directory = self.work / "a" / "b" / "c"
        directory.mkdir(parents=True)
        (directory / "file.txt").write_text("fixture", encoding="utf-8")
        glob = self.api._pattern("*.txt")
        hits, truncated, visits, _ = self.api._scan(self.work, pattern=glob, visit_limit=2)
        self.assertEqual(hits, [])
        self.assertTrue(truncated)
        self.assertLessEqual(visits, 2)
        hits, truncated, _, _ = self.api._scan(self.work, pattern=glob, max_depth=0)
        self.assertEqual(hits, [])
        self.assertTrue(truncated)
        hits, truncated, visits, _ = self.api._scan(self.work, pattern=glob, seconds=0)
        self.assertEqual(hits, [])
        self.assertTrue(truncated)
        self.assertEqual(visits, 0)

    def test_list_sorting_and_cap(self):
        (self.work / "z-directory").mkdir()
        for number in range(501):
            (self.work / f"a-{number:03}.txt").touch()
        result = self.handler.fs_list(str(self.work))
        self.assertEqual(len(result["items"]), 500)
        self.assertEqual(result["items"][0]["name"], "z-directory")
        self.assertTrue(result["truncated"])

    def test_file_read_and_write_size_limits(self):
        target = self.work / "large.txt"
        target.write_bytes(b"abcde")
        with self.assertRaises(paths.WorkspacePathError):
            self.api.read(target, max_bytes=4)
        with self.assertRaises(paths.WorkspacePathError):
            self.api.write(target, "toolong", max_bytes=4)
        self.assertEqual(target.read_bytes(), b"abcde")

    def test_read_growth_past_reported_size_is_bounded(self):
        @contextmanager
        def growing_file(*args, **kwargs):
            yield io.BytesIO(b"too much data"), SimpleNamespace(st_size=1)
        with mock.patch.object(self.api, "_file", growing_file), self.assertRaises(paths.WorkspacePathError):
            self.api._read_at(None, "unused", 4)

    def test_patch_matching_and_size_errors_leave_original(self):
        target = self.work / "patch.txt"
        target.write_text("one one", encoding="utf-8")
        for old in ("one", "missing"):
            self.assert_denied(self.handler.fs_patch({"path": str(target), "old": old, "new": "changed"}))
        with self.assertRaises(paths.WorkspacePathError):
            self.api.patch(target, "one one", "too long replacement", max_read_bytes=100, max_write_bytes=5)
        self.assertEqual(target.read_text(encoding="utf-8"), "one one")

    def test_workspace_root_cannot_be_overwritten(self):
        self.assert_denied(self.handler.fs_write({"path": str(self.work), "content": "not written"}))
        self.assert_denied(self.handler.fs_patch({"path": str(self.work), "old": "", "new": "not written"}))
        self.assertTrue(self.work.is_dir())

    def test_replace_failure_preserves_target_and_removes_staging_file(self):
        target = self.work / "file.txt"
        target.write_text("original", encoding="utf-8")
        owner, operation = (paths, "_win_replace") if os.name == "nt" else (paths.os, "replace")
        with mock.patch.object(owner, operation, side_effect=OSError("fixture failure")):
            self.assert_denied(self.handler.fs_write({"path": str(target), "content": "replacement"}))
        self.assertEqual(target.read_text(encoding="utf-8"), "original")
        self.assertEqual([entry.name for entry in self.work.iterdir()], [target.name])

    def test_hardlink_inserted_after_target_validation_does_not_modify_outside_inode(self):
        target = self.work / "file.txt"
        target.write_text("authorized original", encoding="utf-8")
        original_file = self.api._file
        swapped = False

        @contextmanager
        def replace_after_validation(parent, name, **kwargs):
            nonlocal swapped
            with original_file(parent, name, **kwargs) as opened:
                yield opened
            if name == target.name and not swapped:
                swapped = True
                target.unlink()
                try:
                    os.link(self.private, target)
                except PermissionError as exc:
                    if os.name != "nt" or getattr(exc, "winerror", None) != 32:
                        raise
                    # The native pin can block this race before replacement.

        with mock.patch.object(self.api, "_file", replace_after_validation):
            self.assertTrue(self.handler.fs_write({"path": str(target), "content": "authorized replacement"})["ok"])
        self.assertTrue(swapped)
        self.assertEqual(self.private.read_text(encoding="utf-8"), "OUTSIDE DUMMY DATA\n")
        self.assertEqual(target.read_text(encoding="utf-8"), "authorized replacement")

    def test_symlink_inserted_before_content_handle_open_is_denied(self):
        target = self.work / "file.txt"
        target.write_text("authorized original", encoding="utf-8")
        original_file = self.api._file

        @contextmanager
        def swap_before_open(parent, name, **kwargs):
            target.unlink()
            self.symlink(target, self.private)
            with original_file(parent, name, **kwargs) as opened:
                yield opened

        with mock.patch.object(self.api, "_file", swap_before_open):
            self.assert_denied(self.handler.fs_read(str(target)))

    @unittest.skipIf(os.name == "nt", "POSIX fd-relative race fixture; native Windows pins prevent the rename")
    def test_parent_swapped_after_pinning_read_uses_authorized_directory_fd(self):
        target = self.work / self.private.name
        target.write_text("authorized original", encoding="utf-8")
        original_file = self.api._file

        @contextmanager
        def swap_parent(parent, name, **kwargs):
            self.work.rename(self.root / "original-workspace")
            self.work.symlink_to(self.outside, target_is_directory=True)
            with original_file(parent, name, **kwargs) as opened:
                yield opened

        with mock.patch.object(self.api, "_file", swap_parent):
            self.assertEqual(self.handler.fs_read(str(target))["content"], "authorized original")
        self.assertFalse(self.allowed(str(target))[0])

    @unittest.skipIf(os.name == "nt", "POSIX fd-relative race fixture; native Windows pins prevent the rename")
    def test_parent_swapped_after_pinning_write_stays_on_authorized_directory_fd(self):
        target = self.work / self.private.name
        target.write_text("authorized original", encoding="utf-8")
        moved = self.root / "original-workspace"
        original_file = self.api._file
        swapped = False

        @contextmanager
        def swap_parent(parent, name, **kwargs):
            nonlocal swapped
            if not swapped:
                swapped = True
                self.work.rename(moved)
                self.work.symlink_to(self.outside, target_is_directory=True)
            with original_file(parent, name, **kwargs) as opened:
                yield opened

        with mock.patch.object(self.api, "_file", swap_parent):
            self.assertTrue(self.handler.fs_write({"path": str(target), "content": "authorized replacement"})["ok"])
        self.assertEqual((moved / target.name).read_text(encoding="utf-8"), "authorized replacement")
        self.assertEqual(self.private.read_text(encoding="utf-8"), "OUTSIDE DUMMY DATA\n")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO fixture")
    def test_special_files_are_rejected_without_opening_a_blocking_stream(self):
        fifo = self.work / "pipe"
        os.mkfifo(fifo)
        self.assert_denied(self.handler.fs_read(str(fifo)))
        self.assert_denied(self.handler.fs_info(str(fifo)))
        self.assertEqual(self.handler.fs_list(str(self.work))["items"], [])

    def test_reparse_attribute_guard_for_files_and_directories(self):
        for mode in (stat.S_IFREG, stat.S_IFDIR):
            with self.subTest(mode=mode), self.assertRaises(paths.WorkspacePathError):
                paths._plain(SimpleNamespace(st_mode=mode, st_nlink=1, st_file_attributes=paths.REPARSE_POINT))

    @unittest.skipUnless(os.name == "nt", "native Windows junction gate")
    def test_windows_junction_is_denied_and_never_traversed(self):
        junction = self.work / "junction"
        result = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(junction), str(self.outside)],
                                capture_output=True, timeout=10, creationflags=0x08000000)
        if result.returncode:
            self.skipTest("native junction fixture unavailable")
        self.addCleanup(lambda: junction.rmdir() if junction.exists() else None)
        self.assertFalse(self.allowed(str(junction / self.private.name))[0])
        self.assert_denied(self.handler.fs_read(str(junction / self.private.name)))
        self.assert_denied(self.handler.fs_write({"path": str(junction / "new.txt"), "content": "not written"}))
        self.assertEqual(self.handler.fs_search({"path": str(self.work), "pattern": "*.txt"})["hits"], [])
        self.assertFalse((self.outside / "new.txt").exists())

    @unittest.skipUnless(os.name == "nt", "native Windows root-junction gate")
    def test_windows_root_retargeted_to_junction_is_denied(self):
        self.work.rename(self.root / "original-workspace")
        result = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(self.work), str(self.outside)],
                                capture_output=True, timeout=10, creationflags=0x08000000)
        if result.returncode:
            self.skipTest("native junction fixture unavailable")
        self.addCleanup(lambda: self.work.rmdir() if self.work.exists() else None)
        self.assertFalse(self.allowed(str(self.work / self.private.name))[0])
        self.assert_denied(self.handler.fs_read(str(self.work / self.private.name)))
        self.assert_denied(self.handler.fs_write({"path": str(self.work / "new.txt"), "content": "not written"}))
        self.assertFalse((self.outside / "new.txt").exists())

    @unittest.skipUnless(os.name == "nt", "native Windows reparse-mutation/create/rename/cleanup gate")
    def test_windows_reparse_mutation_blocked_during_create_replace_and_cleanup(self):
        control = self.work / "unprotected-control"
        control.mkdir()
        try:
            set_junction_on_existing_directory(control, self.outside)
        except PermissionError as exc:
            self.skipTest(f"reparse control PermissionError: winerror={getattr(exc, 'winerror', None)}; no escalation")
        self.assertTrue(control.lstat().st_file_attributes & paths.REPARSE_POINT)
        control.rmdir()
        target = self.work / "pinned-empty-directory"
        target.mkdir()
        (self.outside / "file.txt").write_text("outside sentinel", encoding="utf-8")
        outside_before = {entry.name: entry.read_bytes() for entry in self.outside.iterdir()}
        path, root = self.api._candidate(target)
        with self.api._directory(path, root) as parent:
            with self.assertRaises(PermissionError) as blocked:
                set_junction_on_existing_directory(target, self.outside)
            self.assertEqual(getattr(blocked.exception, "winerror", None), 32)
            self.assertFalse(target.lstat().st_file_attributes & paths.REPARSE_POINT)
            self.api._replace_at(parent, "file.txt", b"created")
            self.api._replace_at(parent, "file.txt", b"replaced")
            self.assertEqual(self.api._read_at(parent, "file.txt", 100), b"replaced")
            with mock.patch.object(paths, "_win_replace", side_effect=OSError("fixture failure")):
                with self.assertRaises(OSError):
                    self.api._replace_at(parent, "failed.txt", b"not committed")
        self.assertEqual({entry.name: entry.read_bytes() for entry in self.outside.iterdir()}, outside_before)
        self.assertEqual([entry.name for entry in target.iterdir()], ["file.txt"])

    @unittest.skipUnless(os.name == "nt", "native Windows directory sharing gate")
    def test_windows_pinned_root_cannot_be_renamed(self):
        path, root = self.api._candidate(self.work)
        with self.api._directory(path, root):
            with self.assertRaises(OSError):
                self.work.rename(self.root / "renamed-workspace")
        self.assertTrue(self.work.is_dir())

    @unittest.skipUnless(os.name == "nt", "native Windows file sharing gate")
    def test_windows_content_handle_excludes_concurrent_writers(self):
        target = self.work / "file.txt"
        target.write_text("original", encoding="utf-8")
        path, root = self.api._candidate(target)
        with self.api._directory(path.parent, root) as parent, self.api._file(parent, path.name, read=True, directory=False):
            with self.assertRaises(OSError):
                target.write_text("not written", encoding="utf-8")
        self.assertEqual(target.read_text(encoding="utf-8"), "original")


if __name__ == "__main__":
    unittest.main()
