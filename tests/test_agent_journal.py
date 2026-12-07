"""Disposable journal regressions; never import or start the full Agent.

Only the journal's exact AST definitions/constants run, with BASE, JOBS_DIR and
the lock supplied by each temporary fixture. No credentials, servers, watchdogs,
process launches or personal runtime directories are accessed. Windows sharing
tests are explicit native-only gates, not simulated Linux passes.
"""
from __future__ import annotations

import ast
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "agents/windows"))
import workspace_paths as paths

SOURCE = ROOT / "agents/windows/agent.py"
MODULE = ast.parse(SOURCE.read_text(encoding="utf-8"))
DEFINITIONS = frozenset((
    "JobStorageError", "_win32", "_win_error", "_plain_path", "_ensure_jobs_root",
    "_job_storage", "_job_file", "valid_job_id", "job_dir", "read_status",
    "_read_status_unlocked", "write_status", "_write_status_unlocked",
))
CONSTANTS = frozenset((
    "MAX_READ_BYTES", "MAX_WRITE_BYTES", "JOB_ID_RE", "JOB_STATES",
    "_WINDOWS_RESERVED", "_WIN32", "_JOB_PATHS", "_job_result_failures",
))


def journal_for(base):
    selected, found = [], set()
    for node in MODULE.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in DEFINITIONS:
            selected.append(node)
            found.add(node.name)
        elif isinstance(node, ast.Assign):
            names = {target.id for target in node.targets if isinstance(target, ast.Name)}
            if names & CONSTANTS:
                if not names <= CONSTANTS:
                    raise AssertionError("journal constant shares an unrelated assignment")
                selected.append(node)
                found.update(names)
    if found != DEFINITIONS | CONSTANTS:
        raise AssertionError(f"journal extraction mismatch: {sorted((DEFINITIONS | CONSTANTS) - found)}")
    namespace = {
        "__name__": "journal_fixture", "Path": Path, "os": os, "stat": stat,
        "re": re, "json": json, "ctypes": ctypes, "wintypes": wintypes,
        "contextmanager": contextmanager, "WorkspacePaths": paths.WorkspacePaths,
        "WorkspacePathError": paths.WorkspacePathError, "BASE": base,
        "JOBS_DIR": base / "jobs", "_job_journal_lock": threading.RLock(),
        "_jobs_lock": threading.Lock(), "_job_controls": {},
    }
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(SOURCE), "exec"), namespace)
    return namespace


class AgentJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-journal-tests-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.base, self.outside = self.root / "base", self.root / "outside"
        self.base.mkdir()
        self.outside.mkdir()
        self.namespace = journal_for(self.base)
        self.journal = SimpleNamespace(**self.namespace)
        self.jobs = self.journal.JOBS_DIR
        self.job_id = "fixture_Job-01"
        self.status = self.jobs / self.job_id / "status.json"

    def record(self, state="queued", **extra):
        return {"job_id": self.job_id, "state": state, **extra}

    def assert_journal_error(self, result):
        self.assertEqual(result["state"], "journal_error", result)
        self.assertTrue(result["journal_error"], result)
        self.assertTrue(result["may_be_running"], result)
        self.assertTrue(result["error"], result)

    def assert_no_staging(self):
        self.assertEqual(sorted(p.name for p in self.status.parent.iterdir()), ["status.json"])

    def symlink(self, link, target, *, directory=False):
        try:
            link.symlink_to(target, target_is_directory=directory)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink fixture unavailable: {type(exc).__name__}; "
                          f"errno={getattr(exc, 'errno', None)}, winerror={getattr(exc, 'winerror', None)}")

    def test_harness_extracts_no_agent_startup_or_services(self):
        self.assertFalse({"TOKEN", "Handler", "BROWSER", "JOBS", "main", "job_watchdog"}
                         & self.namespace.keys())
        self.assertEqual(list(self.base.iterdir()), [])
        self.assertIsNone(self.namespace["_WIN32"])

    def test_atomic_create_read_unicode_and_update(self):
        initial = self.record(message="Привет, Гена!")
        self.journal.write_status(self.job_id, initial)
        self.assertEqual(self.journal.read_status(self.job_id), initial)
        self.assertIn("Привет", self.status.read_text(encoding="utf-8"))
        final = self.record("finished", exit_code=0)
        self.journal.write_status(self.job_id, final)
        self.assertEqual(self.journal.read_status(self.job_id), final)
        self.assert_no_staging()

    def test_old_journal_is_intact_until_atomic_commit(self):
        self.journal.write_status(self.job_id, self.record())
        original = self.status.read_bytes()
        owner, name = (paths, "_win_replace") if os.name == "nt" else (paths.os, "replace")
        commit, observations = getattr(owner, name), []

        def observe_commit(*args, **kwargs):
            observations.append(self.status.read_bytes())
            return commit(*args, **kwargs)

        with mock.patch.object(owner, name, side_effect=observe_commit):
            self.journal.write_status(self.job_id, self.record("running"))
        self.assertEqual(observations, [original])
        self.assertEqual(self.journal.read_status(self.job_id)["state"], "running")
        self.assert_no_staging()

    def test_storage_leases_remain_active_during_read_and_write(self):
        policy = self.journal._JOB_PATHS
        original_directory, original_write = policy._directory, policy.write
        original_file = self.namespace["_job_file"]
        active, observed = [], []

        @contextmanager
        def track_directory(path, root, **kwargs):
            with original_directory(path, root, **kwargs) as directory:
                active.append(path)
                try:
                    yield directory
                finally:
                    self.assertEqual(active.pop(), path)

        def check_leases(operation):
            self.assertIn(self.jobs, active)
            self.assertIn(self.status.parent, active)
            observed.append(operation)

        def write(*args, **kwargs):
            check_leases("write")
            return original_write(*args, **kwargs)

        def read(*args, **kwargs):
            check_leases("read")
            return original_file(*args, **kwargs)

        with mock.patch.object(policy, "_directory", track_directory), \
                mock.patch.object(policy, "write", write), \
                mock.patch.dict(self.namespace, {"_job_file": read}):
            self.journal.write_status(self.job_id, self.record())
            self.assertEqual(self.journal.read_status(self.job_id), self.record())
        self.assertEqual(observed, ["write", "read"])
        self.assertEqual(active, [])

    def test_never_reserved_identity_is_the_only_empty_result(self):
        self.assertEqual(self.journal.read_status(self.job_id), {})
        self.assertTrue(self.jobs.is_dir())
        self.assertFalse(self.status.parent.exists())
        self.status.parent.mkdir()
        self.assert_journal_error(self.journal.read_status(self.job_id))

    def test_valid_job_ids_are_single_safe_names(self):
        for job_id in ("a", "Job-01_ok", "x" * 96, "COM10", "NUL-file"):
            with self.subTest(job_id=job_id):
                self.assertTrue(self.journal.valid_job_id(job_id))
                self.assertEqual(self.journal.job_dir(job_id), self.jobs / job_id)

    def test_invalid_or_reserved_ids_never_create_job_directories(self):
        invalid = (None, 1, [], {}, "", ".", "..", "../outside", "a/b", "a\\b", "a:b",
                   "a b", "a.", "a\n", "_first", "x" * 97, "CON", "con", "NUL",
                   "PRN", "AUX", "COM1", "com9", "LPT1", "lpt9", "CONIN$", "CONOUT$")
        for job_id in invalid:
            with self.subTest(job_id=job_id):
                self.assertFalse(self.journal.valid_job_id(job_id))
                with self.assertRaises(ValueError):
                    self.journal.job_dir(job_id)
                with self.assertRaises(ValueError):
                    self.journal.write_status(job_id, {"state": "queued"})
                self.assert_journal_error(self.journal.read_status(job_id))
        self.assertEqual(list(self.jobs.iterdir()), [])

    def test_exclusive_reservation_refuses_identity_reuse(self):
        with self.journal._job_storage(self.job_id, create=True, exclusive=True) as directory:
            marker = directory / "owner.txt"
            marker.write_bytes(b"first owner")
        with self.assertRaises(FileExistsError):
            with self.journal._job_storage(self.job_id, create=True, exclusive=True):
                self.fail("occupied identity yielded storage")
        self.assertEqual(marker.read_bytes(), b"first owner")

    def test_noncreating_storage_does_not_reserve_a_job(self):
        with self.assertRaises(OSError):
            with self.journal._job_storage(self.job_id):
                self.fail("missing job directory yielded storage")
        self.assertFalse(self.status.parent.exists())

    def test_corruption_is_uncertain_not_a_new_or_finished_job(self):
        self.status.parent.mkdir(parents=True)
        records = (b"", b"{", b"[]", b"null", b"\xff", b'{"state":"invented"}',
                   b'{"state":"running","job_id":"wrong"}', b'{"job_id":"missing-state"}',
                   b"[" * 1500 + b"]" * 1500)
        for raw in records:
            with self.subTest(raw_length=len(raw)):
                self.status.write_bytes(raw)
                self.assert_journal_error(self.journal.read_status(self.job_id))

    def test_all_known_states_and_legacy_missing_job_id_are_readable(self):
        for state in self.journal.JOB_STATES:
            with self.subTest(state=state):
                record = {"state": state, "note": "synthetic legacy journal"}
                self.journal.write_status(self.job_id, record)
                self.assertEqual(self.journal.read_status(self.job_id), record)

    def test_read_size_limit_is_inclusive_and_bounded(self):
        self.status.parent.mkdir(parents=True)
        raw = json.dumps(self.record()).encode("utf-8")
        limit = self.journal.MAX_READ_BYTES
        self.status.write_bytes(raw + b" " * (limit - len(raw)))
        self.assertEqual(self.journal.read_status(self.job_id), self.record())
        with self.status.open("ab") as stream:
            stream.write(b" ")
        result = self.journal.read_status(self.job_id)
        self.assert_journal_error(result)
        self.assertIn("journal too large", result["error"])

    def test_write_size_limit_preserves_previous_journal(self):
        self.journal.write_status(self.job_id, self.record())
        original = self.status.read_bytes()
        with self.assertRaises(self.journal.JobStorageError):
            self.journal.write_status(self.job_id, self.record(payload="x" * self.journal.MAX_WRITE_BYTES))
        self.assertEqual(self.status.read_bytes(), original)
        self.assert_no_staging()

    def test_unserializable_update_preserves_previous_journal(self):
        self.journal.write_status(self.job_id, self.record())
        original = self.status.read_bytes()
        with self.assertRaises(TypeError):
            self.journal.write_status(self.job_id, self.record(payload=object()))
        self.assertEqual(self.status.read_bytes(), original)
        self.assert_no_staging()

    def test_injected_commit_failure_preserves_previous_journal(self):
        self.journal.write_status(self.job_id, self.record())
        original = self.status.read_bytes()
        owner, name = (paths, "_win_replace") if os.name == "nt" else (paths.os, "replace")
        with mock.patch.object(owner, name, side_effect=OSError("fixture commit failure")):
            with self.assertRaisesRegex(OSError, "fixture commit failure"):
                self.journal.write_status(self.job_id, self.record("running"))
        self.assertEqual(self.status.read_bytes(), original)
        self.assert_no_staging()

    def test_injected_flush_failure_preserves_previous_journal(self):
        self.journal.write_status(self.job_id, self.record())
        original = self.status.read_bytes()
        with mock.patch.object(paths.os, "fsync", side_effect=OSError("fixture flush failure")):
            with self.assertRaisesRegex(OSError, "fixture flush failure"):
                self.journal.write_status(self.job_id, self.record("running"))
        self.assertEqual(self.status.read_bytes(), original)
        self.assert_no_staging()

    def test_injected_initial_commit_failure_leaves_uncertain_reserved_identity(self):
        owner, name = (paths, "_win_replace") if os.name == "nt" else (paths.os, "replace")
        with mock.patch.object(owner, name, side_effect=OSError("fixture create failure")):
            with self.assertRaisesRegex(OSError, "fixture create failure"):
                self.journal.write_status(self.job_id, self.record())
        self.assertTrue(self.status.parent.is_dir())
        self.assertEqual(list(self.status.parent.iterdir()), [])
        self.assert_journal_error(self.journal.read_status(self.job_id))

    def test_hardlinked_status_is_denied_without_modifying_outside_inode(self):
        self.status.parent.mkdir(parents=True)
        private = self.outside / "status.json"
        original = json.dumps(self.record(message="outside dummy sentinel")).encode("utf-8")
        private.write_bytes(original)
        try:
            os.link(private, self.status)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"hardlink fixture unavailable: {type(exc).__name__}; "
                          f"errno={getattr(exc, 'errno', None)}, winerror={getattr(exc, 'winerror', None)}")
        self.assert_journal_error(self.journal.read_status(self.job_id))
        with self.assertRaises(self.journal.JobStorageError):
            self.journal.write_status(self.job_id, self.record("running"))
        self.assertEqual(private.read_bytes(), original)
        self.assert_no_staging()

    def test_symlinked_status_is_denied_without_reading_or_writing_target(self):
        self.status.parent.mkdir(parents=True)
        private = self.outside / "status.json"
        original = json.dumps(self.record(message="outside dummy sentinel")).encode("utf-8")
        private.write_bytes(original)
        self.symlink(self.status, private)
        self.assert_journal_error(self.journal.read_status(self.job_id))
        with self.assertRaises(OSError):
            self.journal.write_status(self.job_id, self.record("running"))
        self.assertEqual(private.read_bytes(), original)

    def test_symlinked_job_directory_is_denied(self):
        self.jobs.mkdir()
        self.symlink(self.status.parent, self.outside, directory=True)
        self.assert_journal_error(self.journal.read_status(self.job_id))
        with self.assertRaises(OSError):
            self.journal.write_status(self.job_id, self.record())
        self.assertEqual(list(self.outside.iterdir()), [])

    def test_symlinked_jobs_root_is_denied_before_creation(self):
        self.symlink(self.jobs, self.outside, directory=True)
        self.assert_journal_error(self.journal.read_status(self.job_id))
        with self.assertRaises(OSError):
            self.journal.write_status(self.job_id, self.record())
        self.assertEqual(list(self.outside.iterdir()), [])

    def test_replaced_base_identity_is_denied_even_for_plain_directory(self):
        self.journal.write_status(self.job_id, self.record())
        original = self.status.read_bytes()
        moved = self.root / "original-base"
        self.base.rename(moved)
        self.base.mkdir()
        self.assert_journal_error(self.journal.read_status(self.job_id))
        with self.assertRaises(self.journal.JobStorageError):
            self.journal.write_status(self.job_id, self.record("running"))
        self.assertEqual(list(self.base.iterdir()), [])
        self.assertEqual((moved / "jobs" / self.job_id / "status.json").read_bytes(), original)

    def test_retargeted_base_symlink_is_denied(self):
        self.base.rename(self.root / "original-base")
        self.symlink(self.base, self.outside, directory=True)
        self.assert_journal_error(self.journal.read_status(self.job_id))
        with self.assertRaises(OSError):
            self.journal.write_status(self.job_id, self.record())
        self.assertEqual(list(self.outside.iterdir()), [])

    def test_jobs_root_must_be_a_directory(self):
        self.jobs.write_bytes(b"not a directory")
        self.assert_journal_error(self.journal.read_status(self.job_id))
        with self.assertRaises(OSError):
            self.journal.write_status(self.job_id, self.record())
        self.assertEqual(self.jobs.read_bytes(), b"not a directory")

    def test_status_must_be_a_regular_file(self):
        self.status.mkdir(parents=True)
        self.assert_journal_error(self.journal.read_status(self.job_id))
        with self.assertRaises(OSError):
            self.journal.write_status(self.job_id, self.record())
        self.assertEqual(list(self.status.iterdir()), [])

    def test_job_file_exclusive_create_read_and_validated_truncation(self):
        with self.journal._job_storage(self.job_id, create=True) as directory:
            with self.journal._job_file(directory, "fixture.log", "xb") as stream:
                stream.write(b"old long content")
            with self.assertRaises(FileExistsError):
                self.journal._job_file(directory, "fixture.log", "xb")
            with self.journal._job_file(directory, "fixture.log", "wb") as stream:
                stream.write(b"new")
            with self.journal._job_file(directory, "fixture.log", "rb") as stream:
                self.assertEqual(stream.read(), b"new")

    @unittest.skipUnless(os.name == "nt", "native Windows journal ancestry sharing gate")
    def test_windows_storage_pin_blocks_rename_of_base_jobs_and_job_directory(self):
        with self.journal._job_storage(self.job_id, create=True) as directory:
            pass
        targets = (self.base, self.jobs, directory)
        for target in targets:
            moved = target.with_name(target.name + "-rename-control")
            try:
                target.rename(moved)
                moved.rename(target)
            except PermissionError as exc:
                self.skipTest(f"un-pinned rename control denied: winerror={exc.winerror}; no escalation")
        with self.journal._job_storage(self.job_id):
            for target in targets:
                with self.subTest(target=target.name):
                    with self.assertRaises(PermissionError) as blocked:
                        target.rename(target.with_name(target.name + "-must-not-move"))
                    self.assertEqual(getattr(blocked.exception, "winerror", None), 32)

    @unittest.skipUnless(os.name == "nt", "native Windows journal reparse-writer sharing gate")
    def test_windows_storage_pin_blocks_reparse_write_handles(self):
        with self.journal._job_storage(self.job_id, create=True) as directory:
            pass
        api = self.journal._win32()

        def open_writer(target):
            handle = api.CreateFileW(str(target), 0x40000000, 7, None, 3, 0x02200000, None)
            if handle == ctypes.c_void_p(-1).value:
                raise self.journal._win_error()
            api.CloseHandle(handle)

        for target in (self.base, self.jobs, directory):
            try:
                open_writer(target)
            except PermissionError as exc:
                self.skipTest(f"un-pinned write-handle control denied: winerror={exc.winerror}; no escalation")
        with self.journal._job_storage(self.job_id):
            for target in (self.base, self.jobs, directory):
                with self.subTest(target=target.name):
                    with self.assertRaises(PermissionError) as blocked:
                        open_writer(target)
                    self.assertEqual(getattr(blocked.exception, "winerror", None), 32)
        self.assertEqual(list(self.outside.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
