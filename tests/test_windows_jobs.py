"""Exact Windows worker logic with disposable real journals and injected failures.

No Agent startup, credentials, network, Windows process launch or PID signalling.
The process factory is an explicit model; native process acceptance is separate.
"""
from __future__ import annotations
import ast
from pathlib import Path
import shutil
import subprocess
import threading
import time
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import uuid

from test_agent_journal import journal_for, MODULE


class WorkerResultTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="blazar-worker-tests-")
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name).resolve()
        self.base, self.outside = root / "base", root / "workspace"
        self.base.mkdir()
        self.outside.mkdir()
        self.namespace = journal_for(self.base)
        self.journal = SimpleNamespace(**self.namespace)
        self.job_id = "fixture_Job-01"
        self.status = self.base / "jobs" / self.job_id / "status.json"
        self.controller_calls = []
        self.logs = []
        tests = self

        class ProcessModel:
            def __init__(self, *args):
                tests.controller_calls.append(self)
                self.proc = None
                self.identity = {"pid": 123456, "created": "fixture"}
                self.job_name = "fixture-only"
                self.cancelled = False
                self.closed = False
                self.keeper_identity = {"pid": 123457, "created": "keeper-fixture"}
                self.keeper_started = False

            def start_keeper(self):
                self.keeper_started = True

            def spawn(self):
                self.proc = SimpleNamespace(pid=123456, returncode=0)

            def resume(self):
                pass

            def wait(self):
                return 0

            def terminate(self):
                return True

            def close(self):
                self.closed = True

        self.model = ProcessModel
        nodes = [node for node in MODULE.body if isinstance(node, ast.FunctionDef)
                 and node.name in {"run_job", "remember_job_result_failure", "job_terminal_verified"}]
        handler = next(node for node in MODULE.body if isinstance(node, ast.ClassDef) and node.name == "Handler")
        nodes.append(next(node for node in handler.body if isinstance(node, ast.FunctionDef) and node.name == "job_start"))
        self.namespace.update({"time": time, "uuid": uuid, "threading": threading,
            "_jobs_lock": threading.Lock(), "_job_controls": {}, "WindowsJobProcess": ProcessModel,
            "now": lambda: "fixture-time", "log": self.logs.append,
            "JOB_KEEPER_PROTOCOL": "blazar-windows-job-keeper-v1",
            "is_allowed": lambda value: (True, ""),
            "JOB_TERMINAL": {"cancelled", "finished", "failed", "error", "interrupted"}})
        exec(compile(ast.Module(body=nodes, type_ignores=[]), "exact-worker-fixture", "exec"), self.namespace)
        self.journal.write_status(self.job_id, {"job_id": self.job_id, "state": "queued", "command": "fixture no-op",
            "cwd": str(self.outside), "shell": "powershell", "spawn_attempted": False})

    def run_worker(self):
        self.namespace["run_job"](self.job_id, "fixture no-op", str(self.outside), "powershell")

    def assert_identity_blocked(self):
        thread = mock.Mock()
        with mock.patch.dict(self.namespace, {"threading": SimpleNamespace(Thread=thread)}):
            response = self.namespace["job_start"](None, {"job_id": self.job_id,
                "command": "fixture no-op", "cwd": str(self.outside), "shell": "powershell"})
        self.assertFalse(response["ok"], response)
        self.assertEqual(response["state"], "journal_error")
        thread.assert_not_called()

    def test_worker_normal_completion_persists_result(self):
        self.run_worker()
        result = self.journal.read_status(self.job_id)
        self.assertEqual(result["state"], "finished")
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(len(self.controller_calls), 1)
        self.assertTrue(self.controller_calls[0].closed)

    def _stale_running_flag(self):
        record = self.journal.read_status(self.job_id)
        record["may_be_running"] = True
        self.journal.write_status(self.job_id, record)

    def test_confirmed_worker_completion_clears_stale_running_flag(self):
        self._stale_running_flag()
        self.run_worker()
        result = self.journal.read_status(self.job_id)
        self.assertEqual(result["state"], "finished")
        self.assertTrue(result["process_exit_confirmed"])
        self.assertIs(result["may_be_running"], False)
        self.assert_reserved_id_does_not_spawn()

    def test_worker_failure_running_flag_matches_confirmed_cleanup(self):
        for confirmed in (True, False):
            with self.subTest(confirmed=confirmed):
                self.journal.write_status(self.job_id, {
                    "job_id": self.job_id, "state": "queued", "command": "fixture no-op",
                    "cwd": str(self.outside), "shell": "powershell", "spawn_attempted": False,
                    "may_be_running": True})
                with mock.patch.object(self.model, "resume", side_effect=OSError("synthetic uncertainty")), \
                        mock.patch.object(self.model, "terminate", return_value=confirmed):
                    self.run_worker()
                result = self.journal.read_status(self.job_id)
                self.assertEqual(result["state"], "error" if confirmed else "possibly_running")
                self.assertIs(result["process_exit_confirmed"], confirmed)
                self.assertIs(result["may_be_running"], not confirmed)
                self.assert_reserved_id_does_not_spawn()

    def cancel_model(self, *, codes=(None,), confirmed=True, cancelled=True, queued=False):
        """Exact handler and real journal; the kernel controller is an explicit model."""
        handler = next(node for node in MODULE.body if isinstance(node, ast.ClassDef) and node.name == "Handler")
        node = next(node for node in handler.body if isinstance(node, ast.FunctionDef) and node.name == "job_cancel")
        control = SimpleNamespace(finished_result=mock.Mock(side_effect=codes),
                                  active_count=mock.Mock(return_value=1),
                                  terminate=mock.Mock(return_value=confirmed),
                                  cancelled=cancelled, close=mock.Mock())
        factory = mock.Mock(return_value=control)
        self.namespace.update({"RecoveredJobProcess": factory, "subprocess": subprocess})
        exec(compile(ast.Module(body=[node], type_ignores=[]), "exact-cancel-fixture", "exec"), self.namespace)
        record = self.journal.read_status(self.job_id)
        record.update(state="queued" if queued else "orphaned_running", may_be_running=True,
                      process_exit_confirmed=False, spawn_attempted=not queued)
        self.journal.write_status(self.job_id, record)
        response = self.namespace["job_cancel"](None, self.job_id)
        return response, self.journal.read_status(self.job_id), control, factory

    def test_recovered_confirmed_cancel_clears_stale_running_flag(self):
        response, result, control, _ = self.cancel_model()
        self.assertTrue(response["ok"])
        self.assertEqual(result["state"], "cancelled")
        self.assertTrue(result["process_exit_confirmed"])
        self.assertIs(result["may_be_running"], False)
        control.terminate.assert_called_once()
        control.close.assert_called_once()
        self.assert_reserved_id_does_not_spawn()

    def test_recovered_already_completed_clears_stale_running_flag(self):
        for code in (0, 7):
            with self.subTest(code=code):
                response, result, control, _ = self.cancel_model(codes=(code,))
                self.assertTrue(response["ok"])
                self.assertFalse(response["cancelled"])
                self.assertEqual(result["state"], "finished" if code == 0 else "failed")
                self.assertEqual(result["exit_code"], code)
                self.assertTrue(result["process_exit_confirmed"])
                self.assertIs(result["may_be_running"], False)
                control.terminate.assert_not_called()
                self.assert_reserved_id_does_not_spawn()

    def test_recovered_completion_during_cancel_clears_stale_running_flag(self):
        for code in (0, 7):
            with self.subTest(code=code):
                response, result, control, _ = self.cancel_model(codes=(None, code), cancelled=False)
                self.assertTrue(response["ok"])
                self.assertFalse(response["cancelled"])
                self.assertEqual(result["state"], "finished" if code == 0 else "failed")
                self.assertEqual(result["exit_code"], code)
                self.assertTrue(result["process_exit_confirmed"])
                self.assertIs(result["may_be_running"], False)
                control.terminate.assert_called_once()
                self.assert_reserved_id_does_not_spawn()

    def test_unconfirmed_cancel_preserves_running_uncertainty(self):
        response, result, control, _ = self.cancel_model(confirmed=False)
        self.assertFalse(response["ok"])
        self.assertEqual(result["state"], "possibly_running")
        self.assertFalse(result["process_exit_confirmed"])
        self.assertIs(result["may_be_running"], True)
        control.terminate.assert_called_once()
        self.assert_reserved_id_does_not_spawn()

    def test_queued_cancel_clears_stale_flag_without_process_controller(self):
        response, result, _, factory = self.cancel_model(queued=True)
        self.assertTrue(response["ok"])
        self.assertEqual(result["state"], "cancelled")
        self.assertFalse(result["spawn_attempted"])
        self.assertTrue(result["process_exit_confirmed"])
        self.assertIs(result["may_be_running"], False)
        factory.assert_not_called()
        self.assert_reserved_id_does_not_spawn()

    def test_queued_reconcile_clears_stale_flag_without_inspection(self):
        self._stale_running_flag()
        node = next(node for node in MODULE.body if isinstance(node, ast.FunctionDef) and node.name == "reconcile_jobs")
        inspect_process = mock.Mock()
        self.namespace["inspect_job_process"] = inspect_process
        exec(compile(ast.Module(body=[node], type_ignores=[]), "exact-reconcile-fixture", "exec"), self.namespace)
        self.namespace["reconcile_jobs"]()
        result = self.journal.read_status(self.job_id)
        self.assertEqual(result["state"], "interrupted")
        self.assertFalse(result["spawn_attempted"])
        self.assertTrue(result["process_exit_confirmed"])
        self.assertIs(result["may_be_running"], False)
        inspect_process.assert_not_called()
        self.assert_reserved_id_does_not_spawn()

    def assert_reserved_id_does_not_spawn(self):
        thread = mock.Mock()
        with mock.patch.dict(self.namespace, {"threading": SimpleNamespace(Thread=thread)}):
            response = self.namespace["job_start"](None, {"job_id": self.job_id,
                "command": "fixture no-op", "cwd": str(self.outside), "shell": "powershell"})
        self.assertTrue(response["ok"], response)
        self.assertTrue(response["idempotent"], response)
        thread.assert_not_called()

    def test_durable_original_and_ready_keeper_identities_precede_resume(self):
        events = []

        def keeper_ready(control):
            record = self.journal.read_status(self.job_id)
            self.assertEqual(record["process_identity"], control.identity)
            self.assertEqual(record["state"], "running")
            self.assertNotIn("keeper_identity", record)
            control.keeper_started = True
            events.append("keeper-ready")

        def command_resume(control):
            record = self.journal.read_status(self.job_id)
            self.assertTrue(control.keeper_started)
            self.assertEqual(record["keeper_identity"], control.keeper_identity)
            self.assertEqual(record["keeper_protocol"], self.namespace["JOB_KEEPER_PROTOCOL"])
            self.assertEqual(record["process_identity"], control.identity)
            events.append("command-resume")

        with mock.patch.object(self.model, "start_keeper", keeper_ready), \
                mock.patch.object(self.model, "resume", command_resume):
            self.run_worker()
        self.assertEqual(events, ["keeper-ready", "command-resume"])
        self.assertEqual(self.journal.read_status(self.job_id)["state"], "finished")

    def test_keeper_bootstrap_failure_never_resumes_or_replays_command(self):
        with mock.patch.object(self.model, "start_keeper", side_effect=OSError("keeper READY unavailable")), \
                mock.patch.object(self.model, "resume") as resume, \
                mock.patch.object(self.model, "terminate", return_value=True) as terminate:
            self.run_worker()
        resume.assert_not_called()
        terminate.assert_called_once()
        record = self.journal.read_status(self.job_id)
        self.assertEqual(record["state"], "error")
        self.assertTrue(record["spawn_attempted"])
        self.assertTrue(record["process_exit_confirmed"])
        self.assertEqual(record["process_identity"], self.controller_calls[0].identity)
        self.assertIn("READY unavailable", record["error"])
        self.assert_reserved_id_does_not_spawn()

    def test_ready_receipt_failure_never_resumes_command(self):
        write = self.namespace["write_status"]

        def reject_keeper_receipt(job_id, record):
            if record["state"] == "running" and "keeper_identity" in record:
                raise OSError("keeper READY persistence failed")
            return write(job_id, record)

        with mock.patch.dict(self.namespace, {"write_status": reject_keeper_receipt}), \
                mock.patch.object(self.model, "resume") as resume:
            self.run_worker()
        resume.assert_not_called()
        self.assertTrue(self.controller_calls[0].keeper_started)
        record = self.journal.read_status(self.job_id)
        self.assertEqual(record["state"], "error")
        self.assertTrue(record["process_exit_confirmed"])
        self.assertIn("READY persistence failed", record["error"])
        self.assert_reserved_id_does_not_spawn()

    def test_lost_ready_and_unconfirmed_cleanup_remain_unknown_without_replay(self):
        with mock.patch.object(self.model, "start_keeper", side_effect=OSError("keeper READY lost")), \
                mock.patch.object(self.model, "resume") as resume, \
                mock.patch.object(self.model, "terminate", return_value=False):
            self.run_worker()
        resume.assert_not_called()
        record = self.journal.read_status(self.job_id)
        self.assertEqual(record["state"], "possibly_running")
        self.assertFalse(record["process_exit_confirmed"])
        self.assertTrue(record["spawn_attempted"])
        self.assertEqual(record["process_identity"], self.controller_calls[0].identity)
        self.assert_reserved_id_does_not_spawn()

    def test_keeper_completion_error_preserves_actual_exit_without_command_failure(self):
        with mock.patch.object(self.model, "wait", side_effect=OSError("keeper completion acknowledgement lost")):
            self.run_worker()
        record = self.journal.read_status(self.job_id)
        self.assertEqual(record["state"], "error")
        self.assertEqual(record["exit_code"], 0)
        self.assertTrue(record["process_exit_confirmed"])
        self.assertTrue(self.namespace["job_terminal_verified"](record))
        self.assertIn("acknowledgement lost", record["error"])
        self.assert_reserved_id_does_not_spawn()

    def test_transient_start_read_error_becomes_explicit_error_without_spawn(self):
        actual = self.namespace["read_status"]
        responses = iter([{"job_id": self.job_id, "state": "journal_error", "journal_error": True,
                           "error": "synthetic sharing violation"}])

        def first_unreadable(job_id):
            return next(responses, None) or actual(job_id)

        with mock.patch.dict(self.namespace, {"read_status": first_unreadable}):
            self.run_worker()
        result = actual(self.job_id)
        self.assertEqual(result["state"], "error")
        self.assertIn("synthetic sharing violation", result["error"])
        self.assertFalse(result["spawn_attempted"])
        self.assertTrue(result["process_exit_confirmed"])
        self.assertEqual(self.controller_calls, [])

    def test_persistent_unreadable_receipt_blocks_id_without_overwriting_evidence(self):
        before = self.status.read_bytes()
        bad = {"job_id": self.job_id, "state": "journal_error", "journal_error": True, "error": "synthetic denial"}
        with mock.patch.dict(self.namespace, {"_read_status_unlocked": lambda job_id: dict(bad)}):
            self.run_worker()
        result = self.journal.read_status(self.job_id)
        self.assertTrue(result["journal_error"])
        self.assertFalse(result["may_be_running"])
        self.assertFalse(result["spawn_attempted"])
        self.assertEqual(self.status.read_bytes(), before)
        self.assertEqual(self.controller_calls, [])
        self.assert_identity_blocked()

    def test_failed_error_receipt_uses_fail_closed_overlay_and_keeps_original(self):
        before = self.status.read_bytes()
        actual = self.namespace["read_status"]
        first = True

        def one_failure(job_id):
            nonlocal first
            if first:
                first = False
                return {"state": "journal_error", "journal_error": True, "error": "read failed"}
            return actual(job_id)

        with mock.patch.dict(self.namespace, {"read_status": one_failure,
                "write_status": mock.Mock(side_effect=OSError("synthetic durable write failure"))}):
            self.run_worker()
        self.assertTrue(actual(self.job_id)["journal_error"])
        self.assertIn("persistence failed", actual(self.job_id)["error"])
        self.assertEqual(self.status.read_bytes(), before)
        self.assertEqual(self.controller_calls, [])
        self.assert_identity_blocked()

    def test_missing_reserved_receipt_does_not_create_a_new_intent(self):
        before = self.status.read_bytes()
        with mock.patch.dict(self.namespace, {"_read_status_unlocked": lambda job_id: {}}):
            self.run_worker()
        self.assertTrue(self.journal.read_status(self.job_id)["journal_error"])
        self.assertEqual(self.status.read_bytes(), before)
        self.assertEqual(self.controller_calls, [])
        self.assert_identity_blocked()

    def test_unreadable_final_receipt_cannot_hide_a_completed_worker(self):
        actual = self.namespace["read_status"]
        reads = 0

        def unreadable_result(job_id):
            nonlocal reads
            reads += 1
            if reads == 2:
                return {"state": "journal_error", "journal_error": True, "error": "synthetic final read failure"}
            return actual(job_id)

        with mock.patch.dict(self.namespace, {"read_status": unreadable_result}):
            self.run_worker()
        result = actual(self.job_id)
        self.assertTrue(result["journal_error"])
        self.assertTrue(result["spawn_attempted"])
        self.assertTrue(result["process_exit_confirmed"])
        self.assertFalse(result["may_be_running"])
        import json
        self.assertEqual(json.loads(self.status.read_bytes())["state"], "running")
        self.assert_identity_blocked()

    def test_transient_final_write_failure_preserves_zero_exit_as_controller_error(self):
        write = self.namespace["write_status"]
        failed_once = False

        def first_final_write_fails(job_id, result):
            nonlocal failed_once
            if result["state"] == "finished" and not failed_once:
                failed_once = True
                raise OSError("synthetic final result write failure")
            return write(job_id, result)

        with mock.patch.dict(self.namespace, {"write_status": first_final_write_fails}):
            self.run_worker()
        result = self.journal.read_status(self.job_id)
        self.assertTrue(failed_once)
        self.assertEqual(result["state"], "error")
        self.assertEqual(result["exit_code"], 0)
        self.assertIn("synthetic final result write failure", result["error"])
        self.assertTrue(result["process_exit_confirmed"])
        self.assertTrue(result["spawn_attempted"])
        self.assertTrue(self.namespace["job_terminal_verified"](result))
        self.assertEqual(len(self.controller_calls), 1)
        self.assertTrue(self.controller_calls[0].closed)

    def test_failed_postspawn_persistence_keeps_result_unknown_and_blocks_id(self):
        write = self.namespace["write_status"]

        def no_uncertain_result(job_id, result):
            if result["state"] == "possibly_running":
                raise OSError("synthetic result write failure")
            return write(job_id, result)

        with mock.patch.object(self.model, "resume", side_effect=OSError("synthetic resume uncertainty")), \
                mock.patch.object(self.model, "terminate", return_value=False), \
                mock.patch.dict(self.namespace, {"write_status": no_uncertain_result}):
            self.run_worker()
        result = self.journal.read_status(self.job_id)
        self.assertTrue(result["journal_error"])
        self.assertTrue(result["may_be_running"])
        self.assertTrue(result["spawn_attempted"])
        self.assertFalse(result["process_exit_confirmed"])
        import json
        self.assertEqual(json.loads(self.status.read_bytes())["state"], "running")
        self.assert_identity_blocked()


class InventoryIdentityTests(unittest.TestCase):
    """A lost own directory must not hide a known unknown or free a live ID."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="blazar-inventory-tests-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve() / "base"
        self.base.mkdir()
        self.namespace = journal_for(self.base)
        nodes = [node for node in MODULE.body if isinstance(node, ast.FunctionDef)
                 and node.name in {"remember_job_result_failure", "job_terminal_verified"}]
        handler = next(node for node in MODULE.body if isinstance(node, ast.ClassDef) and node.name == "Handler")
        nodes.extend(node for node in handler.body if isinstance(node, ast.FunctionDef)
                     and node.name in {"jobs", "job_start"})
        self.namespace.update({"uuid": uuid, "threading": threading, "now": lambda: "fixture-time",
                               "is_allowed": lambda value: (True, ""), "run_job": lambda *args: None})
        exec(compile(ast.Module(body=nodes, type_ignores=[]), "exact-inventory-fixture", "exec"), self.namespace)
        self.job_id = "inventory_Job-01"
        self.namespace["write_status"](self.job_id, {
            "job_id": self.job_id, "state": "running", "command": "fixture no-op",
            "cwd": None, "shell": "powershell", "spawn_attempted": True})

    def lose_directory(self):
        shutil.rmtree(self.base / "jobs" / self.job_id)

    def inventory(self, active_only=True):
        return self.namespace["jobs"](None, active_only=active_only)

    def test_failure_overlay_survives_directory_loss_in_active_inventory(self):
        self.namespace["remember_job_result_failure"](self.job_id, "synthetic persistence failure",
                                                       spawned=True, confirmed=False)
        before = dict(self.namespace["_job_result_failures"])
        self.lose_directory()
        result = self.inventory()
        self.assertTrue(result["ok"])
        self.assertTrue(result["complete"])
        self.assertEqual([entry["job_id"] for entry in result["jobs"]], [self.job_id])
        self.assertEqual(result["jobs"][0]["state"], "journal_error")
        self.assertTrue(result["jobs"][0]["may_be_running"])
        self.assertEqual(self.namespace["_job_result_failures"], before)

    def test_retained_controller_without_directory_is_visible_unknown(self):
        control = object()
        self.namespace["_job_controls"][self.job_id] = control
        self.lose_directory()
        direct = self.namespace["read_status"](self.job_id)
        self.assertEqual(direct.get("state"), "journal_error")
        self.assertTrue(direct["may_be_running"])
        self.assertFalse(direct["process_exit_confirmed"])
        result = self.inventory()
        self.assertEqual([entry["job_id"] for entry in result["jobs"]], [self.job_id])
        self.assertEqual(result["jobs"][0]["state"], "journal_error")
        self.assertIs(self.namespace["_job_controls"][self.job_id], control)

    def test_lost_directory_with_retained_controller_cannot_respawn_same_id(self):
        self.namespace["_job_controls"][self.job_id] = object()
        self.lose_directory()
        thread = mock.Mock()
        with mock.patch.dict(self.namespace, {"threading": SimpleNamespace(Thread=thread)}):
            response = self.namespace["job_start"](None, {
                "job_id": self.job_id, "command": "fixture no-op", "cwd": None, "shell": "powershell"})
        self.assertFalse(response["ok"], response)
        self.assertEqual(response["state"], "journal_error")
        thread.assert_not_called()
        self.assertFalse((self.base / "jobs" / self.job_id).exists())

    def test_truncation_and_active_scan_use_union_of_disk_and_memory_ids(self):
        self.lose_directory()
        for index in range(101):
            self.namespace["remember_job_result_failure"](f"lost_{index:03d}", "synthetic lost receipt",
                                                           spawned=True, confirmed=False)
        limited = self.inventory(active_only=False)
        self.assertEqual(len(limited["jobs"]), 100)
        self.assertFalse(limited["complete"])
        active = self.inventory(active_only=True)
        self.assertEqual(len(active["jobs"]), 101)
        self.assertTrue(active["complete"])

    def test_union_deduplicates_ids_and_filters_only_verified_terminal_jobs(self):
        self.namespace["remember_job_result_failure"](self.job_id, "synthetic lost result", spawned=True, confirmed=False)
        self.namespace["_job_controls"][self.job_id] = object()
        self.namespace["write_status"]("finished_Job02", {"job_id": "finished_Job02", "state": "finished", "exit_code": 0})
        active = self.inventory()
        self.assertEqual([entry["job_id"] for entry in active["jobs"]], [self.job_id])
        complete = self.inventory(active_only=False)
        self.assertEqual({entry["job_id"] for entry in complete["jobs"]}, {self.job_id, "finished_Job02"})
        self.assertEqual(len(complete["jobs"]), 2)

    def test_directory_loss_during_scan_is_explicit_unknown(self):
        original = self.namespace["read_status"]
        def lost_after_listing(job_id):
            self.lose_directory()
            return original(job_id)
        with mock.patch.dict(self.namespace, {"read_status": lost_after_listing}):
            result = self.inventory()
        self.assertEqual(result["jobs"][0]["job_id"], self.job_id)
        self.assertEqual(result["jobs"][0]["state"], "journal_error")
        self.assertTrue(result["jobs"][0]["may_be_running"])

    def test_inaccessible_inventory_is_incomplete_and_preserves_failure_overlay(self):
        self.namespace["remember_job_result_failure"](self.job_id, "synthetic persistence failure",
                                                       spawned=True, confirmed=False)
        before = dict(self.namespace["_job_result_failures"])
        with mock.patch.object(Path, "iterdir", side_effect=PermissionError("synthetic denial")):
            result = self.inventory()
        self.assertFalse(result["ok"])
        self.assertFalse(result["complete"])
        self.assertEqual(self.namespace["_job_result_failures"], before)


if __name__ == "__main__":
    unittest.main()
