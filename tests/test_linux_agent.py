"""Real disposable Linux Agent HTTP, filesystem, Git, job and PTY acceptance.

No production endpoint, token, AM02 host, service, root escalation or real
project is used. Tests do not claim Windows or device acceptance.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import socket
import shutil
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
if sys.platform.startswith("linux"):
    import fcntl
    import pty
    import struct
    import termios
    from agents.linux.agent import LinuxAgent, Server
    from agents.linux.storage import process_identity, process_alive, signal_exact
    from agents.linux import paths as path_module
    from agents.linux import git_ops
from bridge.server.agent_channel import AgentChannelClient, ChannelError


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux native fixtures")
class LinuxTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-linux-fixture-")
        self.root = Path(self.temp.name)
        self.work, self.runtime = self.root / "work", self.root / "runtime"
        self.work.mkdir(); self.runtime.mkdir(mode=0o700)
        self.secret = "disposable-test-key-" + "a" * 48
        for name, data in (("agent_config.json", json.dumps({"allowed_roots": [str(self.work)], "port": 7100})), ("token.txt", self.secret)):
            (self.runtime / name).write_text(data)
            (self.runtime / name).chmod(0o600)
        self.start_server()

    def start_server(self):
        self.app = LinuxAgent(self.runtime)
        self.server = Server(self.app, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = "http://127.0.0.1:" + str(self.server.server_port)
        self.client = AgentChannelClient(self.secret)

    def stop_server(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(timeout=2)
        self.app.close()

    def tearDown(self):
        self.stop_server()
        self.temp.cleanup()

    def call(self, path, body=None):
        return self.client.request_json(self.url + path, data=None if body is None else json.dumps(body).encode(), method="GET" if body is None else "POST", timeout=8)

    def wait_job(self, jid):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            value = self.call("/job/" + jid)["job"]
            if value["state"] not in {"queued", "starting", "running", "cancel_requested"}:
                return value
            time.sleep(0.05)
        self.fail("disposable worker did not finish")

    def test_signed_health_and_unsigned_rejected(self):
        health = self.call("/health")
        self.assertEqual(health["agent"], "blazar-linux-agent")
        self.assertEqual(health["channel"]["protocol"], "hmac-v1")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with self.assertRaises(urllib.error.HTTPError) as error:
            opener.open(self.url + "/health")
        self.assertEqual(error.exception.code, 401)

    def test_actual_signed_mutation_replay_rejected(self):
        health = self.call("/health")
        raw = json.dumps({"path": str(self.work / "once.txt"), "content": "once"}).encode()
        _, headers = self.client.prepare("POST", "/fs/write", raw, epoch=health["channel"]["epoch"])
        request = urllib.request.Request(self.url + "/fs/write", data=raw, headers=headers, method="POST")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request) as response:
            self.assertTrue(json.load(response)["ok"])
        with self.assertRaises(urllib.error.HTTPError) as error:
            opener.open(request)
        self.assertEqual(error.exception.code, 401)
        self.assertEqual((self.work / "once.txt").read_text(), "once")

    def test_old_signed_operation_after_real_restart_does_not_execute(self):
        old_epoch = self.call("/health")["channel"]["epoch"]
        raw = json.dumps({"path": str(self.work / "old-epoch.txt"), "content": "never"}).encode()
        _, headers = self.client.prepare("POST", "/fs/write", raw, epoch=old_epoch)
        self.stop_server(); self.start_server()
        request = urllib.request.Request(self.url + "/fs/write", data=raw, headers=headers, method="POST")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with self.assertRaises(urllib.error.HTTPError) as error:
            opener.open(request)
        self.assertEqual(error.exception.code, 401)
        self.assertFalse((self.work / "old-epoch.txt").exists())

    def test_files_unicode_patch_move_no_clobber_delete(self):
        path = str(self.work / "file.txt")
        self.assertTrue(self.call("/fs/write", {"path": path, "content": "строка\n"})["ok"])
        self.assertTrue(self.call("/fs/patch", {"path": path, "old": "строка", "new": "новая"})["ok"])
        target = self.work / "moved.txt"
        self.assertTrue(self.call("/fs/move", {"src": path, "dst": str(target)})["ok"])
        self.assertEqual(target.read_text(), "новая\n")
        (self.work / "other.txt").write_text("foreign")
        self.assertFalse(self.call("/fs/move", {"src": str(target), "dst": str(self.work / "other.txt")})["ok"])
        self.assertEqual((self.work / "other.txt").read_text(), "foreign")
        self.assertTrue(self.call("/fs/delete", {"path": str(target)})["ok"])

    def test_no_secret_symlink_hardlink_or_outside_access(self):
        outside = self.root / "outside.txt"; outside.write_text("outside")
        (self.work / "link").symlink_to(outside)
        os.link(outside, self.work / "hardlink")
        (self.work / ".env").write_text("dummy=private")
        for path in (outside, self.work / "link", self.work / "hardlink", self.work / ".env"):
            with self.subTest(path=path.name):
                result = self.call("/fs/write", {"path": str(path), "content": "must not write"})
                self.assertFalse(result["ok"])
        self.assertEqual(outside.read_text(), "outside")
        self.assertEqual((self.work / ".env").read_text(), "dummy=private")

    def test_root_identity_retarget_denied(self):
        saved = self.root / "saved"
        self.work.rename(saved); self.work.mkdir()
        self.assertFalse(self.call("/fs/write", {"path": str(self.work / "no.txt"), "content": "no"})["ok"])
        self.assertFalse((self.work / "no.txt").exists())

    def test_real_exec_stdout_stderr_exit(self):
        result = self.call("/exec", {"command": "printf 'real-output'; printf 'real-error' >&2; exit 7", "cwd": str(self.work), "timeout_s": 3, "job_id": "real_exec"})
        self.assertTrue(result["result_verified"], result)
        self.assertEqual(result["exit_code"], 7)
        self.assertEqual(result["stdout"], "real-output")
        self.assertEqual(result["stderr"], "real-error")

    def test_job_survives_agent_restart_exactly_once(self):
        body = {"command": "sleep 0.6; printf x >> effect.txt", "cwd": str(self.work), "job_id": "restart_once", "timeout_s": 4}
        self.assertTrue(self.call("/job/start", body)["ok"])
        old_epoch = self.call("/health")["channel"]["epoch"]
        self.stop_server(); self.start_server()
        self.assertNotEqual(self.call("/health")["channel"]["epoch"], old_epoch)
        result = self.wait_job("restart_once")
        self.assertTrue(result["result_verified"], result)
        again = self.call("/job/start", body)
        self.assertTrue(again["idempotent"], again)
        self.assertEqual((self.work / "effect.txt").read_text(), "x")
        changed = self.call("/job/start", {**body, "command": "printf BAD >> effect.txt"})
        self.assertFalse(changed["ok"])
        self.assertEqual((self.work / "effect.txt").read_text(), "x")

    def test_lost_post_response_can_recover_job_without_reexecution(self):
        body = {"command": "printf x >> lost.txt", "cwd": str(self.work), "job_id": "lost_response", "timeout_s": 3}
        raw = json.dumps(body).encode()
        epoch = self.call("/health")["channel"]["epoch"]
        _, headers = self.client.prepare("POST", "/job/start", raw, epoch=epoch)
        headers.update({"Host": "127.0.0.1", "Content-Length": str(len(raw))})
        wire = "POST /job/start HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
        sock = socket.create_connection(("127.0.0.1", self.server.server_port), timeout=3)
        sock.sendall(wire.encode() + raw); sock.close()
        deadline = time.monotonic() + 3
        while not (self.runtime / "jobs/lost_response/status.json").exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        result = self.wait_job("lost_response")
        self.assertTrue(result["result_verified"], result)
        self.assertTrue(self.call("/job/start", body)["idempotent"])
        self.assertEqual((self.work / "lost.txt").read_text(), "x")

    def test_dead_worker_stays_unknown_and_job_id_cannot_replay(self):
        body = {"command": "printf x >> unknown.txt; sleep 0.5", "cwd": str(self.work), "job_id": "worker_lost", "timeout_s": 3}
        self.call("/job/start", body)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            value = self.call("/job/worker_lost")["job"]
            if value["state"] == "running" and (self.work / "unknown.txt").exists():
                break
            time.sleep(0.01)
        self.assertEqual(value["state"], "running")
        signal_exact(value["worker"], signal.SIGKILL)
        value = self.wait_job("worker_lost")
        self.assertEqual(value["state"], "unknown")
        self.assertFalse(value["retry_safe"])
        self.stop_server(); self.start_server()
        repeated = self.call("/job/start", body)
        self.assertTrue(repeated["idempotent"])
        self.assertEqual(repeated["state"], "unknown")
        self.assertFalse(self.call("/job/worker_lost/cancel", {})["ok"])
        self.assertEqual((self.work / "unknown.txt").read_text(), "x")

    def test_timeout_and_durable_cancel(self):
        self.call("/job/start", {"command": "sleep 30", "cwd": str(self.work), "job_id": "cancel_me", "timeout_s": 40})
        self.assertTrue(self.call("/job/cancel_me/cancel", {})["ok"])
        self.assertEqual(self.wait_job("cancel_me")["state"], "cancelled")
        result = self.call("/exec", {"command": "sleep 30", "cwd": str(self.work), "job_id": "timeout_me", "timeout_s": 1})
        self.assertEqual(result["state"], "timed_out", result)
        self.assertTrue(result["result_verified"])

    def test_training_runs_real_authorized_python_with_explicit_timeout(self):
        script = self.work / "training_fixture.py"
        script.write_text("from pathlib import Path\nimport sys\nPath('training.txt').write_text(sys.argv[1])\n")
        body = {"script": str(script), "cwd": str(self.work), "args": "fixture-value", "job_id": "training-fixture", "timeout_s": 4}
        result = self.call("/training/start", body)
        self.assertTrue(result["ok"], result)
        self.assertTrue(self.wait_job(result["job_id"])["result_verified"])
        self.assertEqual((self.work / "training.txt").read_text(), "fixture-value")
        bad = self.call("/training/start", {**body, "job_id": "invalid-timeout", "timeout_s": 0})
        self.assertFalse(bad["ok"])
        self.assertFalse((self.runtime / "jobs/invalid-timeout").exists())

    def test_real_pty_input_cursor_and_reused_key(self):
        body = {"shell": "bash", "cwd": str(self.work), "client_key": "fixture-pty"}
        opened = self.call("/session/start", body)
        self.assertTrue(opened["ok"], opened)
        sid = opened["session_id"]
        self.assertTrue(self.call("/session/start", body)["reused"])
        self.assertTrue(self.call("/session/input", {"session_id": sid, "text": "printf PTY_ACCEPTED", "enter": True})["ok"])
        deadline = time.monotonic() + 3; output = ""; offset = 0
        while "PTY_ACCEPTED" not in output and time.monotonic() < deadline:
            result = self.call(f"/session/output?session_id={sid}&offset={offset}")
            output += result["data"]; offset = result["next_offset"]; time.sleep(0.03)
        self.assertIn("PTY_ACCEPTED", output)
        self.assertTrue(self.call("/session/stop", {"session_id": sid})["ok"])
        self.assertFalse(self.call("/session/start", body)["ok"])

    def test_pty_backpressure_is_bounded_and_partial_input_not_retried(self):
        opened = self.call("/session/start", {"command": "stty -icanon -echo; printf READY; sleep 30", "cwd": str(self.work), "client_key": "blocked-input"})
        self.assertTrue(opened["ok"], opened)
        sid = opened["session_id"]
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            output = self.call(f"/session/output?session_id={sid}")
            if "READY" in output["data"]: break
            time.sleep(0.01)
        self.assertIn("READY", output["data"])
        started = time.monotonic()
        for _ in range(3):
            result = self.call("/session/input", {"session_id": sid, "text": "x" * 16000, "enter": False})
            if result["ok"] is False:
                break
        self.assertFalse(result["ok"], result)
        self.assertFalse(result["retry_safe"])
        self.assertLess(time.monotonic() - started, 6)
        repeated = self.call("/session/input", {"session_id": sid, "text": "must-not-repeat", "enter": False})
        self.assertFalse(repeated["ok"])
        self.assertEqual(repeated["bytes"], 0)
        self.assertTrue(repeated["outcome_unknown"])
        self.assertTrue(self.call("/session/stop", {"session_id": sid})["ok"])

    def test_distinct_terminal_keys_keep_separate_real_processes(self):
        body = {"shell": "bash", "cwd": str(self.work)}
        first = self.call("/session/start", {**body, "client_key": "parallel-A"})
        second = self.call("/session/start", {**body, "client_key": "parallel-B"})
        self.assertTrue(first["ok"] and second["ok"])
        self.assertNotEqual(first["session_id"], second["session_id"])
        self.assertNotEqual(first["pid"], second["pid"])
        reused = self.call("/session/start", {**body, "client_key": "parallel-A"})
        self.assertTrue(reused["reused"])
        self.assertEqual(reused["session_id"], first["session_id"])

    def test_failed_terminal_input_final_receipt_locks_more_input_after_one_effect(self):
        opened = self.call("/session/start", {"shell": "bash", "cwd": str(self.work), "client_key": "uncertain-input"})
        self.assertTrue(opened["ok"], opened)
        sid = opened["session_id"]
        journal = self.app.sessions.journal
        original = journal.write_json
        failed = False

        def fail_final(name, value, **kwargs):
            nonlocal failed
            if name == sid + ".json" and value.get("last_input", {}).get("state") == "sent" and not failed:
                failed = True
                raise OSError("synthetic final input receipt failure")
            return original(name, value, **kwargs)

        request = {"session_id": sid, "text": "printf x >> input-effect.txt", "enter": True}
        with patch.object(journal, "write_json", side_effect=fail_final):
            first = self.call("/session/input", request)
        self.assertTrue(failed)
        self.assertFalse(first["ok"])
        self.assertTrue(first["outcome_unknown"])
        counter = self.work / "input-effect.txt"
        deadline = time.monotonic() + 3
        while not counter.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(counter.read_text(), "x")
        repeated = self.call("/session/input", request)
        different = self.call("/session/input", {**request, "text": "printf y >> input-effect.txt"})
        self.assertFalse(repeated["ok"] or different["ok"])
        self.assertEqual(repeated["bytes"], 0)
        self.assertEqual(counter.read_text(), "x")
        self.assertEqual(journal.json(sid + ".json")["last_input"]["state"], "unknown")

    def test_terminal_input_intent_write_failure_sends_no_bytes(self):
        opened = self.call("/session/start", {"shell": "bash", "cwd": str(self.work), "client_key": "intent-failure"})
        self.assertTrue(opened["ok"], opened)
        journal = self.app.sessions.journal
        original = journal.write_json

        def fail_prepared(name, value, **kwargs):
            if value.get("last_input", {}).get("state") == "prepared":
                raise OSError("synthetic input intent failure")
            return original(name, value, **kwargs)

        request = {"session_id": opened["session_id"], "text": "printf must-not-run > rejected-input.txt", "enter": True}
        with patch.object(journal, "write_json", side_effect=fail_prepared):
            first = self.call("/session/input", request)
        self.assertFalse(first["ok"])
        self.assertEqual(first["execution_state"], "not_submitted")
        self.assertEqual(first["bytes"], 0)
        self.assertFalse(self.call("/session/input", request)["ok"])
        self.assertFalse((self.work / "rejected-input.txt").exists())

    def test_pty_resize_ended_session_cannot_touch_reused_descriptor(self):
        result = self.app.sessions.start({"command": "true", "cwd": str(self.work), "client_key": "closed-pty"})
        self.assertTrue(result["ok"], result)
        session = self.app.sessions.get(result["session_id"])
        previous_fd = session.fd
        session.reader.join(timeout=3)
        self.assertTrue(session.closed)
        master, slave = pty.openpty()
        opened = {master, slave}
        try:
            if previous_fd not in opened:
                # Force reuse only after proving the old number is unallocated;
                # never overwrite a fixture's unrelated live descriptor.
                with self.assertRaises(OSError):
                    os.fstat(previous_fd)
                os.dup2(master, previous_fd)
                opened.add(previous_fd)
            before = fcntl.ioctl(previous_fd, termios.TIOCGWINSZ, bytes(8))
            with self.assertRaisesRegex(ValueError, "closed or inactive"):
                session.resize(123, 47)
            self.assertEqual(fcntl.ioctl(previous_fd, termios.TIOCGWINSZ, bytes(8)), before)
        finally:
            for fd in opened:
                os.close(fd)

    def test_pty_resize_and_close_share_descriptor_lifetime_lock(self):
        result = self.app.sessions.start({"command": "sleep 30", "cwd": str(self.work), "client_key": "resize-close-race"})
        self.assertTrue(result["ok"], result)
        session = self.app.sessions.get(result["session_id"])
        ioctl_entered, allow_ioctl, close_attempted = threading.Event(), threading.Event(), threading.Event()
        real_ioctl, real_close = fcntl.ioctl, session._close_fd
        errors = []
        def ioctl(fd, request, value, *args):
            if fd == session.fd and request == termios.TIOCSWINSZ:
                ioctl_entered.set()
                if not allow_ioctl.wait(5):
                    raise AssertionError("resize test barrier expired")
            return real_ioctl(fd, request, value, *args)
        def close():
            close_attempted.set()
            return real_close()
        def resize():
            try:
                session.resize(123, 47)
            except BaseException as error:
                errors.append(error)
        resize_thread = threading.Thread(target=resize)
        stop_thread = threading.Thread(target=session.stop)
        with patch.object(fcntl, "ioctl", side_effect=ioctl), patch.object(session, "_close_fd", side_effect=close):
            try:
                resize_thread.start()
                self.assertTrue(ioctl_entered.wait(2), "resize did not reach ioctl")
                stop_thread.start()
                self.assertTrue(close_attempted.wait(2), "closed session did not reach descriptor cleanup")
                self.assertFalse(session.closed, "close raced past an in-flight resize")
                os.fstat(session.fd)  # Descriptor remains allocated until ioctl returns.
            finally:
                allow_ioctl.set()
                resize_thread.join(timeout=5)
                if stop_thread.ident is not None:
                    stop_thread.join(timeout=5)
        self.assertFalse(resize_thread.is_alive())
        self.assertFalse(stop_thread.is_alive())
        self.assertEqual(errors, [])
        self.assertTrue(session.closed)

    def test_dev_preview_apply_conflict_and_rollback(self):
        path = self.work / "source.py"; path.write_text("old\n")
        old_hash = hashlib.sha256(b"old\n").hexdigest()
        body = {"path": str(path), "content": "new\n", "expected_sha256": old_hash}
        self.assertIn("+new", self.call("/dev/preview", body)["diff"])
        self.assertEqual(path.read_text(), "old\n")
        result = self.call("/dev/apply", body)
        self.assertTrue(result["ok"], result)
        self.assertFalse(self.call("/dev/apply", body)["ok"])
        rollback = self.call("/dev/rollback", {"transaction_id": result["transaction_id"], "expected_sha256": result["sha256"]})
        self.assertTrue(rollback["ok"], rollback)
        self.assertEqual(path.read_text(), "old\n")

    def test_guarded_edit_retires_and_revalidates_concurrent_replacement(self):
        path = self.work / "race.txt"; path.write_text("old")
        real_rename = path_module.rename_noreplace
        changed = False
        def rename(source_fd, source, target_fd, target):
            nonlocal changed
            if source == path.name and not changed:
                changed = True
                competitor = self.work / "competitor.txt"; competitor.write_text("concurrent")
                os.replace(competitor, path)
            return real_rename(source_fd, source, target_fd, target)
        with patch.object(path_module, "rename_noreplace", side_effect=rename):
            result = self.call("/dev/apply", {"path": str(path), "content": "new", "expected_sha256": hashlib.sha256(b"old").hexdigest()})
        self.assertFalse(result["ok"], result)
        self.assertEqual(path.read_text(), "concurrent")

    def test_guarded_edit_never_clobbers_new_entry_during_publication(self):
        path = self.work / "race.txt"; path.write_text("old")
        real_rename = path_module.rename_noreplace
        changed = False
        def rename(source_fd, source, target_fd, target):
            nonlocal changed
            if source.startswith(".blazar-guarded-") and not changed:
                changed = True
                path.write_text("concurrent")
            return real_rename(source_fd, source, target_fd, target)
        with patch.object(path_module, "rename_noreplace", side_effect=rename):
            result = self.call("/fs/patch", {"path": str(path), "old": "old", "new": "new", "expected_sha256": hashlib.sha256(b"old").hexdigest()})
        self.assertFalse(result["ok"], result)
        self.assertEqual(path.read_text(), "concurrent")
        self.assertEqual(Path(result["recovery_path"]).read_text(), "old")

    def test_delete_and_move_preserve_replaced_entry(self):
        for action in ("delete", "move"):
            path = self.work / (action + ".txt"); path.write_text("old")
            target = self.work / (action + "-destination.txt")
            real_rename = path_module.rename_noreplace
            changed = False
            def rename(source_fd, source, target_fd, destination):
                nonlocal changed
                if source == path.name and not changed:
                    changed = True
                    competitor = self.work / "competitor.txt"; competitor.write_text("concurrent")
                    os.replace(competitor, path)
                return real_rename(source_fd, source, target_fd, destination)
            with self.subTest(action=action), patch.object(path_module, "rename_noreplace", side_effect=rename):
                body = {"path": str(path)} if action == "delete" else {"src": str(path), "dst": str(target)}
                result = self.call("/fs/" + action, body)
            self.assertFalse(result["ok"], result)
            self.assertEqual(path.read_text(), "concurrent")
            self.assertFalse(target.exists())

    def test_retirement_preserves_late_write_through_old_open_descriptor(self):
        path = self.work / "held.txt"; path.write_text("old")
        real_rename = path_module.rename_noreplace
        with path.open("r+") as old:
            def rename(source_fd, source, target_fd, target):
                if source.startswith(".blazar-guarded-"):
                    old.seek(0); old.write("late-write"); old.flush(); os.fsync(old.fileno())
                return real_rename(source_fd, source, target_fd, target)
            with patch.object(path_module, "rename_noreplace", side_effect=rename):
                result = self.call("/fs/patch", {"path": str(path), "old": "old", "new": "new", "expected_sha256": hashlib.sha256(b"old").hexdigest()})
        self.assertTrue(result["ok"], result)
        self.assertEqual(path.read_text(), "new")
        self.assertEqual(Path(result["recovery_path"]).read_text(), "late-write")

    def test_move_retarget_after_retirement_is_unknown_without_deletion(self):
        source = self.work / "move-original.txt"; source.write_text("ORIGINAL")
        target = self.work / "move-target.txt"
        saved = self.work / "original-retained.txt"
        real_rename = path_module.rename_noreplace
        changed = False

        def rename(source_fd, source_name, target_fd, target_name):
            nonlocal changed
            if source_name.startswith(".blazar-retired-") and target_name == target.name:
                os.rename(source_name, saved.name, src_dir_fd=source_fd, dst_dir_fd=source_fd)
                fd = os.open(source_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=source_fd)
                with os.fdopen(fd, "w") as stream:
                    stream.write("FOREIGN")
                changed = True
            return real_rename(source_fd, source_name, target_fd, target_name)

        with patch.object(path_module, "rename_noreplace", side_effect=rename):
            result = self.call("/fs/move", {"src": str(source), "dst": str(target)})
        self.assertTrue(changed)
        self.assertFalse(result["ok"])
        self.assertTrue(result["outcome_unknown"])
        self.assertFalse(result["retry_safe"])
        self.assertEqual(result["recovery_path"], str(target))
        self.assertEqual(target.read_text(), "FOREIGN")
        self.assertEqual(saved.read_text(), "ORIGINAL")

    def test_guarded_failure_cleanup_cannot_unlink_retargeted_stage(self):
        path = self.work / "guarded-cleanup.txt"; path.write_text("old")
        foreign = self.work / "foreign.txt"; foreign.write_text("FOREIGN_BYTES")
        original_stage = self.work / "original-stage.txt"
        real_rename, real_stat = path_module.rename_noreplace, os.stat
        publication_failed, swapped, stage_path = False, False, None

        def rename(source_fd, source, target_fd, target):
            nonlocal publication_failed, stage_path
            if source.startswith(".blazar-guarded-"):
                stage_path = self.work / source
                path.write_text("concurrent")
                publication_failed = True
            return real_rename(source_fd, source, target_fd, target)

        def stat_at(name, *args, **kwargs):
            nonlocal swapped
            info = real_stat(name, *args, **kwargs)
            if (publication_failed and not swapped and str(name).startswith(".blazar-guarded-")
                    and kwargs.get("dir_fd") is not None):
                # The former cleanup read the old identity, then unlinked this
                # newly installed foreign entry. The fixed code has no such
                # cleanup lookup or unlink boundary to trigger.
                os.rename(stage_path, original_stage)
                os.rename(foreign, stage_path)
                swapped = True
            return info

        with patch.object(path_module, "rename_noreplace", side_effect=rename), patch.object(os, "stat", side_effect=stat_at):
            result = self.call("/fs/patch", {"path": str(path), "old": "old", "new": "new"})
        self.assertTrue(publication_failed)
        self.assertFalse(result["ok"])
        self.assertEqual(path.read_text(), "concurrent")
        self.assertEqual((stage_path if swapped else foreign).read_text(), "FOREIGN_BYTES")
        self.assertEqual(Path(result["recovery_path"]).read_text(), "old")
        self.assertFalse(result["retry_safe"])

    def test_create_has_no_stat_unlink_cleanup_window(self):
        path = self.work / "created.txt"
        foreign = self.work / "foreign.txt"; foreign.write_text("FOREIGN_BYTES")
        original_stage = self.work / "original-stage.txt"
        real_stat = os.stat
        swapped, stage_path = False, None

        def stat_at(name, *args, **kwargs):
            nonlocal swapped, stage_path
            info = real_stat(name, *args, **kwargs)
            if (not swapped and str(name).startswith(".blazar-create-")
                    and kwargs.get("dir_fd") is not None):
                stage_path = self.work / str(name)
                os.rename(stage_path, original_stage)
                os.rename(foreign, stage_path)
                swapped = True
            return info

        with patch.object(os, "stat", side_effect=stat_at):
            result = self.call("/dev/apply", {"path": str(path), "content": "new", "create": True})
        self.assertTrue(result["ok"], result)
        self.assertEqual(path.read_text(), "new")
        self.assertEqual((stage_path if swapped else foreign).read_text(), "FOREIGN_BYTES")

    def test_create_conflict_preserves_stage_and_reports_recovery(self):
        path = self.work / "created-conflict.txt"
        real_fsync = os.fsync
        changed = False

        def fsync(fd):
            nonlocal changed
            real_fsync(fd)
            stage = Path(os.readlink(f"/proc/self/fd/{fd}"))
            if not changed and stage.parent == self.work and stage.name.startswith(".blazar-create-"):
                changed = True
                path.write_text("concurrent")

        with patch.object(os, "fsync", side_effect=fsync):
            result = self.call("/dev/apply", {"path": str(path), "content": "new", "create": True})
        self.assertTrue(changed)
        self.assertFalse(result["ok"])
        self.assertEqual(path.read_text(), "concurrent")
        self.assertEqual(Path(result["recovery_path"]).read_text(), "new")
        self.assertFalse(result["retry_safe"])
        self.assertFalse(result.get("outcome_unknown", False))

    def test_retargeted_publication_is_unknown_and_preserves_all_entries(self):
        for action, prefix in (("create", ".blazar-create-"), ("patch", ".blazar-guarded-"), ("write", ".blazar-write-")):
            path = self.work / (action + "-publication.txt")
            if action != "create":
                path.write_text("old")
            foreign = self.work / (action + "-foreign.txt"); foreign.write_text("FOREIGN_BYTES")
            original_stage = self.work / (action + "-original-stage.txt")
            real_fsync = os.fsync
            changed = False

            def fsync(fd):
                nonlocal changed
                real_fsync(fd)
                stage = Path(os.readlink(f"/proc/self/fd/{fd}"))
                if not changed and stage.parent == self.work and stage.name.startswith(prefix):
                    changed = True
                    os.rename(stage, original_stage)
                    os.rename(foreign, stage)

            body = {"path": str(path), "content": "new"}
            route = "/fs/write"
            if action == "create":
                body["create"] = True; route = "/dev/apply"
            elif action == "patch":
                body = {"path": str(path), "old": "old", "new": "new"}; route = "/fs/patch"
            with self.subTest(action=action), patch.object(os, "fsync", side_effect=fsync):
                result = self.call(route, body)
            self.assertTrue(changed)
            self.assertFalse(result["ok"], result)
            self.assertTrue(result["outcome_unknown"])
            self.assertFalse(result["retry_safe"])
            self.assertEqual(path.read_text(), "FOREIGN_BYTES")
            self.assertEqual(original_stage.read_text(), "new")
            self.assertTrue(Path(result["recovery_path"]).exists())

    def test_plain_write_failure_never_unlinks_foreign_stage(self):
        path = self.work / "write-cleanup.txt"; path.write_text("old")
        foreign = self.work / "foreign.txt"; foreign.write_text("FOREIGN_BYTES")
        original_stage = self.work / "original-stage.txt"
        real_replace = os.replace
        changed, stage_path = False, None

        def replace(source, target, *args, **kwargs):
            nonlocal changed, stage_path
            if str(source).startswith(".blazar-write-"):
                stage_path = self.work / source
                os.rename(stage_path, original_stage)
                os.rename(foreign, stage_path)
                changed = True
                raise OSError("synthetic publication failure after stage retarget")
            return real_replace(source, target, *args, **kwargs)

        with patch.object(os, "replace", side_effect=replace):
            result = self.call("/fs/write", {"path": str(path), "content": "new"})
        self.assertTrue(changed)
        self.assertFalse(result["ok"])
        self.assertEqual(path.read_text(), "old")
        self.assertEqual(stage_path.read_text(), "FOREIGN_BYTES")
        self.assertEqual(original_stage.read_text(), "new")
        self.assertEqual(result["recovery_path"], str(stage_path))
        self.assertFalse(result["retry_safe"])

    @unittest.skipUnless(shutil.which("git"), "Git executable unavailable")
    def test_real_git_status_diff_branch_and_commit(self):
        repo = self.work / "repo"; repo.mkdir()
        def git(*args):
            return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True)
        git("init"); git("config", "user.name", "Disposable Fixture"); git("config", "user.email", "fixture@example.invalid")
        (repo / "sample.txt").write_text("one\n"); git("add", "sample.txt")
        committed = self.call("/git/commit", {"repo": str(repo), "message": "fixture commit", "operation_id": "git_commit_1"})
        self.assertTrue(committed["ok"], committed)
        (repo / "sample.txt").write_text("two\n")
        self.assertIn("+two", self.call("/git/diff?repo=" + str(repo))["stdout"])
        branch = self.call("/git/branch", {"repo": str(repo), "action": "create", "name": "fixture-branch"})
        self.assertTrue(branch["ok"], branch)
        self.assertEqual(git("symbolic-ref", "HEAD").stdout.strip(), "refs/heads/fixture-branch")

    def make_git_repo(self, path, message="allowed fixture"):
        path.mkdir()
        def git(*args):
            return subprocess.run(["git", *args], cwd=path, capture_output=True, text=True, check=True)
        git("init"); git("config", "user.name", "Disposable Fixture"); git("config", "user.email", "fixture@example.invalid")
        (path / "sample.txt").write_text("one\n")
        git("add", "sample.txt"); git("commit", "-m", message)
        return git

    @unittest.skipUnless(shutil.which("git"), "Git executable unavailable")
    def test_git_private_config_cannot_execute_new_original_filter(self):
        repo = self.work / "config-race"
        git = self.make_git_repo(repo)
        (repo / ".gitattributes").write_text("sample.txt filter=proof\n")
        git("add", ".gitattributes"); git("commit", "-m", "tracked attributes")
        (repo / "sample.txt").write_text("approved change\n")
        marker = self.root / "unexpected-filter.txt"
        prepared = git_ops.prepare({"repo": str(repo), "action": "diff"}, self.app.paths)
        with git_ops.invocation(prepared, self.app.paths) as opened:
            command = shlex.join([sys.executable, "-c", f"from pathlib import Path;import sys;Path({str(marker)!r}).write_text('unexpected');sys.stdout.write(sys.stdin.read())"])
            git("config", "filter.proof.clean", command)
            result = subprocess.run(opened["argv"], cwd=opened["cwd"], env=opened["env"],
                                    pass_fds=opened["pass_fds"], capture_output=True, timeout=8)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b"+approved change", result.stdout)
            self.assertFalse(marker.exists())

    @unittest.skipUnless(shutil.which("git"), "Git executable unavailable")
    def test_git_commit_publishes_checked_tree_and_keeps_concurrent_index(self):
        repo = self.work / "index-race"
        git = self.make_git_repo(repo)
        (repo / "sample.txt").write_text("approved staged change\n")
        git("add", "sample.txt")
        prepared = git_ops.prepare({"repo": str(repo), "action": "commit", "message": "approved tree"}, self.app.paths)
        with git_ops.invocation(prepared, self.app.paths) as opened:
            (repo / ".env").write_text("ONLY_SYNTHETIC_TEST_DATA=1\n")
            git("add", ".env")
            concurrent_index = (repo / ".git/index").read_bytes()
            result = subprocess.run(opened["argv"], cwd=opened["cwd"], env=opened["env"],
                                    pass_fds=opened["pass_fds"], capture_output=True, timeout=8)
            self.assertEqual(result.returncode, 0, result.stderr)
            receipt = opened["finish"](result.returncode, result.stdout)
        self.assertTrue(receipt["published"])
        self.assertTrue(receipt["index_preserved"])
        self.assertEqual((repo / ".git/index").read_bytes(), concurrent_index)
        self.assertNotIn(".env", git("ls-tree", "--name-only", "HEAD").stdout.splitlines())
        self.assertEqual(git("show", "HEAD:sample.txt").stdout, "approved staged change\n")
        self.assertIn(".env", git("ls-files").stdout.splitlines())

    @unittest.skipUnless(shutil.which("git"), "Git executable unavailable")
    def test_git_ref_and_head_conflicts_preserve_competing_state(self):
        for change in ("branch_value", "head_name"):
            repo = self.work / change
            git = self.make_git_repo(repo)
            before = git("rev-parse", "HEAD").stdout.strip()
            (repo / "sample.txt").write_text("approved staged change\n")
            git("add", "sample.txt")
            prepared = git_ops.prepare({"repo": str(repo), "action": "commit", "message": "candidate"}, self.app.paths)
            with self.subTest(change=change), git_ops.invocation(prepared, self.app.paths) as opened:
                result = subprocess.run(opened["argv"], cwd=opened["cwd"], env=opened["env"],
                                        pass_fds=opened["pass_fds"], capture_output=True, timeout=8)
                self.assertEqual(result.returncode, 0, result.stderr)
                if change == "branch_value":
                    git("commit", "-m", "concurrent owner's commit")
                else:
                    git("branch", "other", before)
                    git("symbolic-ref", "HEAD", "refs/heads/other")
                competing_head = (repo / ".git/HEAD").read_bytes()
                competing_oid = git("rev-parse", "HEAD").stdout
                competing_index = (repo / ".git/index").read_bytes()
                with self.assertRaises(git_ops.GitPublicationError) as failure:
                    opened["finish"](result.returncode, result.stdout)
                self.assertTrue(failure.exception.outcome_unknown)
                self.assertTrue(Path(failure.exception.recovery_path).is_dir())
                self.assertEqual((repo / ".git/HEAD").read_bytes(), competing_head)
                self.assertEqual(git("rev-parse", "HEAD").stdout, competing_oid)
                self.assertEqual((repo / ".git/index").read_bytes(), competing_index)
                self.assertFalse((repo / ".git/HEAD.lock").exists())
                self.assertFalse((repo / ".git/packed-refs.lock").exists())
                with self.assertRaises(git_ops.GitPublicationError):
                    opened["finish"](result.returncode, result.stdout)
                self.assertEqual(git("rev-parse", "HEAD").stdout, competing_oid)

    @unittest.skipUnless(shutil.which("git"), "Git executable unavailable")
    def test_git_publication_restores_approved_objects_after_concurrent_prune(self):
        repo = self.work / "object-lifetime"
        git = self.make_git_repo(repo)
        (repo / "sample.txt").write_text("approved object survives original prune\n")
        git("add", "sample.txt")
        blob = git("rev-parse", ":sample.txt").stdout.strip()
        prepared = git_ops.prepare({"repo": str(repo), "action": "commit", "message": "approved retained object"}, self.app.paths)
        with git_ops.invocation(prepared, self.app.paths) as opened:
            git("read-tree", "HEAD")
            concurrent_index = (repo / ".git/index").read_bytes()
            git("prune", "--expire", "now")
            original_blob = repo / ".git/objects" / blob[:2] / blob[2:]
            self.assertFalse(original_blob.exists())
            result = subprocess.run(opened["argv"], cwd=opened["cwd"], env=opened["env"],
                                    pass_fds=opened["pass_fds"], capture_output=True, timeout=8)
            self.assertEqual(result.returncode, 0, result.stderr)
            receipt = opened["finish"](result.returncode, result.stdout)
        self.assertTrue(receipt["published"])
        self.assertTrue(original_blob.exists())
        self.assertEqual(git("show", "HEAD:sample.txt").stdout, "approved object survives original prune\n")
        self.assertEqual((repo / ".git/index").read_bytes(), concurrent_index)
        git("fsck", "--full", "--no-reflogs")

    @unittest.skipUnless(shutil.which("git"), "Git executable unavailable")
    def test_git_semantic_job_retry_survives_metadata_changes_and_restart(self):
        repo = self.work / "stable-git-job"
        git = self.make_git_repo(repo)
        baseline = git("rev-parse", "HEAD").stdout.strip()
        (repo / "sample.txt").write_text("approved staged change\n"); git("add", "sample.txt")
        body = {"repo": str(repo) + "/", "message": "one approved commit", "operation_id": "stable-git-id"}
        first = self.call("/git/commit", body)
        self.assertTrue(first["ok"], first)
        published = first["git_result"]["commit"]
        attempt = self.runtime / "jobs/stable-git-id/attempt.json"
        attempt_bytes = attempt.read_bytes()
        git("update-ref", "HEAD", baseline)
        git("config", "filter.changed.clean", "cat")  # A fresh preparation must now refuse this config.
        self.stop_server(); self.start_server()
        repeated = self.call("/git/commit", body)
        self.assertTrue(repeated["ok"], repeated)
        self.assertTrue(repeated["idempotent"])
        self.assertEqual(repeated["git_result"]["commit"], published)
        self.assertEqual(git("rev-parse", "HEAD").stdout.strip(), baseline)
        changed = self.call("/git/commit", {**body, "message": "different command"})
        self.assertFalse(changed["ok"])
        other = self.work / "different-repository"; other.mkdir()
        self.assertFalse(self.call("/git/commit", {**body, "repo": str(other)})["ok"])
        # Model a lost final receipt after a real completed commit. The attempt
        # claim survives, and even the now-invalid config cannot cause replay.
        with self.app.jobs.directory.child("stable-git-id") as directory:
            record = directory.json("status.json")
            record.update(state="unknown", result_verified=False)
            directory.write_json("status.json", record)
        self.stop_server(); self.start_server()
        unknown = self.call("/git/commit", body)
        self.assertFalse(unknown["ok"])
        self.assertEqual(unknown["state"], "unknown")
        self.assertTrue(unknown["idempotent"])
        self.assertFalse(unknown["retry_safe"])
        self.assertEqual(attempt.read_bytes(), attempt_bytes)
        self.assertEqual(git("rev-parse", "HEAD").stdout.strip(), baseline)

    @unittest.skipUnless(shutil.which("git"), "Git executable unavailable")
    def test_git_cancel_or_timeout_before_publication_keeps_original_state(self):
        for reason in ("cancelled", "timed_out"):
            repo = self.work / reason
            git = self.make_git_repo(repo)
            before = git("rev-parse", "HEAD").stdout
            (repo / "sample.txt").write_text("candidate before cancellation\n")
            git("add", "sample.txt")
            index = (repo / ".git/index").read_bytes()
            prepared = git_ops.prepare({"repo": str(repo), "action": "commit", "message": reason}, self.app.paths)
            with self.subTest(reason=reason), git_ops.invocation(prepared, self.app.paths) as opened:
                result = subprocess.run(opened["argv"], cwd=opened["cwd"], env=opened["env"],
                                        pass_fds=opened["pass_fds"], capture_output=True, timeout=8)
                self.assertEqual(result.returncode, 0, result.stderr)
                receipt = opened["finish"](result.returncode, result.stdout, before_publish=lambda: reason)
                self.assertFalse(receipt["published"])
                self.assertEqual(receipt["publication_skipped"], reason)
                with self.assertRaises(git_ops.GitPublicationError):
                    opened["finish"](result.returncode, result.stdout)
            # The public response must not call a cancelled private commit-tree
            # successful merely because that child exited zero. This adapter
            # injection uses the receipt from the real Git operation above.
            with patch.object(self.app.jobs, "execute", return_value={"state": reason, "exit_code": 0,
                              "result_verified": True, "git_result": receipt}):
                response = self.call("/git/commit", {"repo": str(repo), "message": reason})
                self.assertFalse(response["ok"])
                self.assertEqual(response["state"], reason)
            self.assertEqual(git("rev-parse", "HEAD").stdout, before)
            self.assertEqual((repo / ".git/index").read_bytes(), index)
            self.assertEqual(list((repo / ".git").glob(".blazar-ref-recovery-*")), [])

    @unittest.skipUnless(shutil.which("git"), "Git executable unavailable")
    def test_git_branch_create_rejects_changed_resolved_source_ref(self):
        for packed in (False, True):
            repo = self.work / ("branch-source-packed" if packed else "branch-source-loose")
            git = self.make_git_repo(repo)
            if packed:
                git("pack-refs", "--all", "--prune")
            before = git("rev-parse", "HEAD").stdout.strip()
            source_ref = git("symbolic-ref", "HEAD").stdout.strip()
            request = git_ops.prepare({"repo": str(repo), "action": "branch-create", "name": "candidate"}, self.app.paths)
            with self.subTest(packed=packed), git_ops.invocation(request, self.app.paths) as opened:
                result = subprocess.run(opened["argv"], cwd=opened["cwd"], env=opened["env"],
                                        pass_fds=opened["pass_fds"], capture_output=True, timeout=8)
                self.assertEqual(result.returncode, 0, result.stderr)
                tree = git("rev-parse", "HEAD^{tree}").stdout.strip()
                competitor = git("commit-tree", tree, "-p", before, "-m", "concurrent source commit").stdout.strip()
                git("update-ref", "HEAD", competitor, before)
                competing_index = (repo / ".git/index").read_bytes()
                with self.assertRaisesRegex(git_ops.GitPublicationError, "source reference") as failure:
                    opened["finish"](result.returncode, result.stdout)
                self.assertTrue(failure.exception.outcome_unknown)
                self.assertTrue(Path(failure.exception.recovery_path).is_dir())
                self.assertEqual(git("symbolic-ref", "HEAD").stdout.strip(), source_ref)
                self.assertEqual(git("rev-parse", "HEAD").stdout.strip(), competitor)
                self.assertEqual(git("branch", "--list", "candidate").stdout, "")
                self.assertEqual((repo / ".git/index").read_bytes(), competing_index)
                self.assertFalse((repo / ".git" / (source_ref + ".lock")).exists())
                self.assertFalse((repo / ".git/HEAD.lock").exists())
                with self.assertRaises(git_ops.GitPublicationError):
                    opened["finish"](result.returncode, result.stdout)

    @unittest.skipUnless(shutil.which("git"), "Git executable unavailable")
    def test_git_publication_cancellation_decision_after_objects_and_stage(self):
        for reason in ("cancelled", "timed_out"):
            for phase in ("objects", "staged", "decision_passed"):
                repo = self.work / (reason + "-" + phase)
                git = self.make_git_repo(repo)
                before = git("rev-parse", "HEAD").stdout.strip()
                (repo / "sample.txt").write_text("candidate for publication gate\n")
                git("add", "sample.txt")
                index = (repo / ".git/index").read_bytes()
                request = git_ops.prepare({"repo": str(repo), "action": "commit", "message": reason}, self.app.paths)
                pending, checks = [False], []
                def gate():
                    checks.append(pending[0])
                    return reason if pending[0] else None
                actual_promote, actual_fsync, actual_rename = git_ops._promote_objects, os.fsync, git_ops.rename_noreplace
                def promote(*args):
                    value = actual_promote(*args)
                    if phase == "objects":
                        pending[0] = True
                    return value
                def fsync(fd):
                    value = actual_fsync(fd)
                    if phase == "staged" and Path(os.readlink(f"/proc/self/fd/{fd}")).name == "reference.new":
                        pending[0] = True
                    return value
                def rename(source_fd, source_name, target_fd, target_name):
                    if phase == "decision_passed" and target_name == "reference.before":
                        pending[0] = True
                    return actual_rename(source_fd, source_name, target_fd, target_name)
                with self.subTest(reason=reason, phase=phase), git_ops.invocation(request, self.app.paths) as opened:
                    result = subprocess.run(opened["argv"], cwd=opened["cwd"], env=opened["env"],
                                            pass_fds=opened["pass_fds"], capture_output=True, timeout=8)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    with patch.object(git_ops, "_promote_objects", side_effect=promote), patch.object(os, "fsync", side_effect=fsync), patch.object(git_ops, "rename_noreplace", side_effect=rename):
                        receipt = opened["finish"](result.returncode, result.stdout, before_publish=gate)
                    self.assertTrue(pending[0])
                    self.assertEqual((repo / ".git/index").read_bytes(), index)
                    recovery = Path(receipt["recovery_path"])
                    if phase == "decision_passed":
                        self.assertTrue(receipt["published"])
                        self.assertEqual(git("rev-parse", "HEAD").stdout.strip(), result.stdout.decode().strip())
                        self.assertEqual(checks, [False, False])
                        self.assertTrue((recovery / "complete.json").is_file())
                    else:
                        self.assertFalse(receipt["published"])
                        self.assertEqual(receipt["publication_skipped"], reason)
                        self.assertTrue(receipt["objects_retained"])
                        self.assertEqual(git("rev-parse", "HEAD").stdout.strip(), before)
                        self.assertEqual(checks, [False, True])
                        self.assertTrue((recovery / "reference.new").is_file())
                        self.assertEqual(json.loads((recovery / "not-published.json").read_text())["publication_skipped"], reason)
                    self.assertFalse((repo / ".git/HEAD.lock").exists())
                    self.assertFalse((repo / ".git/packed-refs.lock").exists())
                    with self.assertRaises(git_ops.GitPublicationError):
                        opened["finish"](result.returncode, result.stdout)

    @unittest.skipUnless(shutil.which("git"), "Git executable unavailable")
    def test_git_snapshot_scope_ignores_untracked_models_and_bounds_tracked_files(self):
        repo = self.work / "bounded-git"
        git = self.make_git_repo(repo)
        models = repo / "models"; models.mkdir()
        with (models / "huge-model.bin").open("wb") as stream:
            stream.truncate(git_ops.WORKTREE_TOTAL_LIMIT * 2)
        (repo / ".gitignore").write_text("models/\n")
        prepared = git_ops.prepare({"repo": str(repo), "action": "status"}, self.app.paths)
        with git_ops.invocation(prepared, self.app.paths) as opened:
            self.assertEqual(set(os.listdir(opened["cwd"])), {"sample.txt"})
            self.assertIn("--untracked-files=no", opened["argv"])
            self.assertEqual(opened["scope"], "tracked")
        status = self.call("/git/status?repo=" + str(repo))
        self.assertTrue(status["ok"], status)
        self.assertEqual(status["scope"], "tracked")
        self.assertEqual(status["command_flag"], "--untracked-files=no")
        self.assertFalse(status["git_limits"]["untracked_contents_copied"])
        before_head, before_index = git("rev-parse", "HEAD").stdout, (repo / ".git/index").read_bytes()
        with (repo / "sample.txt").open("wb") as stream:
            stream.truncate(git_ops.WORKTREE_FILE_LIMIT + 1)
        oversized = self.call("/git/diff?repo=" + str(repo))
        self.assertFalse(oversized["ok"])
        self.assertEqual(oversized["error_code"], "git_snapshot_refused")
        self.assertIn("limit", oversized["error"])
        self.assertEqual(git("rev-parse", "HEAD").stdout, before_head)
        self.assertEqual((repo / ".git/index").read_bytes(), before_index)
        # A small current worktree must not hide an oversized staged blob.
        git("add", "sample.txt")
        staged_index = (repo / ".git/index").read_bytes()
        (repo / "sample.txt").write_text("small current worktree\n")
        oversized_commit = self.call("/git/commit", {"repo": str(repo), "message": "oversized staged blob", "operation_id": "oversized-staged-blob"})
        self.assertFalse(oversized_commit["ok"])
        self.assertEqual(oversized_commit["error_code"], "git_snapshot_refused")
        self.assertIn("staged Git tree", oversized_commit["error"])
        self.assertEqual(git("rev-parse", "HEAD").stdout, before_head)
        self.assertEqual((repo / ".git/index").read_bytes(), staged_index)
        self.assertEqual(list((repo / ".git").glob(".blazar-ref-recovery-*")), [])

    @unittest.skipUnless(shutil.which("git"), "Git executable unavailable")
    def test_git_object_budget_refuses_before_publication(self):
        repo = self.work / "oversized-object"
        git = self.make_git_repo(repo)
        before = git("rev-parse", "HEAD").stdout
        fanout = repo / ".git/objects/ff"; fanout.mkdir(exist_ok=True)
        with (fanout / ("f" * 38)).open("wb") as stream:
            stream.truncate(git_ops.OBJECT_FILE_LIMIT + 1)
        prepared = git_ops.prepare({"repo": str(repo), "action": "log", "limit": 5}, self.app.paths)
        with self.assertRaisesRegex(git_ops.GitSnapshotError, "size limit"):
            with git_ops.invocation(prepared, self.app.paths):
                self.fail("oversized object snapshot accepted")
        self.assertEqual(git("rev-parse", "HEAD").stdout, before)
        self.assertEqual(list((repo / ".git").glob(".blazar-ref-recovery-*")), [])

    @unittest.skipUnless(shutil.which("git"), "Git executable unavailable")
    def test_git_diff_and_staged_commit_apply_full_file_deny_policy(self):
        repo = self.work / "protected-repo"
        git = self.make_git_repo(repo)
        folder = repo / ".codex"; folder.mkdir()
        protected = folder / "auth.json"
        protected.write_text("synthetic-old-credential\n")
        git("add", ".codex/auth.json"); git("commit", "-m", "synthetic credential fixture")
        before = git("rev-parse", "HEAD").stdout
        protected.write_text("synthetic-new-credential\n")
        self.assertFalse(self.call("/fs/read?path=" + str(protected))["ok"])
        difference = self.call("/git/diff?repo=" + str(repo))
        self.assertFalse(difference["ok"], difference)
        self.assertNotIn("synthetic-new-credential", json.dumps(difference))
        git("add", ".codex/auth.json")
        committed = self.call("/git/commit", {"repo": str(repo), "message": "must not commit secret", "operation_id": "protected-commit"})
        self.assertFalse(committed["ok"], committed)
        self.assertEqual(git("rev-parse", "HEAD").stdout, before)

    @unittest.skipUnless(shutil.which("git"), "Git executable unavailable")
    def test_git_metadata_retarget_is_rejected_or_uses_retained_original(self):
        repo, outside = self.work / "pinned-repo", self.root / "outside-repo"
        self.make_git_repo(repo, "ORIGINAL_SYNTHETIC_REPOSITORY")
        self.make_git_repo(outside, "OUTSIDE_SYNTHETIC_REPOSITORY")
        prepared = git_ops.prepare({"repo": str(repo), "action": "log", "limit": 5}, self.app.paths)
        with git_ops.invocation(prepared, self.app.paths) as invocation:
            (repo / ".git").rename(repo / ".git-retained")
            (repo / ".git").symlink_to(outside / ".git", target_is_directory=True)
            result = subprocess.run(invocation["argv"], cwd=invocation["cwd"], env=invocation["env"],
                                    pass_fds=invocation["pass_fds"], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("ORIGINAL_SYNTHETIC_REPOSITORY", result.stdout)
            self.assertNotIn("OUTSIDE_SYNTHETIC_REPOSITORY", result.stdout)
        with self.assertRaises((OSError, ValueError)):
            with git_ops.invocation(prepared, self.app.paths):
                self.fail("retargeted metadata accepted")
        (repo / ".git").unlink()
        shutil.copytree(outside / ".git", repo / ".git")
        with self.assertRaisesRegex(ValueError, "identity or config changed"):
            with git_ops.invocation(prepared, self.app.paths):
                self.fail("different plain metadata directory accepted under the prepared identity")

    @unittest.skipUnless(shutil.which("git"), "Git executable unavailable")
    def test_git_status_and_diff_cannot_execute_local_clean_filters(self):
        repo = self.work / "filtered-repo"
        git = self.make_git_repo(repo)
        marker = self.work / "filter-must-not-run.txt"
        (repo / ".gitattributes").write_text("sample.txt filter=review\n")
        git("config", "filter.review.clean", "printf x >> " + shlex.quote(str(marker)) + "; cat")
        (repo / "sample.txt").write_text("two\n")
        for endpoint in ("status", "diff"):
            result = self.call("/git/" + endpoint + "?repo=" + str(repo))
            self.assertFalse(result["ok"], result)
            self.assertIn("config requires owner review", result["error"])
        self.assertFalse(marker.exists())

    def test_process_identity_mismatch_cannot_signal(self):
        value = process_identity(os.getpid())
        self.assertTrue(process_alive(value))
        forged = {**value, "start_ticks": "0"}
        self.assertFalse(process_alive(forged))
        with self.assertRaises(ValueError):
            signal_exact(forged, 0)

    def test_same_runtime_second_agent_cannot_start(self):
        with self.assertRaises(BlockingIOError):
            LinuxAgent(self.runtime)


if __name__ == "__main__":
    unittest.main()
