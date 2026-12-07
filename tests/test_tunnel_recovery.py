"""Recovery invariants; native process and SSH faults live in the smoke tool."""
from __future__ import annotations

from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agents.windows.agent_channel import AgentChannel, ChannelError, send_json
from agents.windows.tunnel_policy import DEFAULT_TIMING, GapDetector, RetryPolicy, ssh_arguments, validate_profile, WorkerRestartPolicy
from agents.windows.tunnel_process import LockBusy, OwnedProcess, ProfileLock, identity_alive, process_identity, terminate_identity
from agents.windows.tunnel_runtime import (RuntimeErrorSafe, load_profile, probe, read_json, retry_load, retry_save, self_command,
    validate_installed_receipt, validate_ssh_config, watchdog, write_json)
from installers.safe_files import private_new_file, private_staging


def sample(base):
    return {"schema_version": 1, "profile": "fixture", "state_directory": str(base / "state"),
        "ssh": {"executable": str(Path(sys.executable).resolve()), "config_file": str(base / "ssh_config"),
                "routes": [{"name": "direct", "host": "fixture-direct"}, {"name": "fallback", "host": "fixture-fallback"}],
                "reverse_forwards": [{"remote_port": 17000, "local_port": 17001}]},
        "health": {"mode": "hmac-v1", "agent_directory": str(base / "agent"),
                   "local_agent_port": 17001, "remote_agent_port": 17000}}


class SignedAgent:
    """Isolated actual HMAC v1 endpoint, never a production Agent."""
    def __init__(self, secret):
        self.channel = AgentChannel(secret)
        self.nonces = []
        self.available = True
        self.drip = False
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if not outer.available:
                    self.send_error(503); return
                try:
                    self._channel_context = outer.channel.authorize("GET", self.path, self.headers)
                    outer.channel.verify_body(self._channel_context, b"")
                    outer.nonces.append(self._channel_context.nonce)
                except ChannelError:
                    self.send_error(401); return
                if outer.drip:
                    self.send_response(200); self.send_header("Content-Length", "65536"); self.end_headers()
                    try:
                        for _ in range(100):
                            self.wfile.write(b" "); self.wfile.flush(); time.sleep(.2)
                    except OSError:
                        pass
                    return
                send_json(self, outer.channel, 200, {"ok": True, "agent": "blazar-windows-executor",
                    "channel": {"protocol": "hmac-v1", "epoch": outer.channel.epoch}})
            def log_message(self, *_):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(2)


class PolicyTests(unittest.TestCase):
    def test_source_child_starts_without_site_packages(self):
        import subprocess
        args = [sys.executable, *self_command()[1:-1], "-c",
                "import sys,json;print(json.dumps({'no_site':sys.flags.no_site,'site_imported':'site' in sys.modules}))"]
        completed = subprocess.run(args, check=True, capture_output=True, timeout=5)
        self.assertEqual(json.loads(completed.stdout), {"no_site": 1, "site_imported": False})

    def test_authenticated_success_only_resets_backoff(self):
        policy = RetryPolicy(DEFAULT_TIMING, ["a", "b"])
        for now in range(20):
            self.assertLessEqual(policy.failed(now, 10**6), 60)
        self.assertEqual(policy.failures, 20)
        policy.healthy(30); policy.healthy(149)
        self.assertEqual(policy.failures, 20)
        policy.healthy(150)
        self.assertEqual(policy.failures, 0)

    def test_reconnect_rate_budget_survives_resume(self):
        policy = RetryPolicy(DEFAULT_TIMING, ["a", "b"])
        for now in range(DEFAULT_TIMING["attempts_per_minute"]):
            policy.started(now)
        policy.resumed(20)
        self.assertFalse(policy.due(20))
        self.assertTrue(policy.due(60))

    def test_route_rotation_respects_pinned_route(self):
        fixed = RetryPolicy(DEFAULT_TIMING, ["a", "b"], "a")
        auto = RetryPolicy(DEFAULT_TIMING, ["a", "b"])
        for p in (fixed, auto):
            p.failed(1, 0); p.failed(2, 0)
        self.assertEqual((fixed.route, auto.route), ("a", "b"))

    def test_resume_and_clock_rollback_invalidate_health(self):
        detector = GapDetector(20)
        self.assertFalse(detector.observe(1, 100))
        self.assertFalse(detector.observe(2, 101))
        self.assertTrue(detector.observe(3, 180))  # Windows monotonic may exclude sleep.
        self.assertTrue(detector.observe(50, 181))
        self.assertTrue(detector.observe(51, 100))

    def test_guard_restart_counter_resets_only_after_continuous_signed_health(self):
        p = WorkerRestartPolicy(DEFAULT_TIMING)
        for now in range(6):
            p.started(now)
            p.stopped(now, "worker_exited")
        self.assertEqual(p.failures, 6)
        p.started(10)
        for now in range(11, 131, 10):
            p.reported(now, True)
        self.assertEqual(p.failures, 6)
        p.reported(131, True)
        self.assertEqual(p.failures, 0)
        self.assertEqual(p.stopped(132, "resume_or_clock_gap"), 0)
        self.assertEqual(p.next_at, 132)

    def test_guard_gap_restart_and_repeated_failure_backoff(self):
        p = WorkerRestartPolicy(DEFAULT_TIMING)
        p.started(1)
        self.assertEqual(p.stopped(100, "resume_or_clock_gap"), 0)
        p.started(100)
        self.assertGreater(p.stopped(101, "worker_exited"), 0)
        for now in range(102, 150):
            p.started(now)
            self.assertLessEqual(p.stopped(now, "worker_exited"),
                                 DEFAULT_TIMING["backoff_max_seconds"])

    def test_guard_startup_grace_and_steady_state_deadline(self):
        p = WorkerRestartPolicy(DEFAULT_TIMING)
        p.started(100)
        self.assertFalse(p.stale(124))
        self.assertTrue(p.stale(126))
        p.reported(124, False)
        self.assertFalse(p.stale(144))
        self.assertTrue(p.stale(145))

    def test_guard_does_not_reset_from_stale_or_unsigned_reports(self):
        p = WorkerRestartPolicy(DEFAULT_TIMING)
        p.started(1)
        p.stopped(2, "worker_exited")
        p.started(10)
        p.reported(11, True)
        p.reported(150, True)  # gap, not continuous health
        self.assertEqual(p.failures, 1)
        p.reported(151, False)
        p.reported(149, True)  # stale replay cannot restart health timer
        self.assertIsNone(p.healthy_since)
        self.assertEqual(p.failures, 1)

    def test_profile_forbids_unrelated_probe_destination(self):
        base = Path(tempfile.gettempdir()) / "fixture"
        p = sample(base); p["health"]["remote_agent_port"] = 18000
        with self.assertRaises(ValueError): validate_profile(p)
        p = sample(base); p["ssh"]["routes"][0]["host"] = "-oProxyCommand=bad"
        with self.assertRaises(ValueError): validate_profile(p)
        p = sample(base); p["timing"] = {"probe_deadline_seconds": 60}
        with self.assertRaises(ValueError): validate_profile(p)

    def test_exact_loopback_roundtrip_same_ssh_and_strict_pin(self):
        p = validate_profile(sample(Path(tempfile.gettempdir()) / "fixture"))
        args = ssh_arguments(p, "direct", 18001)
        self.assertIn("127.0.0.1:17000:127.0.0.1:17001", args)
        self.assertIn("127.0.0.1:18001:127.0.0.1:17000", args)
        self.assertIn("StrictHostKeyChecking=yes", args)
        self.assertIn("ExitOnForwardFailure=yes", args)
        self.assertNotIn("accept-new", " ".join(args))
        self.assertNotIn("-f", args)


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.base = private_staging(Path(tempfile.gettempdir()).resolve(), "blazar-tunnel-unit-")
        # On elevated Windows, ordinary mkdir may give ownership to Administrators.
        # Exercise the actual private creation primitive, never bypass validation.
        private_staging(self.base, "state-").rename(self.base / "state")
        private_staging(self.base, "agent-").rename(self.base / "agent")
        self.secret = secrets.token_urlsafe(48)
        private_new_file(self.base / "agent" / "token.txt", self.secret.encode())
        private_new_file(self.base / "ssh_config", b"Host fixture-direct\n HostName 127.0.0.1\n")
        self.profile = validate_profile(sample(self.base))

    def tearDown(self):
        import shutil
        shutil.rmtree(self.base)

    def test_no_include_match_exec_or_hidden_extra_forwards(self):
        for directive in ("Include other", "Match exec command", "RemoteForward 7100 localhost:7100",
                          "LocalForward 19000 localhost:7100", "DynamicForward 1080", "LocalCommand x",
                          "PermitLocalCommand yes", "RemoteCommand x", "ClearAllForwardings yes"):
            path = self.base / ("bad-" + secrets.token_hex(4))
            private_new_file(path, directive.encode())
            with self.assertRaises(RuntimeErrorSafe): validate_ssh_config(path)

    def test_check_accepts_privately_created_state_directory(self):
        value = sample(self.base)
        path = self.base / "profile.json"
        private_new_file(path, json.dumps(value).encode())
        loaded, _, exists = load_profile(path)
        self.assertTrue(exists)
        self.assertEqual(loaded, self.profile)

    def test_check_accepts_missing_state_but_run_preflight_refuses(self):
        value = sample(self.base); value["state_directory"] = str(self.base / "not-created")
        path = self.base / "profile.json"; private_new_file(path, json.dumps(value).encode())
        self.assertFalse(load_profile(path, missing_state=True)[2])
        with self.assertRaises(RuntimeErrorSafe): load_profile(path)
        self.assertFalse((self.base / "not-created").exists())

    def test_proxyjump_cannot_inherit_a_weaker_host_pin(self):
        cases = [
            ("Host main\n ProxyJump relay\n StrictHostKeyChecking yes\n", False),
            ("StrictHostKeyChecking yes\nHost main\n ProxyJump relay\nHost relay\n StrictHostKeyChecking accept-new\n", False),
            ("StrictHostKeyChecking yes\nHost main\n ProxyJump relay\nHost relay\n HostName 127.0.0.1\n", True),
        ]
        for text, accepted in cases:
            path = self.base / ("jump-" + secrets.token_hex(4))
            private_new_file(path, text.encode())
            if accepted:
                validate_ssh_config(path)
            else:
                with self.assertRaisesRegex(RuntimeErrorSafe, "PROXY_HOST_PIN_REQUIRED"):
                    validate_ssh_config(path)

    def test_missing_initial_state_has_bounded_exact_task_fallback(self):
        directory = self.base / "state"
        with ProfileLock(directory / "profile.lock"):
            first = watchdog(self.profile)
            self.assertEqual(first["action"], "guard_starting")
            observation = read_json(directory / "startup-watch.json")
            observation["first"] -= DEFAULT_TIMING["guard_stale_seconds"] + 1
            observation["wall"] -= DEFAULT_TIMING["guard_stale_seconds"] + 1
            write_json(directory / "startup-watch.json", observation)
            second = watchdog(self.profile)
            self.assertEqual(second["action"], "guard_startup_stale")
            self.assertTrue(second["needs_task_stop"])
            self.assertFalse(second["needs_start"])
        self.assertTrue(watchdog(self.profile)["needs_start"])

    def test_existing_lockfile_does_not_prevent_recovery(self):
        path = self.base / "state" / "profile.lock"
        with ProfileLock(path):
            with self.assertRaises(LockBusy): ProfileLock(path).acquire()
        self.assertTrue(path.exists())
        with ProfileLock(path): pass
        self.assertTrue(watchdog(self.profile)["needs_start"])

    def test_private_state_reader_and_atomic_writer_can_overlap(self):
        path = self.base / "state" / "concurrent.json"
        write_json(path, {"sequence": 0})
        done = threading.Event()
        failures = []

        def reader():
            while not done.is_set():
                try:
                    value = read_json(path)
                    if value is not None and type(value.get("sequence")) is not int:
                        failures.append("partial_json")
                except Exception as error:
                    failures.append(type(error).__name__)
                    return
        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        try:
            for index in range(60):
                write_json(path, {"sequence": index})
        finally:
            done.set(); thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(read_json(path), {"sequence": 59})

    def test_state_snapshot_still_rejects_extra_hardlinks(self):
        from installers.safe_files import InstallError
        path = self.base / "state" / "linked.json"
        write_json(path, {"sequence": 1})
        os.link(path, self.base / "state" / "second-name.json")
        with self.assertRaises(InstallError) as denied:
            read_json(path)
        self.assertEqual(denied.exception.code, "FILE_NOT_PRIVATE")

    def test_retry_budget_is_persisted_across_worker_replacement(self):
        policy = retry_load(self.profile); now = time.monotonic()
        for _ in range(DEFAULT_TIMING["attempts_per_minute"]): policy.started(now)
        policy.failed(now, 0); retry_save(self.profile, policy)
        replacement = retry_load(self.profile)
        self.assertFalse(replacement.due(now + 3))
        self.assertEqual(replacement.failures, policy.failures)
        self.assertEqual(list(replacement.attempts), list(policy.attempts))

    def test_hmac_proofs_are_fresh_and_wrong_pairing_is_rejected(self):
        server = SignedAgent(self.secret)
        self.profile["health"]["local_agent_port"] = server.port
        try:
            self.assertTrue(probe(self.profile, server.port)["remote_ok"])
            self.assertTrue(probe(self.profile, server.port)["remote_ok"])
            self.assertEqual(len(server.nonces), 4)
            self.assertEqual(len(set(server.nonces)), 4)
            (self.base / "agent" / "token.txt").unlink()
            private_new_file(self.base / "agent" / "token.txt", secrets.token_urlsafe(48).encode())
            self.assertFalse(probe(self.profile, server.port)["local_ok"])
        finally: server.close()

    def test_unreachable_roundtrip_distinguished_from_agent_down(self):
        server = SignedAgent(self.secret)
        self.profile["health"]["local_agent_port"] = server.port
        self.profile["timing"]["probe_timeout_seconds"] = 1
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); unused = s.getsockname()[1]
        try:
            result = probe(self.profile, unused)
            self.assertTrue(result["local_ok"]); self.assertFalse(result["remote_ok"])
            server.available = False
            self.assertFalse(probe(self.profile, unused)["local_ok"])
        finally: server.close()

    def test_receipt_config_drift_blocks_direct_logon(self):
        task = self.base / "state" / "task-scheduler"
        private_staging(task.parent, "task-fixture-").rename(task)
        write_json(task / "receipt.json", {"schema_version": 1, "status": "installed", "config": {"path": "wrong", "sha256": "wrong"}})
        with self.assertRaises(RuntimeErrorSafe):
            validate_installed_receipt(self.profile, self.base / "profile.json", "0" * 64)

    def test_exact_creation_time_prevents_pid_only_kill(self):
        child = OwnedProcess([sys.executable, "-I", "-c", "import time;time.sleep(30)"])
        try:
            identity = child.identity
            altered = {**identity, "created": str(int(identity["created"]) + 1)}
            self.assertFalse(terminate_identity(altered))
            self.assertTrue(identity_alive(identity))
        finally: child.close()
        self.assertFalse(identity_alive(identity))


if __name__ == "__main__":
    unittest.main()
