#!/usr/bin/env python3
"""Real owned-process faults, with optional actual OpenSSH/HMAC integration.

No adapter, firewall, real sleep, installed task, live SSH connection or Agent
is changed. --exe runs every supervisor child through the frozen application
with an empty PATH. The Python interpreter running this test is only a harness.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from agents.windows.tunnel_process import OwnedProcess, identity_alive, process_identity, terminate_identity
from agents.windows.tunnel_runtime import read_json, write_json
from installers.safe_files import private_new_file, private_permissions, private_staging
from test_tunnel_recovery import SignedAgent

_STAGE = "initializing"
_STARTED = time.monotonic()


def trace(stage):
    global _STAGE
    _STAGE = stage
    print(json.dumps({"stage": stage, "elapsed_seconds": round(time.monotonic() - _STARTED, 3)}), file=sys.stderr, flush=True)


def wait_for(predicate, label, seconds=25):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(.15)
    raise AssertionError("deadline: " + label)


def suspend(identity, paused=True):
    if not identity_alive(identity):
        raise AssertionError("fixture process not alive")
    if os.name == "nt":
        from agents.windows.tunnel_process import _win, _created, _image
        api = _win(); handle = api.OpenProcess(0x1800, False, identity["pid"])
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if _created(api, handle) != identity["created"] or _image(api, handle) != identity["image"]:
                raise AssertionError("fixture process identity changed")
            native = ctypes.WinDLL("ntdll")
            action = native.NtSuspendProcess if paused else native.NtResumeProcess
            action.argtypes = [ctypes.c_void_p]
            action.restype = ctypes.c_long
            if action(handle) != 0:
                raise AssertionError("fixture suspend/resume failed")
        finally:
            api.CloseHandle(handle)
    else:
        fd = os.pidfd_open(identity["pid"])
        try:
            if process_identity(identity["pid"]) != identity:
                raise AssertionError("fixture process identity changed")
            signal.pidfd_send_signal(fd, signal.SIGSTOP if paused else signal.SIGCONT)
        finally:
            os.close(fd)


class HandshakeBlackhole:
    """One ephemeral loopback listener; accepted sockets never complete SSH."""
    def __init__(self):
        self.listener = socket.socket(); self.listener.bind(("127.0.0.1", 0)); self.listener.listen()
        self.listener.settimeout(.2); self.port = self.listener.getsockname()[1]
        self.stop = threading.Event(); self.clients = []
        self.thread = threading.Thread(target=self.accept, daemon=True); self.thread.start()

    def accept(self):
        while not self.stop.is_set():
            try:
                client, _ = self.listener.accept()
                self.clients.append(client)
                client.sendall(b"SSH-2.0-BLAZAR-ISOLATED-FAULT\r\n")
            except socket.timeout:
                continue
            except OSError:
                return

    def close(self):
        self.stop.set(); self.listener.close(); self.thread.join(2)
        for client in self.clients:
            client.close()


class Harness:
    def __init__(self, exe=None):
        self.base = private_staging(Path(tempfile.gettempdir()).resolve(), "blazar-tunnel-fault-")
        self.state = private_staging(self.base, "state-")
        self.agent_dir = private_staging(self.base, "agent-")
        self.empty = self.base / "empty-path"; self.empty.mkdir(mode=0o700)
        self.config = self.base / "profile.json"
        self.secret = secrets.token_urlsafe(48)
        private_new_file(self.agent_dir / "token.txt", self.secret.encode())
        self.agent = SignedAgent(self.secret)
        self.blackhole = HandshakeBlackhole()
        self.guards = []
        self.ssh = shutil.which("ssh")
        if not self.ssh:
            raise AssertionError("real OpenSSH client required; not skipped")
        self.ssh = str(Path(self.ssh).resolve())
        self.executable = str(Path(exe).resolve()) if exe else None
        self.command = [self.executable, "--tunnel-supervisor"] if exe else [sys.executable, "-I", "-S", "-B", "-u", str(ROOT / "agents/windows/tunnel_runtime.py")]
        self.env = dict(os.environ)
        if exe:
            self.env["PATH"] = str(self.empty)
            self.env.pop("PYTHONPATH", None); self.env.pop("PYTHONHOME", None)
        ssh_config = self.base / "ssh_config"
        private_new_file(ssh_config, (f"Host fixture-direct\n HostName 127.0.0.1\n Port {self.blackhole.port}\n"
            f" IdentityFile {self.base / 'never-created-fixture-key'}\n IdentityAgent none\n"
            f" UserKnownHostsFile {self.base / 'never-created-fixture-known-hosts'}\n").encode())
        # Never use a product's 7000/2222/7100 ports, even in a fixture profile.
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0)); remote = unused.getsockname()[1]
        self.profile = {"schema_version": 1, "profile": "isolated-" + secrets.token_hex(6),
            "state_directory": str(self.state), "ssh": {"executable": self.ssh, "config_file": str(ssh_config),
            "routes": [{"name": "direct", "host": "fixture-direct"}],
            "reverse_forwards": [{"remote_port": remote, "local_port": self.agent.port}]},
            "health": {"mode": "hmac-v1", "agent_directory": str(self.agent_dir),
                       "local_agent_port": self.agent.port, "remote_agent_port": remote},
            "timing": {"tick_seconds": 1, "probe_timeout_seconds": 1, "probe_deadline_seconds": 4,
                "probe_interval_seconds": 1, "worker_timeout_seconds": 10, "guard_stale_seconds": 15,
                "failure_threshold": 2, "startup_grace_seconds": 2, "backoff_initial_seconds": 1,
                "backoff_max_seconds": 3, "stable_reset_seconds": 3, "attempts_per_minute": 12,
                "resume_gap_seconds": 5}}
        write_json(self.config, self.profile)

    def call(self, mode, timeout=20):
        result = subprocess.run([*self.command, mode, "--config", str(self.config)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env, timeout=timeout)
        lines = result.stdout.splitlines()
        if not lines:
            raise AssertionError("runtime returned no JSON for " + mode)
        value = json.loads(lines[-1])
        if result.returncode or value.get("ok") is False:
            raise AssertionError("runtime failure " + mode + ": " + value.get("code", "unknown"))
        if mode == "watchdog":
            # Check the REAL executable's adapter contract, not a mock receipt.
            assert value.get("state_directory") == str(self.state), "watchdog state_directory missing/mismatch"
            assert type(value.get("needs_start")) is bool
            assert type(value.get("needs_task_stop")) is bool
        return value

    def start(self):
        child = OwnedProcess([*self.command, "run", "--config", str(self.config)], env=self.env)
        self.guards.append(child)
        return child

    def state_value(self):
        try:
            return read_json(self.state / "state.json") or {}
        except (OSError, ValueError):
            return {}

    def live_state(self, *, previous_worker=None, previous_ssh=None, healthy=False):
        state = self.state_value()
        if not state.get("worker") or not state.get("ssh"):
            return None
        if previous_worker is not None and state["worker"] == previous_worker:
            return None
        if previous_ssh is not None and state["ssh"] == previous_ssh:
            return None
        if healthy and (state.get("status") != "healthy" or state.get("remote_ok") is not True):
            return None
        if not identity_alive(state["worker"]) or not identity_alive(state["ssh"]):
            return None
        return state

    def close(self):
        for guard in reversed(self.guards):
            with contextlib.suppress(Exception): guard.close()
        self.blackhole.close(); self.agent.close()
        # Task Scheduler can report stopped before the final Windows job
        # handles release their sharing locks. Retry only the fixture's
        # private directory on a transient sharing violation.
        deadline = time.monotonic() + 8
        while self.base.exists():
            try:
                shutil.rmtree(self.base)
            except PermissionError as error:
                if os.name != "nt" or getattr(error, "winerror", None) not in {32, 33} or time.monotonic() >= deadline:
                    raise
                time.sleep(.2)


def lifecycle(exe=None):
    trace("fixture_setup")
    h = Harness(exe)
    results = []
    try:
        trace("initial_guard_and_ssh")
        assert h.call("check")["health_mode"] == "hmac-v1"
        guard = h.start()
        state = wait_for(h.live_state, "initial worker and real SSH child")
        first_worker, first_ssh = state["worker"], state["ssh"]
        assert not h.call("status")["healthy"]  # A listener/process is insufficient.
        assert h.call("run")["action"] == "already_running"
        results.append("duplicate_controller_excluded")
        trace("dead_ssh_child")
        terminate_identity(first_ssh)
        state = wait_for(lambda: h.live_state(previous_ssh=first_ssh), "dead SSH child replacement")
        assert state["worker"] == first_worker
        events = [json.loads(line) for line in (h.state / "events.jsonl").read_text(
            encoding="utf-8-sig").splitlines() if line]
        exits = [row for row in events if row.get("event") == "ssh_exited"]
        assert exits and exits[-1].get("failed_route") in {
            r["name"] for r in h.profile["ssh"]["routes"]}
        assert type(exits[-1].get("exit_code")) is int
        results.append("dead_child_recovers_without_mutex_wedge")
        results.append("ssh_exit_records_actual_route_and_exit_code")
        trace("resume_scheduling_gap")
        before_gap = state
        suspend(before_gap["guard"])
        time.sleep(6)  # Scheduling-gap injection, not a real OS sleep.
        suspend(before_gap["guard"], paused=False)
        state = wait_for(lambda: h.live_state(previous_worker=before_gap["worker"]), "resume gap invalidates owned transport", 25)
        assert state["guard"] == before_gap["guard"] and not identity_alive(before_gap["worker"])
        results.append("resume_gap_recreates_owned_transport")
        first_worker = state["worker"]
        trace("hung_worker")
        suspend(first_worker)
        try:
            state = wait_for(lambda: h.live_state(previous_worker=first_worker), "hung worker replacement", 35)
        except AssertionError:
            # Only synthetic fixture state, never profile credentials or raw subprocess output.
            latest = h.state_value()
            events_file = h.state / "events.jsonl"
            recent = []
            if events_file.is_file():
                for line in events_file.read_text(encoding="utf-8").splitlines()[-24:]:
                    event = json.loads(line)
                    recent.append({k: event[k] for k in ("event","status","route") if k in event})
            print(json.dumps({"fixture_timeout": "hung_worker", "state": {k: latest.get(k) for k in ("status","reason","local_ok","remote_ok","failures","next_attempt")},
                "guard_alive": bool(latest.get("guard") and identity_alive(latest["guard"])),
                "worker_alive": bool(latest.get("worker") and identity_alive(latest["worker"])),
                "worker_changed": latest.get("worker") != first_worker,
                "old_worker_alive": identity_alive(first_worker),
                "guard_exit": guard.poll(), "events": recent}), file=sys.stderr, flush=True)
            raise
        assert not identity_alive(first_worker)
        results.append("hung_worker_job_replaced")
        current_worker = state["worker"]
        trace("guard_identity_and_hang")
        suspend(state["guard"])
        saved = h.state_value()
        altered = json.loads(json.dumps(saved)); altered["guard"]["created"] = str(int(altered["guard"]["created"]) + 1)
        write_json(h.state / "state.json", altered)
        mismatch = h.call("watchdog")
        assert not mismatch["needs_start"] and identity_alive(saved["guard"])
        results.append("creation_time_mismatch_never_kills")
        write_json(h.state / "state.json", saved)
        wait_for(lambda: time.monotonic() - saved["heartbeat_monotonic"] > 16, "stale guard deadline", 20)
        recovery = h.call("watchdog")
        assert recovery["action"] == "guard_recovered" and recovery["needs_start"]
        wait_for(lambda: not identity_alive(current_worker), "guard death closes worker job", 8)
        if os.name == "nt":
            wait_for(lambda: guard.active_count() == 0, "all Windows job descendants gone", 8)
        results.append("hung_guard_watchdog_and_job_cleanup")
        trace("abandoned_lock")
        replacement = h.start()
        fresh = wait_for(h.live_state, "new guard after abandoned lock")
        assert fresh["guard"] != saved["guard"]
        results.append("abandoned_os_lock_reacquired")
        trace("pre_state_startup_stall")
        suspend(fresh["guard"])
        (h.state / "state.json").unlink()  # Exact isolated state, emulate pre-first-write stall.
        first = h.call("watchdog")
        assert first["action"] == "guard_starting"
        observed = time.monotonic()
        wait_for(lambda: time.monotonic() - observed > 16, "startup stall observation", 20)
        fallback = h.call("watchdog")
        assert fallback["action"] == "guard_startup_stale" and fallback["needs_task_stop"]
        assert identity_alive(fresh["guard"])
        # Task Scheduler wrapper separately verifies its registered task and
        # Stop() action. Here only this harness-owned job models that boundary.
        replacement.close()
        assert h.call("watchdog")["needs_start"]
        results.append("pre_state_stall_requests_exact_task_recovery")
        # A drip response evades per-read socket timeouts; the worker deadline
        # must still kill its owned probe without freezing its heartbeat.
        trace("drip_probe_deadline")
        h.agent.drip = True
        h.start()
        stalled = wait_for(lambda: (s if (s := h.state_value()).get("reason") == "probe_deadline" else None), "bounded drip probe", 20)
        old_stamp = stalled["heartbeat_monotonic"]
        wait_for(lambda: h.state_value().get("heartbeat_monotonic", 0) > old_stamp + 1, "guard alive after drip", 5)
        results.append("drip_probe_hard_deadline")
        trace("lifecycle_passed")
        return {"ok": True, "suite": "native_lifecycle", "platform": sys.platform,
                "runtime": "frozen" if exe else "source", "empty_path": bool(exe), "checks": results,
                "physical_network_or_sleep_changed": False, "installed_tasks_changed": False}
    finally:
        h.close()


def openssh(fixture_path, exe=None):
    if os.name == "nt":
        raise AssertionError("OpenSSH server fixture is Unix-only; native Windows lifecycle is a separate required suite")
    spec = importlib.util.spec_from_file_location("blazar_ssh_fault_fixture", fixture_path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    h = Harness(exe)
    results = []
    try:
        with module.OpenSSHFixture(agent_port=h.agent.port) as fixture:
            private_permissions(fixture.client_config)
            h.profile["ssh"].update(config_file=str(fixture.client_config), routes=[
                {"name": "fault", "host": "fixture-fault"}, {"name": "direct", "host": "fixture-direct"}],
                reverse_forwards=[{"remote_port": fixture.remote_a, "local_port": h.agent.port}])
            h.profile["health"]["remote_agent_port"] = fixture.remote_a
            write_json(h.config, h.profile)
            h.start()
            initial = wait_for(lambda: h.live_state(healthy=True), "fresh HMAC over actual -L/-R OpenSSH", 30)
            assert h.call("status")["healthy"]
            results.append("fresh_signed_full_roundtrip")
            # Keep an independent profile/key/port alive across all faults.
            unrelated = fixture.spawn([fixture.ssh, "-F", str(fixture.client_config), "-N", "-T",
                "-R", f"127.0.0.1:{fixture.remote_b}:127.0.0.1:{h.agent.port}", "fixture-unrelated"], "unrelated-supervisor")
            from agents.windows.agent_channel import AgentChannelClient
            client = AgentChannelClient(h.secret)
            wait_for(lambda: _signed_ok(client, fixture.remote_b), "unrelated tunnel", 10)
            fixture.proxy.drop.set()
            started = time.monotonic()
            changed = wait_for(lambda: h.live_state(previous_ssh=initial["ssh"], healthy=True), "blackhole recovery through configured alternate route", 55)
            assert changed["route"] == "direct"
            assert _signed_ok(client, fixture.remote_b) and unrelated.poll() is None
            results.append("blackhole_recovery_and_unrelated_tunnel_untouched")
            seconds = round(time.monotonic() - started, 3)
            h.agent.available = False
            wait_for(lambda: h.state_value().get("status") == "agent_unavailable", "local Agent outage", 8)
            no_churn = h.state_value()["ssh"]
            time.sleep(3)
            assert h.state_value()["ssh"] == no_churn
            h.agent.available = True
            wait_for(lambda: h.live_state(healthy=True), "Agent restored without SSH cycling", 12)
            assert h.state_value()["ssh"] == no_churn
            results.append("local_agent_outage_does_not_cycle_ssh")
            assert len(h.agent.nonces) == len(set(h.agent.nonces))
            return {"ok": True, "suite": "real_openssh_hmac", "checks": results,
                    "blackhole_recovery_seconds": seconds, "fresh_nonce_count": len(h.agent.nonces),
                    "production_services_changed": False}
    finally:
        h.close()


def _signed_ok(client, port):
    try:
        return client.request_json(f"http://127.0.0.1:{port}/health", timeout=1).get("ok") is True
    except Exception:
        return False



def task_scheduler(exe, quiet_launcher=None, installer_path=None):
    """Real frozen runtime + real registered watchdog, isolated ports/profile."""
    if os.name != "nt" or not exe:
        raise AssertionError("Windows frozen executable required")
    exe = Path(exe).resolve()
    installer = Path(installer_path).resolve() if installer_path else exe.parent / "_internal/installers/install-tunnel.ps1"
    assert installer.is_file()
    h = Harness(str(exe))
    powershell = str(Path(os.environ["WINDIR"]) / "System32/WindowsPowerShell/v1.0/powershell.exe")
    receipt = h.state / "task-scheduler/receipt.json"
    log = h.state / "task-scheduler/watchdog.jsonl"
    installed = False
    checks = []

    def ps_quote(value):
        return "'" + str(value).replace("'", "''") + "'"

    def ps(command, timeout=25):
        command = "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); " + command
        result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", command],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        if result.returncode:
            raise AssertionError("scheduler fixture command failed: " +
                                 (result.stdout + result.stderr).decode("utf-8", "replace")[-600:])
        return result.stdout.decode("utf-8", "replace")

    def install_mode(mode, *pairs):
        command = "& " + ps_quote(installer) + " -Mode " + mode
        for k, v in pairs:
            command += " -" + k + " " + ps_quote(v)
        result = json.loads(ps(command).splitlines()[-1])
        assert result["ok"], str(result.get("code", "installer rejected"))
        return result

    def guard(previous=None):
        value = h.state_value().get("guard")
        return value if value and value != previous and identity_alive(value) else None

    def events():
        if not log.exists(): return []
        try:
            return [json.loads(line) for line in log.read_text(encoding="utf-8-sig").splitlines() if line]
        except (OSError, ValueError): return []

    def watch(name, expected_event, previous_count):
        ps("Start-ScheduledTask -TaskPath '\\' -TaskName " + ps_quote(name))
        event = wait_for(lambda: next((v for v in events()[previous_count:]
                                       if v.get("event") in {expected_event, "failed_closed"}), None),
                         "native watchdog event", 23)
        assert event["event"] == expected_event, "watchdog failed: " + str(event.get("code"))
        wait_for(lambda: ps("(Get-ScheduledTask -TaskPath '\\' -TaskName " +
                           ps_quote(name) + ").State.ToString()").strip() != "Running",
                 "watchdog task completion", 12)
        assert ps("(Get-ScheduledTaskInfo -TaskPath '\\' -TaskName " +
                  ps_quote(name) + ").LastTaskResult").strip() == "0"
        return event

    try:
        trace("native_frozen_install")
        options = [("Config", h.config), ("RuntimePath", exe)]
        if quiet_launcher:
            import hashlib
            quiet = Path(quiet_launcher).resolve(strict=True)
            with quiet.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            options.extend([("QuietLauncher", quiet), ("QuietLauncherSha256", digest)])
        install_mode("Preflight", *options)
        result = install_mode("Install", *options)
        if quiet_launcher:
            installed = True
            saved = json.loads(receipt.read_text(encoding="utf-8-sig"))
            assert Path(saved["tasks"]["watchdog"]["executable"]).name == "tunnel-watchdog-quiet.exe"
            assert saved["tasks"]["watchdog"]["arguments"] == "--watchdog"
            assert any(row["sha256"] == digest and row["private"] for row in saved["files"]
                       if Path(row["path"]).name == "tunnel-watchdog-quiet.exe")
            checks.append("quiet_launcher_pinned_and_selected")
        installed = True
        assert result["run_task"].startswith("BLAZAR-Tunnel-" + h.profile["profile"] + "-")
        first = wait_for(guard, "native scheduled guard started", 15)
        name = result["watchdog_task"]
        trace("native_frozen_watchdog_healthy")
        before = len(events())
        event = watch(name, "runtime_checked", before)
        assert event["code"] == "guard_healthy"
        assert guard() == first
        checks.append("real_frozen_watchdog_keeps_healthy_guard")
        trace("native_frozen_watchdog_missing")
        # terminate_identity verifies the identity and waits on its retained
        # native handle. Querying the image again during teardown can race
        # Windows process exit (ERROR_ACCESS_DENIED is not proof of death).
        assert terminate_identity(first, timeout=5), "fixture guard termination unconfirmed"
        wait_for(lambda: ps("(Get-ScheduledTask -TaskPath '\\' -TaskName " +
                           ps_quote(result["run_task"]) + ").State.ToString()").strip() != "Running",
                 "fixture run task stopped", 8)
        before = len(events())
        event = watch(name, "run_task_requested", before)
        assert event["code"] in {"start_required", "guard_recovered"}
        second = wait_for(lambda: guard(first), "native watchdog restarted real guard", 15)
        assert second != first
        checks.append("real_frozen_watchdog_restarts_missing_guard")
        trace("native_frozen_cleanup")
        # Keep a verified observation-only handle across removal. Do not
        # re-open a disappearing PID or treat query errors as proof of exit.
        from agents.windows.tunnel_process import _win, _created, _image
        api = _win()
        handle = api.OpenProcess(0x101000, False, second["pid"])
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            assert api.WaitForSingleObject(handle, 0) == 258
            assert _created(api, handle) == second["created"]
            assert _image(api, handle) == second["image"]
            install_mode("Remove", ("Receipt", receipt))
            installed = False
            assert api.WaitForSingleObject(handle, 8000) == 0, "removed fixture guard exit unconfirmed"
        finally:
            api.CloseHandle(handle)
        return {"ok": True, "suite": "native_frozen_scheduler", "checks": checks,
                "production_services_changed": False, "tasks_removed": True}
    finally:
        if installed or receipt.exists():
            install_mode("Remove", ("Receipt", receipt))
        h.close()



def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", help="frozen EXE; supervisor children run with empty PATH")
    parser.add_argument("--openssh-fixture", help="path to sibling smoke_tunnel_server.py")
    parser.add_argument("--task-scheduler", action="store_true", help="isolated native Windows scheduler with real frozen runtime")
    parser.add_argument("--quiet-launcher", help="Reviewed GUI launcher for an isolated scheduler fixture")
    parser.add_argument("--installer", help="Separate reviewed installer path for a scheduler fixture")
    args = parser.parse_args()
    started = time.monotonic()
    try:
        result = task_scheduler(args.exe, args.quiet_launcher, args.installer) if args.task_scheduler else (openssh(args.openssh_fixture, args.exe) if args.openssh_fixture else lifecycle(args.exe))
        result["elapsed_seconds"] = round(time.monotonic() - started, 3)
        print(json.dumps(result, sort_keys=True), flush=True)
        return 0
    except Exception as error:
        print(json.dumps({"ok": False, "suite": "recovery", "error_type": type(error).__name__,
                          "detail": str(error), "error_code": getattr(error, "code", None),
                          "errno": getattr(error, "errno", None), "winerror": getattr(error, "winerror", None),
                          "stage": _STAGE, "frames": [{"file": Path(f.filename).name, "function": f.name, "line": f.lineno}
                              for f in traceback.extract_tb(error.__traceback__)],
                          "elapsed_seconds": round(time.monotonic() - started, 3)}), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
