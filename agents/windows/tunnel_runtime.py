"""Profile-scoped reverse SSH recovery, usable from source or the portable EXE.

The guard owns an OS lock and a worker Job Object. The worker owns SSH and
bounded HMAC probe jobs. The external Task Scheduler watchdog only returns a
decision; it never launches a long-lived child inside its short-lived task.
"""
from __future__ import annotations

import argparse
from collections import deque
import contextlib
import ctypes
import hashlib
import json
import os
from pathlib import Path
import queue
import random
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import threading
import time

if not getattr(sys, "frozen", False):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agents.windows.tunnel_policy import (PROTOCOL, VERSION, GapDetector, WorkerRestartPolicy,
    RetryPolicy, ProbeFailureWindow, profile_digest, ssh_arguments, validate_profile)
from agents.windows.tunnel_process import (LockBusy, OwnedProcess, ProfileLock,
    identity_alive, process_identity, terminate_identity, valid_identity)
from installers.safe_files import (InstallError, no_links, private_new_file,
    read_regular)

MAX_JSON = 65536
_RUN = re.compile(r"[0-9a-f]{32}\Z")
_STOP = False


class RuntimeErrorSafe(Exception):
    """Only a fixed public error code crosses the runtime boundary."""


def _stop(*_):
    global _STOP
    _STOP = True


def emit(value):
    print(json.dumps(value, separators=(",", ":"), sort_keys=True), flush=True)


def fixed_local(path):
    path = Path(path)
    no_links(path)
    if not path.is_absolute() or str(path).startswith(("\\\\", "//")):
        raise RuntimeErrorSafe("LOCAL_PATH_REQUIRED")
    if os.name == "nt":
        api = ctypes.WinDLL("kernel32", use_last_error=True)
        api.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
        api.GetDriveTypeW.restype = ctypes.c_uint
        if api.GetDriveTypeW(path.anchor) != 3:  # DRIVE_FIXED, not a mapped drive.
            raise RuntimeErrorSafe("FIXED_LOCAL_DRIVE_REQUIRED")
    return path


def private_directory(path, *, missing=False):
    path = fixed_local(path)
    if not path.exists():
        if missing:
            return False
        raise RuntimeErrorSafe("STATE_DIRECTORY_MISSING")
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode):
        raise RuntimeErrorSafe("PRIVATE_DIRECTORY_REQUIRED")
    if os.name == "nt":
        from installers.safe_files import _assert_private_handle, _windows_api
        _, kernel = _windows_api()
        handle = kernel.CreateFileW(str(path), 0x00020000, 7, None, 3, 0x02200000, None)
        if handle is None or handle == ctypes.c_void_p(-1).value:
            raise RuntimeErrorSafe("PRIVATE_DIRECTORY_UNVERIFIED")
        try:
            _assert_private_handle(handle)
        finally:
            kernel.CloseHandle(handle)
    elif info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeErrorSafe("PRIVATE_DIRECTORY_REQUIRED")
    return True


# A dedicated owner-controlled SSH config can select transports and keys, but
# cannot add forwards, execute Match/LocalCommand, or import an unreviewed file.
# ProxyCommand/ProxyJump are explicit route configuration; their descendants
# remain in the same owned Job Object. No ssh -G / Match exec preflight occurs.
SSH_DIRECTIVES = set("""host hostname user port identityfile certificatefile
identitiesonly identityagent userknownhostsfile globalknownhostsfile
hostkeyalias stricthostkeychecking checkhostip updatehostkeys hashknownhosts
verifyhostkeydns proxycommand proxyjump proxyusefdpass addressfamily bindaddress
bindinterface canonicalizehostname canonicaldomains canonicalizefallbacklocal
canonicalizemaxdots canonicalizepermittedcnames batchmode
passwordauthentication kbdinteractiveauthentication pubkeyauthentication
preferredauthentications gssapiauthentication hostbasedauthentication
connecttimeout connectionattempts serveraliveinterval serveralivecountmax
tcpkeepalive ipqos compression ciphers macs kexalgorithms hostkeyalgorithms
pubkeyacceptedalgorithms pubkeyacceptedkeytypes rekeylimit loglevel
requesttty sessiontype controlmaster controlpath controlpersist
forwardagent forwardx11 forwardx11trusted exitonforwardfailure
numberofpasswordprompts addkeystoagent visualhostkey escapechar""".split())


def validate_ssh_config(path):
    data = read_regular(fixed_local(path), MAX_JSON, private=True)
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError:
        raise RuntimeErrorSafe("SSH_CONFIG_ENCODING") from None
    host_seen = False
    global_strict = False
    weak_host_pin = False
    has_jump = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = re.split(r"[\s=]+", stripped, maxsplit=1)
        keyword = parts[0].lower()
        if keyword not in SSH_DIRECTIVES or len(stripped) > 8192:
            raise RuntimeErrorSafe("SSH_CONFIG_UNREVIEWED_DIRECTIVE")
        value = parts[1].split("#", 1)[0].strip().strip('"').lower() if len(parts) == 2 else ""
        if keyword == "host":
            host_seen = True
        elif keyword == "stricthostkeychecking":
            weak_host_pin = weak_host_pin or value != "yes"
            global_strict = global_strict or (not host_seen and value == "yes")
        elif keyword == "proxyjump" and value != "none":
            has_jump = True
    # OpenSSH starts another ssh client for ProxyJump; command-line -o flags
    # are not a host-pin policy for that subprocess. Its shared -F must have an
    # unconditional strict pin before the first Host block, with no weak pin.
    if has_jump and (not global_strict or weak_host_pin):
        raise RuntimeErrorSafe("PROXY_HOST_PIN_REQUIRED")


def load_profile(path, *, missing_state=False):
    path = fixed_local(path)
    raw = read_regular(path, MAX_JSON, private=True)
    try:
        profile = validate_profile(json.loads(raw.decode("utf-8-sig")))
    except (ValueError, UnicodeError, TypeError):
        raise RuntimeErrorSafe("PROFILE_INVALID") from None
    exists = private_directory(profile["state_directory"], missing=missing_state)
    executable = fixed_local(profile["ssh"]["executable"])
    if not executable.is_file():
        raise RuntimeErrorSafe("SSH_EXECUTABLE_MISSING")
    validate_ssh_config(profile["ssh"]["config_file"])
    if profile["health"]["mode"] == "hmac-v1":
        base = fixed_local(profile["health"]["agent_directory"])
        # Check the opened token's private ACL before the established loader
        # reads it. The token never enters argv, state, stdout or diagnostics.
        read_regular(base / "token.txt", 1024, private=True)
        from agents.windows.agent_settings import read_pairing
        if not read_pairing(base):
            raise RuntimeErrorSafe("AGENT_PAIRING_REQUIRED")
    return profile, hashlib.sha256(raw).hexdigest(), exists


def common(profile):
    return {"protocol": PROTOCOL, "runtime_version": VERSION,
            "profile": profile["profile"], "profile_digest": profile_digest(profile)}


def _state_io(operation):
    """Bound Windows sharing races without weakening private-file checks.

    External readers/indexers can briefly deny replacement of a state file.
    Retry only native ACCESS_DENIED/SHARING_VIOLATION for at most half a second.
    FILE_NOT_PRIVATE and all other policy errors fail immediately; a persistent
    OS denial remains a failure.
    """
    deadline = time.monotonic() + .5
    while True:
        try:
            return operation()
        except (OSError, InstallError) as error:
            code = ctypes.get_last_error() if os.name == "nt" and isinstance(error, InstallError) else getattr(error, "winerror", None)
            allowed = (not isinstance(error, InstallError) or error.code == "FILE_OPEN_FAILED")
            if os.name != "nt" or not allowed or code not in {5, 32, 33} or time.monotonic() >= deadline:
                raise
            time.sleep(.01)


def _state_bytes(path):
    """Read an immutable snapshot while its private pathname may be replaced.

    Credential/configuration readers retain their stricter no-delete rules.
    State snapshots allow DELETE sharing, but never concurrent in-place writes.
    An already opened, owner-validated regular file may have zero links after
    atomic replacement; more than one link is still rejected.
    """
    path = fixed_local(path)
    if os.name == "nt":
        import msvcrt
        from installers.safe_files import _assert_private_handle, _windows_api
        _, kernel = _windows_api()
        handle = kernel.CreateFileW(str(path), 0x80000000, 1 | 4, None, 3, 0x00200080, None)
        if handle is None or handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            _assert_private_handle(handle)
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
            handle = None
        finally:
            if handle is not None:
                kernel.CloseHandle(handle)
    else:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
                or info.st_nlink not in {0, 1}):
            raise InstallError("FILE_NOT_PRIVATE", "Private regular state snapshot required.")
        if os.name != "nt" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise InstallError("FILE_NOT_PRIVATE", "Private owner state snapshot required.")
        data = stream.read(MAX_JSON + 1)
    if len(data) > MAX_JSON:
        raise RuntimeErrorSafe("STATE_TOO_LARGE")
    return data


def read_json(path, *, absent=None):
    try:
        return json.loads(_state_io(lambda: _state_bytes(path)))
    except FileNotFoundError:
        return absent
    except InstallError as error:
        # Windows safe_files intentionally hides OS details; distinguish a
        # genuinely absent file without accepting a foreign/unreadable file.
        if error.code == "FILE_OPEN_FAILED" and not Path(path).exists():
            return absent
        raise


def write_json(path, value):
    path = Path(path); no_links(path)
    data = (json.dumps(value, separators=(",", ":"), sort_keys=True) + "\n").encode()
    if len(data) > MAX_JSON:
        raise RuntimeErrorSafe("STATE_TOO_LARGE")
    if path.exists():
        _state_io(lambda: _state_bytes(path))
    temporary = path.parent / ("." + path.name + "." + secrets.token_hex(8))
    private_new_file(temporary, data)
    try:
        _state_io(lambda: os.replace(temporary, path))
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()


class Events:
    def __init__(self, directory):
        self.path = Path(directory) / "events.jsonl"
        self.last = None

    def record(self, event, **fields):
        # Callers supply only fixed enums, numbers and process identities.
        marker = (event, json.dumps(fields, sort_keys=True))
        if marker == self.last:
            return
        self.last = marker
        entry = {"utc": time.time(), "event": event, **fields}
        data = (json.dumps(entry, separators=(",", ":"), sort_keys=True) + "\n").encode()
        if self.path.exists():
            old = read_regular(self.path, 1048576 + 4096, private=True)
            if len(old) + len(data) > 1048576:
                backup = self.path.with_suffix(".jsonl.1")
                no_links(backup)
                if backup.exists():
                    read_regular(backup, 1048576 + 4096, private=True)
                os.replace(self.path, backup)
                private_new_file(self.path, data)
                return
            # Only guard writes; an append handle is kept for one bounded write.
            with self.path.open("ab", buffering=0) as stream:
                stream.write(data)
        else:
            private_new_file(self.path, data)


def self_command():
    if getattr(sys, "frozen", False):
        return [sys.executable, "--tunnel-supervisor"]
    return [sys.executable, "-I", "-S", "-B", "-u", str(Path(__file__).resolve())]


def _pump(stream, target, kind):
    try:
        while True:
            line = stream.readline(8193)
            if not line:
                return
            if len(line) > 8192 or not line.endswith(b"\n"):
                continue
            try:
                target.put_nowait((kind, line))
            except queue.Full:
                pass
    except (OSError, ValueError):
        return


def drain(process, kind="stdout"):
    output = queue.Queue(maxsize=64)
    stream = getattr(process.proc, kind)
    threading.Thread(target=_pump, args=(stream, output, kind), daemon=True).start()
    return output


def messages(output):
    for _ in range(64):
        try:
            _, line = output.get_nowait()
        except queue.Empty:
            break
        try:
            value = json.loads(line)
        except (ValueError, UnicodeError):
            continue
        if isinstance(value, dict):
            yield value


def allocate_probe(profile):
    requested = profile["health"].get("probe_bind_port", 0)
    with socket.socket() as listener:
        if os.name == "nt":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", requested))
        return listener.getsockname()[1]


def probe_error(exc):
    """Fixed labels only. Never copy URL, headers, secret or exception text."""
    from agents.windows.agent_channel import ChannelError
    import urllib.error
    seen = set()
    todo = [exc]
    while todo and len(seen) < 12:
        e = todo.pop()
        if not isinstance(e, BaseException) or id(e) in seen:
            continue
        seen.add(id(e))
        if isinstance(e, TimeoutError):
            return "timeout"
        if isinstance(e, ConnectionRefusedError):
            return "refused"
        if isinstance(e, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return "connection_lost"
        if isinstance(e, ChannelError):
            if e.code.startswith(("Agent channel authentication failed",
                                  "Agent channel discovery failed")):
                return "authentication_failed"
        if isinstance(e, RuntimeErrorSafe) and str(e) in ("AGENT_RESPONSE_INVALID", "AGENT_EPOCH_MISMATCH"):
            return "invalid_response"
        todo.extend((e.__cause__, e.__context__))
        if isinstance(e, urllib.error.URLError):
            todo.append(e.reason)
    return "unavailable"


PROBE_PHASES = {"local", "remote", "local_recheck", "roundtrip", "unknown"}
PROBE_CODES = {"verified", "timeout", "refused", "connection_lost",
               "authentication_failed", "invalid_response", "unavailable",
               "deadline", "probe_exited"}


def safe_probe_diagnostic(value):
    if not isinstance(value, dict):
        return None
    if (not isinstance(value.get("phase"),str) or not isinstance(value.get("code"),str) or
            value["phase"] not in PROBE_PHASES or value["code"] not in PROBE_CODES):
        return None
    result = {"phase": value["phase"], "code": value["code"]}
    for key in ("local_ms", "remote_ms", "recheck_ms", "elapsed_ms"):
        n = value.get(key)
        if type(n) is int and 0 <= n <= 3600000:
            result[key] = n
    return result


def probe(profile, remote_port=None, progress=None):
    from agents.windows.agent_channel import AgentChannelClient
    from agents.windows.agent_settings import read_pairing
    started = time.monotonic()
    durations = {}
    phase = "local"
    def result(local, remote, reason, code, where):
        return {"local_ok": local, "remote_ok": remote, "reason": reason,
                "diagnostic": {"phase": where, "code": code, **durations,
                               "elapsed_ms": int((time.monotonic()-started)*1000)}}
    try:
        secret = read_pairing(Path(profile["health"]["agent_directory"]))
        client = AgentChannelClient(secret)
    except Exception as exc:
        return result(False, False, "agent_unavailable", probe_error(exc), phase)
    timeout = profile["timing"]["probe_timeout_seconds"]

    def request(port, label):
        t = time.monotonic()
        try:
            health = client.request_json(f"http://127.0.0.1:{port}/health", timeout=timeout)
            if (not isinstance(health, dict) or health.get("ok") is not True or
                    health.get("agent") != "blazar-windows-executor"):
                raise RuntimeErrorSafe("AGENT_RESPONSE_INVALID")
            return health.get("channel", {}).get("epoch")
        finally:
            durations[label+"_ms"] = int((time.monotonic()-t)*1000)

    try:
        local_epoch = request(profile["health"]["local_agent_port"], "local")
    except Exception as exc:
        return result(False, False, "agent_unavailable", probe_error(exc), phase)
    if remote_port is None:
        return result(True, False, "local_verified", "verified", phase)
    if progress is not None:
        progress({"partial": True, "local_ok": True, "local_ms": durations["local_ms"]})
    phase = "remote"
    try:
        remote_epoch = request(remote_port, "remote")
        if local_epoch != remote_epoch:
            phase = "local_recheck"
            if request(profile["health"]["local_agent_port"], "recheck") != remote_epoch:
                raise RuntimeErrorSafe("AGENT_EPOCH_MISMATCH")
        return result(True, True, "channel_verified", "verified", "roundtrip")
    except Exception as exc:
        # A failed fresh local recheck cannot certify that the current Agent is reachable.
        local_ok = phase != "local_recheck"
        return result(local_ok, False, "channel_unavailable" if local_ok else "agent_unavailable", probe_error(exc), phase)


def retry_load(profile):
    timing = profile["timing"]
    retry = RetryPolicy(timing, [r["name"] for r in profile["ssh"]["routes"]], profile["ssh"]["route"])
    saved = read_json(Path(profile["state_directory"]) / "retry.json")
    if saved is None:
        return retry
    if not isinstance(saved, dict) or saved.get("profile_digest") != profile_digest(profile):
        raise RuntimeErrorSafe("RETRY_STATE_INVALID")
    now, wall = time.monotonic(), time.time()
    # wall-minus-monotonic identifies a reboot and protects the minute budget
    # across process restarts. A large wall-clock change conservatively delays
    # one minute instead of allowing an immediate reconnect storm.
    try:
        if abs(saved["clock_offset"] - (wall - now)) > 5:
            retry.next_at = now + 60
            return retry
        attempts = saved["attempts"]
        if not isinstance(attempts, list) or len(attempts) > 12 or any(type(v) not in (int, float) or v > now + 2 for v in attempts):
            raise ValueError()
        retry.attempts = deque(v for v in attempts if 0 <= now - v < 60)
        retry.failures = max(0, min(20, int(saved["failures"])))
        retry.route_index = int(saved["route_index"]) % len(retry.routes)
        retry.next_at = min(now + timing["backoff_max_seconds"], float(saved["next_at"]))
    except (KeyError, ValueError, TypeError, OverflowError):
        raise RuntimeErrorSafe("RETRY_STATE_INVALID") from None
    return retry


def retry_save(profile, retry):
    write_json(Path(profile["state_directory"]) / "retry.json", {
        "profile_digest": profile_digest(profile), "clock_offset": time.time() - time.monotonic(),
        "attempts": list(retry.attempts), "failures": retry.failures,
        "route_index": retry.route_index, "next_at": retry.next_at})


def worker(profile, config_path, run_id, parent):
    if not _RUN.fullmatch(run_id or "") or not valid_identity(parent) or not identity_alive(parent):
        raise RuntimeErrorSafe("WORKER_OWNER_INVALID")
    timing = profile["timing"]
    retry = retry_load(profile)
    gap = GapDetector(timing["resume_gap_seconds"])
    ssh = probe_job = None
    probe_queue = None
    probe_started = ssh_started = 0.0
    probe_local = False
    probe_local_ms = None
    probe_port = None
    next_probe = 0.0
    failure_window = ProbeFailureWindow(timing)
    probe_sequence = 0
    probe_diagnostic = None
    status, reason, local_ok, remote_ok = "starting", "starting", False, False
    latest_local = 0.0
    failed_route = ssh_exit_code = None

    def close_probe():
        nonlocal probe_job, probe_queue
        if probe_job is not None:
            probe_job.close()
            probe_job = probe_queue = None

    def close_ssh(failed=True, *, preserve_route=False):
        nonlocal ssh, remote_ok, probe_port
        close_probe()
        if ssh is not None:
            ssh.close(); ssh = None
        remote_ok, probe_port = False, None
        failure_window.reset()
        if failed:
            retry.failed(time.monotonic(), random.random(), rotate=not preserve_route)
            retry_save(profile, retry)

    try:
        while not _STOP and identity_alive(parent):
            now = time.monotonic()
            if gap.observe(now, time.time()):
                close_ssh(False)
                retry.resumed(now); retry_save(profile, retry)
                local_ok = remote_ok = False
                status, reason, next_probe = "recovering", "resume_or_clock_gap", now
            exit_code = ssh.poll() if ssh is not None else None
            if exit_code is not None:
                # The retry policy can advance to another route during
                # close_ssh(). Record the route that actually exited first.
                failed_route, ssh_exit_code = retry.route, int(exit_code)
                close_ssh()
                status, reason, next_probe = "backoff", "ssh_exited", now
            if probe_job is not None:
                results = list(messages(probe_queue))
                probe_local = probe_local or any(v.get("partial") is True and v.get("local_ok") is True for v in results)
                for v in results:
                    if v.get("partial") is True and v.get("local_ok") is True:
                        probe_local_ms = v.get("local_ms")
                final = [v for v in results if v.get("partial") is not True]
                result = final[-1] if final else None
                expired = now - probe_started >= timing["probe_deadline_seconds"]
                exited = probe_job.poll() is not None
                if result is not None or expired or exited:
                    # Exit can race the pipe reader; allow its last bounded
                    # result one tick rather than accepting unsigned success.
                    if exited and result is None and not expired:
                        time.sleep(min(.05, timing["tick_seconds"]))
                        results = list(messages(probe_queue))
                        probe_local = probe_local or any(v.get("partial") is True and v.get("local_ok") is True for v in results)
                        for v in results:
                            if v.get("partial") is True and v.get("local_ok") is True:
                                probe_local_ms = v.get("local_ms")
                        final = [v for v in results if v.get("partial") is not True]
                        result = final[-1] if final else None
                    close_probe()
                    was_roundtrip = ssh is not None
                    local_ok = result.get("local_ok") is True if result is not None else probe_local
                    remote_ok = result is not None and local_ok and result.get("remote_ok") is True and was_roundtrip
                    if local_ok:
                        latest_local = now
                    diag = safe_probe_diagnostic(result.get("diagnostic")) if result is not None else None
                    if diag is None:
                        diag = safe_probe_diagnostic(dict(phase="remote" if probe_local else "unknown",
                              code="deadline" if expired else "probe_exited",
                              local_ms=probe_local_ms, elapsed_ms=int((now-probe_started)*1000)))
                    probe_diagnostic = diag
                    probe_sequence += 1
                    should_reconnect = failure_window.observe(now, local_ok=local_ok, remote_ok=remote_ok,
                        eligible=was_roundtrip and now-ssh_started >= timing["startup_grace_seconds"])
                    if remote_ok:
                        status, reason = "healthy", "channel_verified"
                        retry.healthy(now); retry_save(profile, retry)
                    elif not local_ok:
                        # Unknown hard-deadline outcomes do not prove an SSH
                        # fault. Wait for a fresh local result, without killing
                        # the Agent or repeatedly cycling the transport.
                        status, reason = "agent_unavailable", "probe_deadline" if expired else "agent_unavailable"
                        retry.healthy_since = None
                    elif ssh is not None:
                        status, reason = "checking", "channel_unavailable"
                        retry.healthy_since = None
                        if should_reconnect:
                            # A health-only failure on a previously verified
                            # route first reconnects that route. Real exits
                            # and failed new-route startups keep existing
                            # rotation/backoff behavior.
                            preserve = failure_window.verified
                            failed_route = retry.route
                            close_ssh(preserve_route=preserve)
                            status, reason = "backoff", "channel_failed"
                    next_probe = now + timing["probe_interval_seconds"]
            if ssh is None and retry.due(now):
                requires_local = profile["health"]["mode"] == "hmac-v1"
                if not requires_local or (local_ok and now - latest_local <= timing["probe_interval_seconds"] + timing["tick_seconds"] * 2):
                    close_probe()
                    probe_port = allocate_probe(profile) if requires_local else None
                    retry.started(now)
                    retry_save(profile, retry)  # Durable budget BEFORE a launch.
                    try:
                        ssh = OwnedProcess(ssh_arguments(profile, retry.route, probe_port), stdout=subprocess.DEVNULL)
                    except OSError:
                        retry.failed(now, random.random()); retry_save(profile, retry)
                        status, reason = "backoff", "ssh_start_failed"
                    else:
                        ssh_started = now
                        status, reason = "checking", "ssh_started"
                        next_probe = now + timing["tick_seconds"]
            if profile["health"]["mode"] == "transport-only":
                if ssh is not None:
                    status, reason = "transport_unverified", "authenticated_health_not_configured"
            elif probe_job is None and now >= next_probe:
                args = [*self_command(), "probe", "--config", str(config_path)]
                if ssh is not None:
                    args += ["--probe-port", str(probe_port)]
                probe_job = OwnedProcess(args)
                probe_queue = drain(probe_job)
                probe_started = now
                probe_local = False
                probe_local_ms = None
            emit({"run_id": run_id, "monotonic": time.monotonic(), "status": status,
                  "reason": reason, "local_ok": local_ok, "remote_ok": remote_ok,
                  "route": retry.route, "ssh": ssh.identity if ssh is not None else None,
                  "failures": failure_window.failures, "next_attempt": retry.next_at,
                  "probe_sequence": probe_sequence, "probe_diagnostic": probe_diagnostic,
                  "failed_route": failed_route if reason in ("ssh_exited", "channel_failed") else None,
                  "ssh_exit_code": ssh_exit_code if reason == "ssh_exited" else None})
            time.sleep(timing["tick_seconds"])
    finally:
        close_probe()
        if ssh is not None:
            ssh.close()
    return 0


WORKER_STATES = {"starting", "recovering", "backoff", "healthy", "agent_unavailable", "checking", "transport_unverified"}
WORKER_REASONS = {"starting", "resume_or_clock_gap", "ssh_exited", "channel_verified", "probe_deadline", "agent_unavailable", "channel_unavailable", "channel_failed", "ssh_start_failed", "ssh_started", "authenticated_health_not_configured"}


def run(profile, config_path, config_sha):
    validate_installed_receipt(profile, config_path, config_sha)
    state_dir = Path(profile["state_directory"])
    try:
        lock = ProfileLock(state_dir / "profile.lock").acquire()
    except LockBusy:
        emit({"ok": True, **common(profile), "action": "already_running"})
        return 0
    run_id, own = secrets.token_hex(16), process_identity()
    events = Events(state_dir)
    child = output = None
    probe_seen = 0
    restart = WorkerRestartPolicy(profile["timing"])
    state = {"schema_version": 1, **common(profile), "run_id": run_id, "guard": own,
             "status": "starting", "reason": "guard_started", "worker": None, "ssh": None,
             "local_ok": False, "remote_ok": False}
    gap = GapDetector(profile["timing"]["resume_gap_seconds"])
    try:
        events.record("guard_started", run_id=run_id, guard=own)
        while not _STOP:
            now = time.monotonic()
            resumed = gap.observe(now, time.time())
            if child is not None:
                # Buffered pre-gap heartbeats cannot certify post-gap health.
                for value in (() if resumed else messages(output)):
                    stamp = value.get("monotonic")
                    if (value.get("run_id") != run_id or type(stamp) not in (int, float)
                            or not 0 <= now - stamp <= profile["timing"]["worker_timeout_seconds"]
                            or value.get("status") not in WORKER_STATES or value.get("reason") not in WORKER_REASONS):
                        continue
                    restart.reported(stamp, value.get("status") == "healthy"
                                     and value.get("local_ok") is True
                                     and value.get("remote_ok") is True)
                    for key in ("status", "reason", "local_ok", "remote_ok", "route", "failures", "next_attempt"):
                        state[key] = value.get(key)
                    state["ssh"] = value.get("ssh") if valid_identity(value.get("ssh")) else None
                    seq = value.get("probe_sequence")
                    if type(seq) is int and seq > probe_seen:
                        probe_seen = seq
                        diag = safe_probe_diagnostic(value.get("probe_diagnostic"))
                        if diag is not None:
                            state["probe_diagnostic"] = diag
                            events.record("probe_result", sequence=seq, route=state.get("route"), **diag)
                    state["failed_route"] = None
                    state["ssh_exit_code"] = None
                    if state["reason"] == "ssh_exited":
                        failed = value.get("failed_route")
                        code = value.get("ssh_exit_code")
                        if failed in {r["name"] for r in profile["ssh"]["routes"]} and type(code) is int:
                            state["failed_route"], state["ssh_exit_code"] = failed, code
                        events.record("ssh_exited", status=state["status"], route=state.get("route"),
                                      failed_route=state["failed_route"], exit_code=state["ssh_exit_code"])
                    elif state["reason"] == "channel_failed":
                        failed = value.get("failed_route")
                        state["failed_route"] = failed if failed in {r["name"] for r in profile["ssh"]["routes"]} else None
                        events.record("channel_failed", status=state["status"], route=state.get("route"), failed_route=state["failed_route"])
                    else:
                        events.record(state["reason"], status=state["status"], route=state.get("route"))
                if resumed or child.poll() is not None or restart.stale(now):
                    why = "resume_or_clock_gap" if resumed else "worker_exited" if child.poll() is not None else "worker_heartbeat_stale"
                    startup = restart.seen_at is None
                    child.close(); child = output = None
                    delay = restart.stopped(time.monotonic(), why)
                    state.update(status="recovering", reason=why, worker=None, ssh=None, local_ok=False, remote_ok=False)
                    events.record(why, restart_delay_seconds=delay,
                                  startup=startup, consecutive_failures=restart.failures)
            if child is None and time.monotonic() >= restart.next_at:
                write_json(state_dir / "state.json", {**state, "heartbeat_monotonic": now, "heartbeat_utc": time.time()})
                child = OwnedProcess([*self_command(), "worker", "--config", str(config_path),
                                      "--run-id", run_id, "--parent", json.dumps(own, separators=(",", ":"))])
                output = drain(child)
                probe_seen = 0
                state.pop("probe_diagnostic", None)
                state["worker"] = child.identity
                restart.started(time.monotonic())
                events.record("worker_started", worker=child.identity)
            state.update(heartbeat_monotonic=time.monotonic(), heartbeat_utc=time.time())
            write_json(state_dir / "state.json", state)
            time.sleep(profile["timing"]["tick_seconds"])
    finally:
        if child is not None:
            child.close()
        state.update(status="stopped", reason="guard_stopped", worker=None, ssh=None,
                     local_ok=False, remote_ok=False, heartbeat_monotonic=time.monotonic(), heartbeat_utc=time.time())
        write_json(state_dir / "state.json", state)
        events.record("guard_stopped", run_id=run_id)
        lock.close()
    return 0


def _state(profile):
    value = read_json(Path(profile["state_directory"]) / "state.json")
    if value is None:
        return None
    if (not isinstance(value, dict) or value.get("schema_version") != 1
            or value.get("profile_digest") != profile_digest(profile)
            or value.get("profile") != profile["profile"] or not _RUN.fullmatch(value.get("run_id", ""))
            or not valid_identity(value.get("guard"))):
        raise RuntimeErrorSafe("STATE_IDENTITY_INVALID")
    return value


def freshness(profile, state):
    stamp = state.get("heartbeat_monotonic")
    wall = state.get("heartbeat_utc")
    if type(stamp) not in (int, float) or type(wall) not in (int, float):
        return False
    delta = time.monotonic() - stamp
    wall_delta = time.time() - wall
    return 0 <= delta <= profile["timing"]["guard_stale_seconds"] and -2 <= wall_delta <= profile["timing"]["guard_stale_seconds"]


def watchdog(profile):
    # Every successful watchdog decision carries the same pinned profile
    # identity, including the state path required by the Task Scheduler adapter.
    base = {"ok": True, **common(profile), "state_directory": profile["state_directory"],
            "needs_start": False, "needs_task_stop": False}
    directory = Path(profile["state_directory"])
    observation_path = directory / "startup-watch.json"

    def unverified_start():
        now, wall = time.monotonic(), time.time()
        observed = read_json(observation_path)
        if (not isinstance(observed, dict) or observed.get("profile_digest") != profile_digest(profile)
                or type(observed.get("first")) not in (int, float) or type(observed.get("wall")) not in (int, float)
                or now < observed["first"] or abs((wall - now) - (observed["wall"] - observed["first"])) > 5):
            observed = {"profile_digest": profile_digest(profile), "first": now, "wall": wall}
            write_json(observation_path, observed)
        if now - observed["first"] >= profile["timing"]["guard_stale_seconds"]:
            # Only the installed wrapper can recover this window: it owns the
            # immutable task receipt and may stop that exact registered task.
            # The CLI never guesses which PID holds an anonymous OS lock.
            return {**base, "action": "guard_startup_stale", "needs_task_stop": True}
        return {**base, "action": "guard_starting"}

    def clear_observation():
        if observation_path.exists():
            read_regular(observation_path, MAX_JSON, private=True)
            observation_path.unlink()
    try:
        recovery = ProfileLock(directory / "recovery.lock").acquire()
    except LockBusy:
        return {**base, "action": "recovery_busy"}
    try:
        try:
            with ProfileLock(directory / "profile.lock"):
                clear_observation()
                return {**base, "needs_start": True, "action": "start_required"}
        except LockBusy:
            pass
        state = _state(profile)
        if state is None:
            return unverified_start()
        guard = state["guard"]
        if guard["image"] != process_identity()["image"] or not identity_alive(guard):
            return unverified_start()
        clear_observation()
        if freshness(profile, state):
            return {**base, "action": "guard_healthy"}
        terminate_identity(guard, timeout=5)
        # Windows Job Object cleanup on guard exit kills its whole owned tree.
        # Recheck the OS lock, not filename existence or a stale PID record.
        with ProfileLock(directory / "profile.lock"):
            return {**base, "needs_start": True, "action": "guard_recovered"}
    finally:
        recovery.close()


def status(profile):
    state = _state(profile)
    if state is None:
        return {"ok": True, **common(profile), "running": False, "healthy": False, "status": "not_started"}
    running = identity_alive(state["guard"])
    fresh = running and freshness(profile, state)
    return {"ok": True, **common(profile), "running": running, "fresh": fresh,
            "healthy": fresh and state.get("status") == "healthy" and state.get("remote_ok") is True,
            "status": state.get("status") if fresh else "stale", "state": state}


def _file_hash(path, private=False):
    path = fixed_local(path)
    if private and os.name == "nt":
        from installers.safe_files import _windows_file_fd
        fd = _windows_file_fd(path, False)
    else:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or getattr(info, "st_file_attributes", 0) & 0x400:
            raise RuntimeErrorSafe("INSTALL_FILE_INVALID")
        if private and os.name != "nt" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise RuntimeErrorSafe("INSTALL_FILE_NOT_PRIVATE")
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        return digest.hexdigest()


def validate_installed_receipt(profile, config_path, config_sha):
    """Validate installation pins before direct AtLogon or watchdog launches."""
    receipt = read_json(Path(profile["state_directory"]) / "task-scheduler" / "receipt.json")
    if receipt is None:
        return
    # Receipt schema is jointly versioned with install-tunnel.ps1. A present
    # unrecognised receipt cannot be ignored by an AtLogon launch.
    if not isinstance(receipt, dict) or receipt.get("schema_version") != 1 or receipt.get("status") != "installed":
        raise RuntimeErrorSafe("INSTALL_RECEIPT_INVALID")
    cfg = receipt.get("config", {})
    if (os.path.normcase(str(config_path)) != os.path.normcase(str(cfg.get("path", "")))
            or cfg.get("sha256") != config_sha or receipt.get("profile_digest") != profile_digest(profile)):
        raise RuntimeErrorSafe("INSTALL_RECEIPT_CONFIG_DRIFT")
    if (receipt.get("profile") != profile["profile"] or
            os.path.normcase(receipt.get("state_directory", "")) != os.path.normcase(profile["state_directory"])):
        raise RuntimeErrorSafe("INSTALL_RECEIPT_PROFILE_DRIFT")
    if os.name == "nt":
        from installers.safe_files import _current_sid
        if receipt.get("owner_sid") != _current_sid():
            raise RuntimeErrorSafe("INSTALL_RECEIPT_OWNER_DRIFT")
    runtime = receipt.get("runtime", {})
    if os.path.normcase(os.path.realpath(runtime.get("executable", ""))) != process_identity()["image"]:
        raise RuntimeErrorSafe("INSTALL_RECEIPT_RUNTIME_DRIFT")
    files = receipt.get("files")
    if not isinstance(files, list) or not 1 <= len(files) <= 64:
        raise RuntimeErrorSafe("INSTALL_RECEIPT_FILES_INVALID")
    pinned = set()
    for item in files:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str) or not re.fullmatch(r"[0-9a-f]{64}", item.get("sha256", "")):
            raise RuntimeErrorSafe("INSTALL_RECEIPT_FILES_INVALID")
        path = fixed_local(item["path"])
        if _file_hash(path, private=item.get("private") is True) != item["sha256"]:
            raise RuntimeErrorSafe("INSTALL_FILE_DRIFT")
        pinned.add(os.path.normcase(os.path.realpath(path)))
    required = {process_identity()["image"]}
    if not getattr(sys, "frozen", False):
        base = Path(__file__).resolve().parents[2]
        required.update(os.path.normcase(str(base / name)) for name in (
            "agents/windows/tunnel_runtime.py", "agents/windows/tunnel_policy.py",
            "agents/windows/tunnel_process.py", "agents/windows/agent_channel.py",
            "agents/windows/agent_settings.py", "installers/safe_files.py"))
    if not required.issubset(pinned):
        raise RuntimeErrorSafe("INSTALL_REQUIRED_PIN_MISSING")
    absent = receipt.get("absent_files", [])
    if not isinstance(absent, list) or len(absent) > 32:
        raise RuntimeErrorSafe("INSTALL_ABSENCE_PIN_INVALID")
    for path in absent:
        if not isinstance(path, str) or fixed_local(path).exists():
            raise RuntimeErrorSafe("INSTALL_ABSENCE_DRIFT")


def main(argv=None):
    parser = argparse.ArgumentParser(description="BLAZAR profile tunnel supervisor")
    parser.add_argument("mode", choices=("check", "status", "watchdog", "run", "worker", "probe"))
    parser.add_argument("--config", required=True)
    parser.add_argument("--run-id")
    parser.add_argument("--parent")
    parser.add_argument("--probe-port", type=int)
    args = parser.parse_args(argv)
    global _STOP
    _STOP = False
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        config_path = Path(os.path.abspath(args.config))
        profile, config_sha, exists = load_profile(config_path, missing_state=args.mode == "check")
        if args.mode == "check":
            emit({"ok": True, **common(profile), "state_directory": profile["state_directory"],
                  "state_directory_exists": exists, "health_mode": profile["health"]["mode"],
                  "requires_state_directory_creation": not exists})
        elif args.mode == "status":
            emit(status(profile))
        elif args.mode == "watchdog":
            validate_installed_receipt(profile, config_path, config_sha)
            emit(watchdog(profile))
        elif args.mode == "run":
            return run(profile, config_path, config_sha)
        elif args.mode == "worker":
            return worker(profile, config_path, args.run_id, json.loads(args.parent or "null"))
        else:
            if profile["health"]["mode"] != "hmac-v1" or args.probe_port is not None and not 1024 <= args.probe_port <= 65535:
                raise RuntimeErrorSafe("PROBE_ARGUMENT_INVALID")
            emit(probe(profile, args.probe_port, progress=emit))
        return 0
    except (RuntimeErrorSafe, InstallError, OSError, ValueError, TypeError) as error:
        code = str(error) if isinstance(error, RuntimeErrorSafe) else error.code if isinstance(error, InstallError) else "RUNTIME_FAILED"
        emit({"ok": False, "protocol": PROTOCOL, "runtime_version": VERSION, "code": code, "needs_start": False})
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
