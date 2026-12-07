#!/usr/bin/env python3
"""Opt-in local root broker. No network listener, no sudo password, no replay."""
from __future__ import annotations
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import signal
import socket
import socketserver
import stat
import struct
import subprocess
import tempfile
import threading
import time

VERSION = "1.0.0"
PROTOCOL = "blazar-linux-admin-v1"
NAMESPACE = "blazar-linux-admin-v1"
MAX_WIRE = 262144
MAX_REPLY = 524288
LOG_LIMIT = 1048576
LOG_RESPONSE = 40000
MAX_RUNNING = 2
WINDOW = 120
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
TERMINAL = {"finished", "failed", "cancelled", "timed_out", "spawn_failed", "unknown"}
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root",
       "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "DEBIAN_FRONTEND": "noninteractive"}
SYSTEM_STATE = Path("/var/lib/blazar-am02-admin")
SYSTEM_RUNTIME = Path("/run/blazar-am02-admin")
SYSTEM_POLICY = Path("/etc/blazar-am02-admin")

class Rejected(ValueError):
    pass

def fail(code):
    raise Rejected(code)

def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")

def decode(raw):
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out: fail("duplicate_json_key")
            out[k] = v
        return out
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: fail("invalid_json_number"))

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def error(code, *, unknown=False, job_id=None):
    result = {"ok": False, "error_code": code, "error": code, "retry_safe": False,
              "execution_state": "unknown" if unknown else "not_submitted",
              "outcome_unknown": unknown}
    if job_id is not None: result["job_id"] = job_id
    return result

def protected(path, *, directory=False, private=True):
    s = path.lstat()
    if ((not stat.S_ISDIR(s.st_mode) if directory else not stat.S_ISREG(s.st_mode))
            or s.st_uid != os.geteuid() or s.st_mode & (0o077 if private else 0o022)
            or (not directory and s.st_nlink != 1)):
        fail("unsafe_admin_state")
    return s

def read_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_nlink != 1 or s.st_mode & 0o077:
            fail("unsafe_admin_state")
        data = f.read(limit + 1)
    if len(data) > limit: fail("admin_state_too_large")
    return data

def read_json(path):
    return decode(read_file(path, MAX_WIRE))

def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)

def write_json(path, value, *, exclusive=False):
    data = canonical(value) + b"\n"
    if exclusive:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
    else:
        if path.exists(): protected(path)
        fd, name = tempfile.mkstemp(prefix=".state-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data); f.flush(); os.fsync(f.fileno())
            os.replace(name, path)
        finally:
            if os.path.exists(name): os.unlink(name)
    sync_dir(path.parent)

def valid_id(value):
    if not isinstance(value, str) or not ID.fullmatch(value): fail("invalid_job_id")
    return value

def validate(action, body):
    if not isinstance(body, dict): fail("invalid_admin_body")
    if action in {"probe", "list"}:
        if body: fail("unexpected_admin_arguments")
        return {}
    if action in {"status", "logs", "cancel"}:
        if set(body) != {"job_id"}: fail("invalid_admin_arguments")
        return {"job_id": valid_id(body["job_id"])}
    if action != "start" or set(body) != {"job_id", "command", "cwd", "timeout_s"}:
        fail("invalid_admin_action")
    jid = valid_id(body["job_id"])
    cmd, cwd, timeout = body["command"], body["cwd"], body["timeout_s"]
    if not isinstance(cmd, str) or not cmd.strip() or "\0" in cmd or len(cmd.encode("utf-8")) > 64000:
        fail("invalid_admin_command")
    if not isinstance(cwd, str) or not cwd.startswith("/") or cwd.startswith("//") or "\0" in cwd or len(cwd.encode("utf-8")) > 4096:
        fail("absolute_admin_cwd_required")
    if type(timeout) is not int or not 1 <= timeout <= 86400: fail("invalid_admin_timeout")
    return {"job_id": jid, "command": cmd, "cwd": cwd, "timeout_s": timeout}

class AdminJobs:
    """Root-owned operation records; broker restart never repeats an operation."""
    def __init__(self, directory, *, env=None):
        self.directory = Path(directory)
        protected(self.directory, directory=True)
        self.env = dict(ENV if env is None else env)
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.active = {}

    def path(self, jid):
        path = self.directory / valid_id(jid)
        protected(path, directory=True)
        return path

    def audit(self, event, jid, actor, **extra):
        # No command text, credentials or output goes to journald.
        print(canonical({"component": "blazar-am02-admin", "event": event,
                         "at": time.time(), "job_id": jid, "actor": actor, **extra}).decode(), flush=True)

    def status(self, jid):
        with self.lock:
            path = self.path(jid)
            try: s = read_json(path / "status.json")
            except FileNotFoundError:
                return {"job_id": jid, "state": "unknown", "result_verified": False,
                        "outcome_unknown": True, "retry_safe": False}
            if s.get("job_id") != jid: fail("admin_journal_mismatch")
            if s.get("state") not in TERMINAL and jid not in self.active:
                s.update(state="unknown", result_verified=False, outcome_unknown=True, retry_safe=False)
            return s

    def logs(self, jid):
        with self.lock:
            path = self.path(jid)
            s = self.status(jid)
            result = {"ok": True, "job_id": jid, **s}
            for name in ("stdout", "stderr"):
                try: b = read_file(path / (name + ".log"), LOG_LIMIT)
                except FileNotFoundError: b = b""
                result[name] = b[-LOG_RESPONSE:].decode("utf-8", "replace")
                result[name + "_response_truncated"] = len(b) > LOG_RESPONSE
            return result

    def list(self):
        with self.lock:
            paths = [p for p in self.directory.iterdir() if ID.fullmatch(p.name)]
            paths.sort(key=lambda p: p.lstat().st_mtime, reverse=True)
            return {"ok": True, "jobs": [self.status(p.name) for p in paths[:100]],
                    "total": len(paths), "truncated": len(paths) > 100}

    def start(self, request, actor):
        jid = request["job_id"]
        h = digest(request)
        with self.lock:
            path = self.directory / jid
            if os.path.lexists(path):
                protected(path, directory=True)
                try: previous = read_json(path / "request.json")
                except FileNotFoundError: return error("job_receipt_incomplete", unknown=True, job_id=jid)
                if previous.get("request_sha256") != h: return error("job_id_conflict", job_id=jid)
                return {"ok": True, **self.status(jid), "idempotent": True}
            if self.stop.is_set(): return error("admin_stopping", job_id=jid)
            if len(self.active) >= MAX_RUNNING: return error("admin_jobs_busy", job_id=jid)
            # Reserve the stable ID durably before launching anything. An
            # incomplete receipt is never grounds to execute the ID again.
            path.mkdir(mode=0o700)
            sync_dir(self.directory)
            write_json(path / "request.json", {"request": request, "request_sha256": h,
                                                "actor": actor, "created_at": time.time()}, exclusive=True)
            s = {"job_id": jid, "state": "queued", "request_sha256": h, "actor": actor,
                 "created_at": time.time(), "result_verified": False}
            write_json(path / "status.json", s, exclusive=True)
            self.audit("accepted", jid, actor, request_sha256=h)
            cancel = threading.Event()
            worker = threading.Thread(target=self.run, args=(path, request, s, cancel), daemon=True,
                                      name="admin-job-" + jid)
            self.active[jid] = (cancel, worker)
            try: worker.start()
            except BaseException:
                self.active.pop(jid, None)
                write_json(path / "status.json", {**s, "state": "spawn_failed", "result_verified": True,
                                                 "execution_state": "not_submitted", "finished_at": time.time()})
                raise
            return {"ok": True, **s, "idempotent": False}

    def cancel(self, jid, actor):
        with self.lock:
            s = self.status(jid)
            if s["state"] in TERMINAL:
                return {"ok": s["state"] != "unknown", **s, "retry_safe": False}
            item = self.active.get(jid)
            if not item: return error("job_worker_unavailable", unknown=True, job_id=jid)
            item[0].set()
            self.audit("cancel_requested", jid, actor)
            return {"ok": True, "job_id": jid, "state": "cancel_requested", "result_verified": False}

    def run(self, path, request, s, cancel):
        proc, files = None, {}
        jid, actor = s["job_id"], s["actor"]
        counts = {"stdout": 0, "stderr": 0}
        truncated = {"stdout": False, "stderr": False}
        reason = None
        try:
            write_json(path / "attempt.json", {"started_at": time.time()}, exclusive=True)
            s.update(state="starting", started_at=time.time())
            write_json(path / "status.json", s)
            if cancel.is_set() or self.stop.is_set():
                s.update(state="cancelled", result_verified=True, execution_state="not_submitted",
                         finished_at=time.time(), exit_code=None)
                write_json(path / "status.json", s)
                return
            for name in counts:
                files[name] = os.open(path / (name + ".log"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            proc = subprocess.Popen(["/bin/bash", "--noprofile", "--norc", "-c", request["command"]],
                                    cwd=request["cwd"], env=self.env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                                    close_fds=True)
            s.update(state="running", pid=proc.pid)
            write_json(path / "status.json", s)
            self.audit("started", jid, actor, uid=os.geteuid())
            deadline = time.monotonic() + request["timeout_s"]
            terminating = None
            exited_at = None
            def signal_child_group(sig):
                # The unreaped direct child owns its process group. Never
                # signal a PID copied from an old persisted status record.
                try: os.killpg(proc.pid, sig)
                except ProcessLookupError: pass
            with selectors.DefaultSelector() as sel:
                for name in files:
                    stream = getattr(proc, name)
                    os.set_blocking(stream.fileno(), False)
                    sel.register(stream, selectors.EVENT_READ, name)
                while True:
                    now = time.monotonic()
                    exited = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
                    if exited and exited_at is None: exited_at = now
                    if terminating is None:
                        if cancel.is_set() or self.stop.is_set(): reason = "cancelled"
                        elif now >= deadline: reason = "timed_out"
                        if reason is not None or exited_at is not None and now-exited_at > 1:
                            signal_child_group(signal.SIGTERM); terminating = now
                    elif now-terminating > 1:
                        signal_child_group(signal.SIGKILL)
                    for key, _ in sel.select(.1):
                        chunk = os.read(key.fileobj.fileno(), 65536)
                        if not chunk:
                            sel.unregister(key.fileobj); key.fileobj.close(); continue
                        name = key.data
                        keep = chunk[:max(0, LOG_LIMIT-counts[name])]
                        if keep:
                            view = memoryview(keep)
                            while view: view = view[os.write(files[name], view):]
                            counts[name] += len(keep)
                        truncated[name] |= len(keep) < len(chunk)
                    if exited and not sel.get_map(): break
                    if terminating is not None and now-terminating > 4: break
            signal_child_group(signal.SIGKILL)
            code = proc.wait(timeout=5)
            for fd in files.values(): os.fsync(fd)
            s.update(state=reason or ("finished" if code == 0 else "failed"), exit_code=code,
                     result_verified=True, logs_truncated=truncated, finished_at=time.time(),
                     duration_s=round(time.time()-s["started_at"], 3))
            write_json(path / "status.json", s)
        except BaseException as exc:
            if proc is not None and proc.returncode is None:
                try: os.killpg(proc.pid, signal.SIGKILL); proc.wait(timeout=5)
                except (OSError, subprocess.SubprocessError): pass
            s.update(state="spawn_failed" if proc is None else "unknown",
                     result_verified=proc is None, outcome_unknown=proc is not None,
                     retry_safe=False, error_code=type(exc).__name__, exit_code=None,
                     finished_at=time.time())
            try: write_json(path / "status.json", s)
            except (OSError, ValueError): pass
        finally:
            for fd in files.values():
                try: os.close(fd)
                except OSError: pass
            if proc is not None:
                for stream in (proc.stdout, proc.stderr):
                    if stream and not stream.closed: stream.close()
            with self.lock: self.active.pop(jid, None)
            self.audit("terminal", jid, actor, state=s.get("state"), exit_code=s.get("exit_code"))

    def shutdown(self):
        self.stop.set()
        with self.lock: workers = [worker for _, worker in self.active.values()]
        deadline = time.monotonic() + 7
        for worker in workers: worker.join(max(0, deadline-time.monotonic()))

class Broker:
    def __init__(self, policy, runtime, jobs):
        self.policy = Path(policy)
        self.runtime = Path(runtime)
        self.jobs = jobs
        self.seen = {}
        self.lock = threading.Lock()

    def settings(self):
        protected(self.policy, directory=True)
        p = read_json(self.policy / "policy.json")
        if (set(p) != {"schema_version", "enabled", "owner_uid", "scope"}
                or p["schema_version"] != 1 or type(p["enabled"]) is not bool
                or type(p["owner_uid"]) is not int or p["owner_uid"] < 0 or p["scope"] != "full_root"):
            fail("invalid_admin_policy")
        return p

    def authenticate(self, envelope, uid):
        p = self.settings()
        if not p["enabled"]: fail("admin_disabled")
        if uid != p["owner_uid"]: fail("admin_peer_denied")
        if not isinstance(envelope, dict) or set(envelope) != {"payload", "signature"}:
            fail("signed_admin_request_required")
        try:
            if not isinstance(envelope["payload"], str) or not isinstance(envelope["signature"], str):
                fail("invalid_admin_envelope")
            payload = base64.b64decode(envelope["payload"], validate=True)
            sig = base64.b64decode(envelope["signature"], validate=True)
        except (ValueError, TypeError): fail("invalid_admin_envelope")
        if not 1 <= len(payload) <= 180000 or not 1 <= len(sig) <= 8192: fail("invalid_admin_envelope")
        value = decode(payload)
        if (not isinstance(value, dict) or set(value) != {"protocol", "timestamp", "nonce", "actor", "action", "body"}
                or value["protocol"] != PROTOCOL or canonical(value) != payload
                or type(value["timestamp"]) is not int
                or not isinstance(value["nonce"], str) or not re.fullmatch(r"[0-9a-f]{32}", value["nonce"])
                or not isinstance(value["actor"], str) or not 1 <= len(value["actor"]) <= 128
                or any(ord(c) < 32 for c in value["actor"])):
            fail("invalid_admin_payload")
        now = time.time()
        if not now-WINDOW <= value["timestamp"] <= now+10: fail("admin_request_expired")
        # The root-side verifier only ever receives a public signing key.
        signers = self.policy / "allowed_signers"
        protected(signers)
        fd, name = tempfile.mkstemp(prefix=".signature-", dir=self.runtime)
        try:
            with os.fdopen(fd, "wb") as f: f.write(sig)
            r = subprocess.run(["/usr/bin/ssh-keygen", "-Y", "verify", "-f", str(signers),
                                "-I", "blazar-admin", "-n", NAMESPACE, "-s", name],
                               input=payload, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=5, env=ENV)
            if r.returncode: fail("admin_signature_denied")
        finally: os.unlink(name)
        with self.lock:
            self.seen = {k: v for k, v in self.seen.items() if v >= now}
            if value["nonce"] in self.seen: fail("admin_request_replayed")
            if len(self.seen) >= 4096: fail("admin_rate_limit")
            self.seen[value["nonce"]] = now + WINDOW + 10
        return value["action"], validate(value["action"], value["body"]), value["actor"]

    def handle(self, envelope, uid):
        try:
            action, body, actor = self.authenticate(envelope, uid)
            if action == "probe":
                return {"ok": True, "enabled": True, "version": VERSION, "protocol": PROTOCOL,
                        "scope": "full_root", "executor_uid": os.geteuid(),
                        "owner_uid": uid, "max_timeout_s": 86400}
            if action == "start": return self.jobs.start(body, actor)
            if action == "list": return self.jobs.list()
            if action == "status": return {"ok": True, **self.jobs.status(body["job_id"])}
            if action == "logs": return self.jobs.logs(body["job_id"])
            if action == "cancel": return self.jobs.cancel(body["job_id"], actor)
            fail("invalid_admin_action")
        except Rejected as e:
            self.jobs.audit("rejected", None, "unverified-peer", code=str(e))
            return error(str(e))
        except FileNotFoundError: return error("admin_job_or_policy_missing")
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            return error("admin_operation_error", unknown=True)

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            _, uid, _ = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != self.server.broker.settings()["owner_uid"]:
                result = error("admin_peer_denied")
            else:
                line = self.rfile.readline(MAX_WIRE+1)
                if len(line) > MAX_WIRE or not line.endswith(b"\n"): result = error("invalid_admin_frame")
                else:
                    try: envelope = decode(line)
                    except (ValueError, TypeError): result = error("invalid_admin_frame")
                    else: result = self.server.broker.handle(envelope, uid)
            data = canonical(result) + b"\n"
            if len(data) > MAX_REPLY: data = canonical(error("admin_response_too_large", unknown=True)) + b"\n"
            self.wfile.write(data)
        except (OSError, ValueError, TypeError): pass

class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    def __init__(self, address, broker):
        self.broker = broker
        self.slots = threading.BoundedSemaphore(8)
        super().__init__(str(address), Handler)
    def process_request(self, req, addr):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(req); return
        try: super().process_request(req, addr)
        except BaseException: self.slots.release(); raise
    def process_request_thread(self, *args):
        try: super().process_request_thread(*args)
        finally: self.slots.release()

def main():
    if os.geteuid() != 0: raise SystemExit("root broker must be installed by owner")
    os.umask(0o077)
    for path in (SYSTEM_STATE, SYSTEM_POLICY): protected(path, directory=True)
    protected(SYSTEM_RUNTIME, directory=True, private=False)
    jobs = AdminJobs(SYSTEM_STATE)
    broker = Broker(SYSTEM_POLICY, SYSTEM_RUNTIME, jobs)
    policy = broker.settings()
    if not policy["enabled"] or policy["owner_uid"] == 0: raise SystemExit("admin policy disabled or invalid")
    address = SYSTEM_RUNTIME / "broker.sock"
    if os.path.lexists(address): raise SystemExit("existing socket; stop existing service first")
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT): signal.signal(sig, lambda *_: stop.set())
    with Server(address, broker) as server:
        os.chown(address, policy["owner_uid"], -1)
        os.chmod(address, 0o600)
        server.timeout = .5
        try:
            while not stop.is_set(): server.handle_request()
        finally:
            jobs.shutdown()
            address.unlink(missing_ok=True)

if __name__ == "__main__": main()
