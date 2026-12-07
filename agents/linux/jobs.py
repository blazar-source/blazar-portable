"""Durable successor to the Linux 0.4.0 job API; never rerun a reused ID.

Detached worker processes own the child and its wait status. Agent restart does
not terminate them. Missing/ambiguous worker results remain unknown, never a
reason to resubmit the command. pid + start ticks + boot ID identify a process.
"""
from __future__ import annotations

import os
import shutil
import logging
from functools import wraps
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
import time

from agents.linux.storage import StateDirectory, fingerprint, process_alive, process_identity


TERMINAL = {"finished", "failed", "cancelled", "timed_out", "spawn_failed"}
JOB_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")


def job_id(value):
    if not isinstance(value, str) or not JOB_ID.fullmatch(value):
        raise ValueError("job ID must contain 1–64 letters, digits, _ or -")
    return value


def command_request(body, paths, *, prepare_git=True):
    command = body.get("command")
    argv = body.get("argv")
    git = body.get("git")
    if git is not None:
        if command is not None or argv is not None:
            raise ValueError("Git request cannot also contain a shell command or argv")
        from agents.linux.git_ops import prepare, semantic_operation
        git = prepare(git, paths) if prepare_git else semantic_operation(git)
    elif argv is not None:
        if command or not isinstance(argv, list) or not 1 <= len(argv) <= 100 or any(not isinstance(a, str) or "\x00" in a or len(a) > 8192 for a in argv):
            raise ValueError("invalid command argv")
    elif not isinstance(command, str) or not command.strip() or len(command.encode()) > 64_000 or "\x00" in command:
        raise ValueError("nonempty command required (maximum 64 KiB)")
    timeout = body.get("timeout_s", 3600)
    if type(timeout) is not int or not 1 <= timeout <= 86400:
        raise ValueError("timeout_s must be 1–86400")
    with paths.cwd(body.get("cwd")) as (cwd, _):
        if git is not None and not prepare_git:
            git["repo"] = str(paths._candidate(git["repo"])[0])
        if git is not None and git["repo"] != cwd:
            raise ValueError("Git repository and command cwd must match")
        request = {"command": command if argv is None else None, "argv": argv, "cwd": cwd,
                   "timeout_s": timeout, "roots": [str(r.path) for r in paths._roots],
                   "root_identities": paths.identities()}
        if git is not None:
            request["git"] = git
        return request


DEFAULT_RETENTION = {"hot_limit": 500, "target_percent": 60, "warning_percent": 80,
                     "interval_seconds": 30, "archive_limit_bytes": 1_000_000_000}
LOG = logging.getLogger(__name__)

def synchronized(fn):
    @wraps(fn)
    def guarded(self, *args, **kwargs):
        with self._mutex:
            return fn(self, *args, **kwargs)
    return guarded

class Jobs:
    def __init__(self, state, paths):
        self.state = state
        self.paths = paths
        self.directory = state.child("jobs", create=True)
        self._mutex = threading.RLock()
        self.archive = state.child("jobs-archive", create=True)
        self._stop = threading.Event()
        self._rotation_error = None
        self._archive_bytes = None
        self._last_rotation = None
        self._maintenance = threading.Thread(target=self._maintain, name="job-retention", daemon=True)
        self._maintenance.start()

    def close(self):
        self._stop.set()
        self._maintenance.join()
        self.archive.close()
        self.directory.close()  # Detached jobs deliberately keep running.

    def retention(self):
        try:
            value = self.state.json("job-retention.json")
        except FileNotFoundError:
            return dict(DEFAULT_RETENTION)
        if set(value)-set(DEFAULT_RETENTION):
            raise ValueError("Unknown job retention settings")
        value = {**DEFAULT_RETENTION, **value}
        bounds = {"hot_limit": (10, 100000), "target_percent": (10, 79),
                  "warning_percent": (20, 95), "interval_seconds": (1, 3600),
                  "archive_limit_bytes": (1_000_000, 10**15)}
        if any(type(value[k]) is not int or not lo <= value[k] <= hi for k,(lo,hi) in bounds.items()) or value["target_percent"] >= value["warning_percent"]:
            raise ValueError("Invalid job retention settings")
        return value

    def _hot_names(self):
        return [n for n in self.directory.names() if JOB_ID.fullmatch(n)]

    def _archive_names(self):
        return [n for n in self.archive.names() if JOB_ID.fullmatch(n)]

    def _location(self, jid):
        jid=job_id(jid)
        try:
            os.stat(jid,dir_fd=self.directory.fd,follow_symlinks=False)
            hot=True
        except FileNotFoundError:
            hot=False
        try:
            os.stat(jid, dir_fd=self.archive.fd, follow_symlinks=False)
            archived=True
        except FileNotFoundError:
            archived=False
        if hot and archived:raise ValueError("duplicate job journal identity; no retry")
        return self.archive if archived else self.directory

    def _maintain(self):
        while not self._stop.is_set():
            try:
                cfg=self.retention()
                self._rotation_error=None
                moved=self.rotate(cfg)
                if moved:
                    self._last_rotation={"moved":moved,"at":time.time()}
                # Archive size is a soft warning, never a deletion policy.
                total=0
                for name in self._archive_names():
                    if self._stop.is_set():break
                    with self.archive.child(name) as child:
                        for entry in child.names():
                            info=os.stat(entry,dir_fd=child.fd,follow_symlinks=False)
                            total+=info.st_size
                self._archive_bytes=total
            except (OSError,ValueError) as exc:
                self._rotation_error=type(exc).__name__
                LOG.warning("Job archive maintenance deferred: %s", type(exc).__name__)
                cfg=DEFAULT_RETENTION
            self._stop.wait(cfg["interval_seconds"])

    def rotate(self, cfg=None):
        cfg=cfg or self.retention()
        with self._mutex:
            names=self._hot_names()
        threshold=max(1, cfg["hot_limit"]*cfg["warning_percent"]//100)
        if len(names)<threshold:return 0
        LOG.warning("Job hot journal at %s/%s (warning threshold %s%%); rotating verified terminal jobs", len(names),cfg["hot_limit"],cfg["warning_percent"])
        target=cfg["hot_limit"]*cfg["target_percent"]//100
        candidates=[]
        for jid in names:
            if self._stop.is_set():break
            try:
                with self._mutex, self.directory.child(jid) as child:
                    record=child.json("status.json")
                    if record.get("job_id")==jid and record.get("state") in TERMINAL and record.get("result_verified") is True:
                        candidates.append((record.get("finished_at",record.get("created_at",0)),jid))
            except (OSError,ValueError):
                continue
        moved=0
        for _,jid in sorted(candidates):
            if self._stop.is_set() or len(names)-moved<=target:break
            # Hold the existing submission lock only for one atomic rename.
            # A worker lock excludes a still-finalizing worker; do not touch
            # ambiguous, active or unknown results.
            try:
                with self._mutex, self.directory.lock(), self.directory.child(jid) as child, child.lock("worker.lock"):
                    record=child.json("status.json")
                    if record.get("job_id")!=jid or record.get("state") not in TERMINAL or record.get("result_verified") is not True:continue
                    if process_alive(record.get("worker"),include_zombie=False) or process_alive(record.get("process"),include_zombie=False):continue
                    try:
                        launcher=child.json("launcher.json")
                        if process_alive(launcher.get("worker"),include_zombie=False):continue
                    except FileNotFoundError:pass
                    # Ensure the request receipt still exists before moving.
                    request=child.json("request.json")
                    if not isinstance(request.get("fingerprint"),str):continue
                    self.archive.assert_current();self.directory.assert_current()
                    try:
                        os.stat(jid,dir_fd=self.archive.fd,follow_symlinks=False)
                        continue
                    except FileNotFoundError:pass
                    os.rename(jid,jid,src_dir_fd=self.directory.fd,dst_dir_fd=self.archive.fd)
                    os.fsync(self.archive.fd);os.fsync(self.directory.fd)
                    moved+=1
            except (OSError,ValueError) as exc:
                self._rotation_error=type(exc).__name__
                continue
        # Count only metadata; full byte measurement is outside submission locks.
        self._archive_bytes=None
        return moved

    @synchronized
    def diagnostics(self):
        try:cfg=self.retention()
        except (OSError,ValueError):cfg=DEFAULT_RETENTION
        hot=len(self._hot_names()); archived=len(self._archive_names())
        usage=shutil.disk_usage(self.state.path)
        return {"hot":hot,"archived":archived,"total":hot+archived,
                "hot_limit":cfg["hot_limit"],"warning_percent":cfg["warning_percent"],
                "target_percent":cfg["target_percent"],"warning":hot*100>=cfg["hot_limit"]*cfg["warning_percent"],
                "disk_free_bytes":usage.free,"archive_limit_bytes":cfg["archive_limit_bytes"],
                "archive_bytes":self._archive_bytes,"archive_warning":self._archive_bytes is not None and self._archive_bytes*100>=cfg["archive_limit_bytes"]*cfg["warning_percent"],
                "rotation_error":self._rotation_error,"last_rotation":self._last_rotation,"archive_delete":False}


    def start(self, body):
        jid = job_id(body.get("job_id") or secrets.token_hex(16))
        with self._mutex, self.directory.lock():
            names = [n for n in self.directory.names() if JOB_ID.fullmatch(n)]
            # A repeated Git identity describes the original semantic request,
            # not a new metadata snapshot after a commit or local config edit.
            # Never reopen changed Git metadata or submit a second operation.
            location=self._location(jid)
            exists=jid in names or location is self.archive
            request = command_request(body, self.paths, prepare_git=not exists)
            request["runtime"] = str(self.state.path)
            if exists:
                with location.child(jid) as child:
                    previous = child.json("request.json")
                    previous_hash = previous.get("fingerprint")
                    if request.get("git") is not None and previous.get("git") is not None:
                        semantic = {key: value for key, value in previous.items() if key != "fingerprint"}
                        semantic["git"] = {key: value for key, value in semantic["git"].items() if key != "identity"}
                        previous_hash = fingerprint(semantic)
                    if previous_hash != fingerprint(request):
                        raise ValueError("job_id_conflict: existing ID belongs to another request")
                return {"ok": True, "job_id": jid, "idempotent": True, **self.status(jid)}
            request_hash = fingerprint(request)
            active = sum(self.status(n).get("state") in {"queued", "starting", "running", "cancel_requested"} for n in names)
            if active >= 8:
                raise ValueError("eight concurrent jobs already active")
            with self.directory.child(jid, create=True, exclusive=True) as child:
                child.write_json("request.json", {**request, "fingerprint": request_hash}, exclusive=True)
                child.write_json("status.json", {"job_id": jid, "state": "queued", "created_at": time.time(),
                                                "request_sha256": request_hash, "result_verified": False}, exclusive=True)
                script = Path(__file__).with_name("job_worker.py")
                try:
                    process = subprocess.Popen([sys.executable, "-I", "-B", str(script), str(child.path),
                                                str(child.identity[0]), str(child.identity[1])],
                                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                               stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
                except OSError:
                    child.write_json("status.json", {"job_id": jid, "state": "spawn_failed", "created_at": time.time(),
                                                    "result_verified": True, "execution_state": "not_submitted"})
                    raise
                # Separate launcher metadata cannot overwrite an early worker result.
                try:
                    child.write_json("launcher.json", {"worker": process_identity(process.pid)})
                except (OSError, ValueError):
                    pass  # Worker may already have finished. Never resubmit.
                threading.Thread(target=process.wait, daemon=True).start()
        return {"ok": True, "job_id": jid, "idempotent": False, **self.status(jid)}

    @synchronized
    def status(self, jid):
        with self._location(jid).child(job_id(jid)) as child:
            record = child.json("status.json")
            if record.get("job_id") != jid:
                raise ValueError("job journal identity mismatch")
            if record.get("state") in TERMINAL and record.get("result_verified") is True:
                return record
            worker = record.get("worker")
            if not worker:
                try:
                    worker = child.json("launcher.json").get("worker")
                except FileNotFoundError:
                    pass
            if process_alive(worker, include_zombie=False):
                return {**record, "worker_verified": True}
            if record.get("state") == "queued" and time.time() - record.get("created_at", 0) < 3:
                return record
            return {**record, "state": "unknown", "outcome_unknown": True, "retry_safe": False,
                    "result_verified": False, "error": "worker result unavailable; inspect logs and effects; do not rerun"}

    @synchronized
    def logs(self, jid):
        with self._location(jid).child(job_id(jid)) as child:
            logs = {}
            for name in ("stdout", "stderr"):
                try:
                    data = child.read(name + ".log", 4_000_000)
                    logs[name] = data[-200_000:].decode("utf-8", "replace")
                    logs[name + "_response_truncated"] = len(data) > 200_000
                except FileNotFoundError:
                    logs[name] = ""
            return {"ok": True, "job_id": jid, "status": self.status(jid), **logs}

    @synchronized
    def cancel(self, jid):
        record = self.status(jid)
        if record.get("state") in TERMINAL:
            return {"ok": True, **record}
        if record.get("state") == "unknown":
            return {"ok": False, **record, "error": "cancellation refused: verified worker unavailable"}
        with self.directory.child(job_id(jid)) as child:
            try:
                child.write_json("cancel.request", {"requested_at": time.time()}, exclusive=True)
            except FileExistsError:
                pass
        # The owned worker observes the durable marker. No PID-only kill on restart.
        return {"ok": True, "job_id": jid, "state": "cancel_requested", "result_verified": False}

    @synchronized
    def list(self):
        names = sorted(self._hot_names(),key=lambda n: os.stat(n,dir_fd=self.directory.fd,follow_symlinks=False).st_mtime,reverse=True)[:100]
        values = []
        for name in names:
            try:
                values.append(self.status(name))
            except (OSError, ValueError):
                values.append({"job_id": name, "state": "unknown", "result_verified": False, "retry_safe": False})
        return {"ok": True, "jobs": values, "retention":self.diagnostics()}

    def execute(self, body):
        result = self.start(body)
        jid = result["job_id"]
        # The worker enforces the execution timeout; the HTTP request does not
        # own the command. Disconnection cannot cause a resubmission.
        deadline = time.monotonic() + body.get("timeout_s", 3600) + 10
        while time.monotonic() < deadline:
            record = self.status(jid)
            if record.get("state") in TERMINAL or record.get("state") == "unknown":
                logs = self.logs(jid)
                return {"ok": record.get("result_verified") is True, "job_id": jid, **record,
                        "idempotent": result.get("idempotent", False),
                        "stdout": logs["stdout"], "stderr": logs["stderr"]}
            time.sleep(0.05)
        return {"ok": False, "job_id": jid, "state": "unknown", "outcome_unknown": True, "retry_safe": False,
                "idempotent": result.get("idempotent", False),
                "error": "result wait ended; query job status before any further action"}
