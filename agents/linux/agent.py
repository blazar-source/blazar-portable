#!/usr/bin/env python3
"""BLAZAR Linux Agent: maintained successor to the existing 0.4.0 Agent.

Retains exec, job, PTY, file, Git, Python/GPU/model inventory route contracts.
Replaces legacy Bearer, global filesystem access and PID-only recovery with
the shared signed channel, explicit workspaces and durable no-replay workers.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from bridge.server.agent_channel import AgentChannel, ChannelError, PROTOCOL, read_request_body, send_json
from agents.linux import VERSION
from agents.linux.jobs import Jobs
from agents.linux.paths import LinuxPaths, MAX_READ, MAX_WRITE
from agents.linux.sessions import Sessions
from agents.linux.storage import StateDirectory


def gpu_info():
    """The existing Linux 0.4.0 GPU inventory, bounded and explicit on errors."""
    data, errors = {"nvidia": None, "amd": [], "rocm": None}, []
    for name, args, limit in (
        ("nvidia-smi", ["--query-gpu=name,memory.total,memory.used,utilization.gpu", "--format=csv,noheader"], 8000),
        ("rocminfo", [], 4000),
    ):
        executable = shutil.which(name)
        if executable:
            try:
                result = subprocess.run([executable, *args], capture_output=True, text=True, timeout=10)
                data["nvidia" if name == "nvidia-smi" else "rocm"] = result.stdout[:limit]
                if result.returncode:
                    errors.append(name + " failed")
            except (OSError, subprocess.SubprocessError):
                errors.append(name + " unavailable")
    for card in sorted(Path("/sys/class/drm").glob("card[0-9]*"))[:20]:
        if not re.fullmatch(r"card[0-9]+", card.name):
            continue
        try:
            driver = (card / "device/driver").resolve(strict=True).name
            data["amd"].append({"card": card.name, "driver": driver})
        except OSError:
            continue
    detected = bool(data["nvidia"] or data["amd"] or data["rocm"])
    return {"ok": True, "gpu": data, "detected": detected, "diagnostic_errors": errors}


def host_status():
    mem = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        name, raw = line.split(":", 1)
        mem[name] = int(raw.split()[0]) // 1024
    disk = shutil.disk_usage("/")
    return {"ok": True, "host": {"hostname": socket.gethostname(), "uid": os.getuid(),
            "kernel": os.uname().release, "cpu_count": os.cpu_count(), "load": os.getloadavg(),
            "mem_total_mb": mem.get("MemTotal"), "mem_available_mb": mem.get("MemAvailable"),
            "disk_total_gb": round(disk.total / 1024**3, 1), "disk_free_gb": round(disk.free / 1024**3, 1),
            "uptime_s": int(float(Path("/proc/uptime").read_text().split()[0]))}}


class LinuxAgent:
    def __init__(self, base):
        self.state = StateDirectory(base)
        self._owner_lock = self.state.lock("agent.lock")
        try:
            self._owner_lock.__enter__()
        except BaseException:
            self.state.close()
            raise
        self.jobs = self.sessions = self.dev = None
        try:
            config = self.state.json("agent_config.json")
            if set(config) != {"allowed_roots", "port"} or type(config["port"]) is not int or not 1024 <= config["port"] <= 65535:
                raise ValueError("invalid Linux agent_config.json")
            self.port = config["port"]
            self.paths = LinuxPaths(config["allowed_roots"], self.state.path)
            secret = self.state.read("token.txt", 1024).decode("ascii").strip()
            self.channel = AgentChannel(secret)
            self.jobs = Jobs(self.state, self.paths)
            self.sessions = Sessions(self.state, self.paths)
            self.dev = self.state.child("dev", create=True)
            self._dev_lock = threading.RLock()
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.sessions:
            self.sessions.close()
        if self.jobs:
            self.jobs.close()
        if self.dev:
            self.dev.close()
        self._owner_lock.__exit__(None, None, None)
        self.state.close()

    def health(self):
        return {"ok": True, "agent": "blazar-linux-agent", "version": VERSION, "pid": os.getpid(),
                "channel": {"protocol": PROTOCOL, "epoch": self.channel.epoch},
                "capabilities": {"files": True, "git": True, "jobs": True, "pty": True, "visible_terminal": True,
                                 "dev_file_api": True, "artifact_peer": False,
                                 "job_recovery": "durable-worker", "pty_recovery": "unknown-no-replay"}}

    def _dev_previous(self, body):
        path = body.get("path")
        create = body.get("create", False)
        if type(create) is not bool:
            raise ValueError("create must be boolean")
        try:
            snap = self.paths.snapshot(path)
        except FileNotFoundError:
            if not create:
                raise
            snap = {"content": "", "sha256": None}
        if snap["sha256"] is None:
            if body.get("expected_sha256") not in {None, ""}:
                raise ValueError("sha256_conflict")
        elif create or body.get("expected_sha256") != snap["sha256"]:
            raise ValueError("sha256_conflict")
        content = body.get("content")
        if not isinstance(content, str) or "\x00" in content or len(content.encode()) > MAX_READ:
            raise ValueError("UTF-8 text up to 1 MB required")
        diff = "".join(difflib.unified_diff(snap["content"].splitlines(True), content.splitlines(True), fromfile="before", tofile="after"))
        if len(diff) > 200_000:
            raise ValueError("diff exceeds preview limit")
        return snap, diff

    def dev_action(self, route, body):
        if route == "/dev/snapshot":
            return self.paths.snapshot(body.get("path"))
        with self._dev_lock:
            if route in {"/dev/preview", "/dev/apply"}:
                previous, diff = self._dev_previous(body)
                if route == "/dev/preview":
                    return {"ok": True, "diff": diff, "before_sha256": previous["sha256"],
                            "after_sha256": hashlib.sha256(body["content"].encode()).hexdigest()}
                if len(self.dev.names()) >= 1000:
                    raise ValueError("edit history limit reached; owner archival required")
                tid = secrets.token_hex(16)
                with self.dev.child(tid, create=True, exclusive=True) as transaction:
                    transaction.write("before.txt", previous["content"].encode(), exclusive=True)
                    record = {"transaction_id": tid, "path": body["path"], "before_sha256": previous["sha256"],
                              "after_sha256": hashlib.sha256(body["content"].encode()).hexdigest(), "state": "prepared"}
                    transaction.write_json("transaction.json", record, exclusive=True)
                    result, _ = self.paths.replace(body["path"], body["content"], expected=previous["sha256"], create=previous["sha256"] is None)
                    record["state"] = "applied"
                    try:
                        transaction.write_json("transaction.json", record)
                    except (OSError, ValueError):
                        return {"ok": False, "transaction_id": tid, "outcome_unknown": True, "retry_safe": False,
                                "error": "file may be changed; journal completion unavailable"}
                    return {**result, "transaction_id": tid}
            if route == "/dev/rollback":
                tid = body.get("transaction_id")
                if not isinstance(tid, str) or not re.fullmatch(r"[a-f0-9]{32}", tid):
                    raise ValueError("invalid transaction_id")
                with self.dev.child(tid) as transaction:
                    record = transaction.json("transaction.json")
                    if record["state"] != "applied" or body.get("expected_sha256") != record["after_sha256"]:
                        raise ValueError("rollback conflict or uncertain transaction")
                    if record["before_sha256"] is None:
                        if body.get("allow_delete_created") is not True:
                            raise ValueError("allow_delete_created required")
                        result = self.paths.delete(record["path"], expected=record["after_sha256"])
                    else:
                        before = transaction.read("before.txt", MAX_READ)
                        if hashlib.sha256(before).hexdigest() != record["before_sha256"]:
                            raise ValueError("rollback preimage changed")
                        result, _ = self.paths.replace(record["path"], before.decode("utf-8"), expected=record["after_sha256"])
                    record["state"] = "rolled_back"
                    try:
                        transaction.write_json("transaction.json", record)
                    except (OSError, ValueError):
                        return {"ok": False, "transaction_id": tid, "outcome_unknown": True, "retry_safe": False,
                                "error": "rollback may be applied; journal completion unavailable"}
                    return {**result, "transaction_id": tid}
        raise ValueError("unknown Dev File route")

    def git(self, route, body):
        operation = {"repo": body.get("repo")}
        if route == "/git/status":
            operation["action"] = "status"
        elif route == "/git/diff":
            operation["action"] = "diff"
        elif route == "/git/log":
            operation.update(action="log", limit=int(body.get("limit", 20)))
        elif route == "/git/branch":
            if body.get("action", "list") == "list":
                operation["action"] = "branch-list"
            else:
                operation.update(action="branch-create", name=body.get("name"))
        elif route == "/git/commit":
            operation.update(action="commit", message=body.get("message"))
        else:
            raise ValueError("unknown git operation")
        # Jobs prepares a serializable identity; the detached worker rechecks it
        # and retains the private snapshot through process exit and publication.
        result = self.jobs.execute({"git": operation, "cwd": operation["repo"],
                                    "timeout_s": 60, "job_id": body.get("operation_id")})
        from agents.linux.git_ops import limits
        result["git_limits"] = limits()
        result["ok"] = (result.get("result_verified") is True
                        and result.get("state") == "finished" and result.get("exit_code") == 0)
        if operation["action"] == "status":
            result.update(scope="tracked", command_flag="--untracked-files=no")
        return result

    def search_text(self, body):
        root, text = body.get("path"), body.get("pattern")
        limit = int(body.get("limit", 60))
        if not isinstance(text, str) or not 1 <= len(text) <= 256 or not 1 <= limit <= 200:
            raise ValueError("literal pattern and bounded limit required")
        sensitive = str(body.get("case_sensitive", "0")).lower() in {"1", "true"}
        needle = text if sensitive else text.casefold()
        paths, truncated, visited, skipped = self.paths._scan(root, pattern=("**", "*"), limit=500)
        matches = []
        for filename in paths:
            if any(p in {".git", ".venv", "venv", "node_modules", "__pycache__"} for p in Path(filename).parts):
                continue
            try:
                raw = self.paths.read_bytes(filename, 200_000)
                if b"\x00" in raw:
                    continue
                lines = raw.decode("utf-8", "strict").splitlines()
                for number, line in enumerate(lines, 1):
                    if needle in (line if sensitive else line.casefold()):
                        matches.append({"path": filename, "line": number, "text": line[:500]})
                        if len(matches) >= limit:
                            return {"ok": True, "matches": matches, "truncated": True}
            except (OSError, ValueError, UnicodeError):
                skipped += 1
        return {"ok": True, "matches": matches, "truncated": truncated, "visited": visited, "skipped": skipped}

    def inventory(self, kind):
        matches, truncated = [], False
        for root in self.paths._roots:
            paths, cut, _, _ = self.paths._scan(str(root.path), pattern=("**", "*"), limit=500)
            truncated |= cut
            for value in paths:
                path = Path(value)
                if kind == "python" and path.name == "pyvenv.cfg":
                    matches.append(str(path.parent))
                elif kind == "models" and path.suffix in {".gguf", ".safetensors", ".bin", ".pt"}:
                    try:
                        info = self.paths.info(value)
                        if not info["is_dir"]:
                            matches.append({"path": value, "size_mb": round(info["size"] / 1024**2, 2)})
                    except (OSError, ValueError):
                        continue
                if len(matches) >= 100:
                    truncated = True
                    break
        if kind == "python":
            return {"ok": True, "system_python": sys.version, "executable": sys.executable, "venvs": matches[:100], "truncated": truncated}
        return {"ok": True, "models": matches[:100], "truncated": truncated}

    def dispatch(self, method, route, body):
        if method == "POST" and route == "/admin":
            from agents.linux.admin_relay import relay_admin
            return relay_admin(body)
        if method == "GET":
            if route == "/health": return self.health()
            if route == "/host/status": return host_status()
            if route == "/gpu": return gpu_info()
            if route in {"/python", "/models"}: return self.inventory(route[1:])
            if route == "/jobs": return self.jobs.list()
            match = re.fullmatch(r"/job/([A-Za-z0-9_-]+)(/logs)?", route)
            if match: return self.jobs.logs(match[1]) if match[2] else {"ok": True, "job": self.jobs.status(match[1])}
            if route == "/sessions": return self.sessions.list()
            if route == "/session/output":
                return self.sessions.get(body.get("session_id")).output(int(body.get("offset", 0)), int(body.get("max_bytes", 65536)), str(body.get("normalize", "1")).lower() in {"1", "true"})
            if route == "/fs/list": return self.paths.list(body.get("path"))
            if route == "/fs/read": return self.paths.read(body.get("path"), max_bytes=MAX_READ)
            if route == "/fs/info": return self.paths.info(body.get("path"))
            if route == "/fs/search": return self.search_text(body)
            if route in {"/git/status", "/git/diff", "/git/log"}: return self.git(route, body)
        elif method == "POST":
            if route == "/exec": return self.jobs.execute({"timeout_s": 120, **body})
            if route == "/job/start": return self.jobs.start(body)
            match = re.fullmatch(r"/job/([A-Za-z0-9_-]+)/cancel", route)
            if match: return self.jobs.cancel(match[1])
            if route == "/session/start": return self.sessions.start(body)
            if route == "/session/input": return self.sessions.input(body)
            if route == "/session/stop":
                self.sessions.get(body.get("session_id")).stop()
                return {"ok": True, "stopped": True, "session_id": body.get("session_id")}
            if route == "/session/resize":
                self.sessions.get(body.get("session_id")).resize(body.get("cols"), body.get("rows"))
                return {"ok": True}
            if route == "/fs/write":
                if not isinstance(body.get("content"), str): raise ValueError("text content required")
                return self.paths.write(body.get("path"), body["content"], max_bytes=MAX_WRITE)
            if route == "/fs/delete": return self.paths.delete(body.get("path"))
            if route == "/fs/move": return self.paths.move(body.get("src"), body.get("dst"))
            if route == "/fs/patch":
                snap = self.paths.snapshot(body.get("path"))
                old, new = body.get("old"), body.get("new")
                if not isinstance(old, str) or not old or not isinstance(new, str) or snap["content"].count(old) != 1:
                    raise ValueError("patch requires exactly one nonempty match")
                expected = body.get("expected_sha256") or snap["sha256"]
                return self.paths.replace(body["path"], snap["content"].replace(old, new, 1), expected=expected)[0]
            if route in {"/git/branch", "/git/commit"}: return self.git(route, body)
            if route.startswith("/dev/"): return self.dev_action(route, body)
            if route == "/training/start":
                script = str(self.paths.check(body.get("script")))
                if not script.endswith(".py") or not self.paths.info(script)["is_dir"] is False:
                    raise ValueError("authorized Python script required")
                python = body.get("python", "python3")
                if python in {"python", "python3"}: python = sys.executable
                else: python = str(self.paths.check(python))
                args = shlex.split(body.get("args", ""))
                return self.jobs.start({"argv": [python, script, *args], "cwd": body.get("cwd"),
                                        "job_id": body.get("job_id"), "timeout_s": body.get("timeout_s", 3600)})
        return {"ok": False, "error": "unsupported route", "error_code": "unsupported_operation"}


class Handler(BaseHTTPRequestHandler):
    server_version = "BlazarLinuxAgent/" + VERSION
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass  # Request queries and bodies may contain private paths or commands.

    def _handle(self):
        app = self.server.app
        self._channel_context = None
        status = 200
        try:
            self._channel_context = app.channel.authorize(self.command, self.path, self.headers)
            raw = read_request_body(self)
            app.channel.verify_body(self._channel_context, raw)
            parsed = urlsplit(self.path)
            if self.command == "GET":
                values = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=32)
                if any(len(v) != 1 for v in values.values()):
                    raise ValueError("duplicate query parameters")
                body = {k: v[0] for k, v in values.items()}
            else:
                body = json.loads(raw or b"{}")
                if not isinstance(body, dict):
                    raise ValueError("JSON object required")
            result = app.dispatch(self.command, parsed.path, body)
        except ChannelError as error:
            self.close_connection = True
            status = error.status
            result = {"ok": False, "error": str(error), "channel_protocol": PROTOCOL}
        except (OSError, ValueError, TypeError, KeyError) as error:
            self.close_connection = True
            status = 400
            result = {"ok": False, "error": str(error) if isinstance(error, ValueError) else type(error).__name__, "channel_protocol": PROTOCOL}
            if getattr(error, "recovery_path", None):
                result["recovery_path"] = error.recovery_path
                result["retry_safe"] = False
            if getattr(error, "git_limits", None):
                result["git_limits"] = error.git_limits
            if getattr(error, "outcome_unknown", False):
                result.update(outcome_unknown=True, retry_safe=False, execution_state="unknown")
        try:
            send_json(self, app.channel, status, result)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True  # Dispatch is never repeated after delivery failure.

    do_GET = do_POST = _handle


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # Linux SO_REUSEADDR permits restart through TIME_WAIT. SO_REUSEPORT is
    # deliberately absent: an existing listening Agent still owns the port.
    allow_reuse_address = True

    def __init__(self, app, port=None):
        self.app = app
        self._slots = threading.BoundedSemaphore(16)
        super().__init__(("127.0.0.1", app.port if port is None else port), Handler)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, *args):
        try:
            super().process_request_thread(*args)
        finally:
            self._slots.release()


def main(argv=None):
    parser = argparse.ArgumentParser(description="BLAZAR Linux Agent — ordinary user, loopback, signed channel")
    parser.add_argument("--base", type=Path, required=True)
    args = parser.parse_args(argv)
    if not sys.platform.startswith("linux") or os.geteuid() == 0:
        parser.error("run as an ordinary Linux user, never root")
    app = LinuxAgent(args.base)
    try:
        with Server(app) as server:
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
