"""Native POSIX PTY sessions, retaining the Linux 0.4.0 API and buffer semantics.

No fork/preexec callback runs inside the threaded HTTP server. A tiny exec
helper obtains the controlling TTY. Old session keys survive Agent restart as
unknown outcomes; they never silently start the original command again.
"""
from __future__ import annotations

import fcntl
import hashlib
import os
from pathlib import Path
import pty
import re
import select
import secrets
import shutil
import signal
import struct
import subprocess
import sys
import termios
import threading
import time

from agents.linux.storage import fingerprint, process_identity, process_alive


KEYS = {"ctrl+c": "\x03", "ctrl+d": "\x04", "ctrl+z": "\x1a", "tab": "\t", "esc": "\x1b",
        "up": "\x1b[A", "down": "\x1b[B", "left": "\x1b[D", "right": "\x1b[C", "enter": "\r"}


def shell_argv(shell, command):
    if command is not None:
        if not isinstance(command, str) or not command.strip() or len(command.encode()) > 64_000 or "\x00" in command:
            raise ValueError("invalid terminal command")
        return ["/bin/bash", "--noprofile", "--norc", "-c", command]
    if shell == "bash":
        return ["/bin/bash", "--noprofile", "--norc", "-i"]
    if shell == "python":
        return [sys.executable, "-i"]
    if shell in {"node", "codex"}:
        executable = shutil.which(shell)
        if executable:
            return [executable] + (["-i"] if shell == "node" else [])
        raise ValueError(shell + " executable unavailable")
    raise ValueError("unsupported terminal shell")


def visible_environment():
    screen = shutil.which("screen")
    terminal = shutil.which("ptyxis")
    if not screen or not terminal:
        raise ValueError("visible terminal requires installed GNU Screen and Ptyxis")
    env = {**os.environ, "TERM": "xterm-256color", "SCREENRC": "/dev/null", "SYSSCREENRC": "/dev/null"}
    if not (env.get("DISPLAY") or env.get("WAYLAND_DISPLAY")):
        result = subprocess.run(["systemctl", "--user", "show-environment"],
                                capture_output=True, text=True, timeout=3)
        for line in result.stdout.splitlines():
            key, _, value = line.partition("=")
            if key in {"DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS"}:
                env[key] = value
    if not (env.get("DISPLAY") or env.get("WAYLAND_DISPLAY")):
        raise ValueError("no graphical desktop available")
    return screen, terminal, env


class PtySession:
    def __init__(self, sid, argv, cwd, paths, record, journal, visible_env=None):
        self.sid, self.record, self.journal = sid, record, journal
        self.visible_env = visible_env
        self.screen_name = "blazar-" + sid if visible_env else None
        self.screen_id = None
        self.display_process = None
        if visible_env:
            argv = [visible_env[0], "-c", "/dev/null", "-U", "-m", "-S", self.screen_name, *argv]
        self.buf, self.base = bytearray(), 0
        self.lock = threading.RLock()
        self.process_lock = threading.RLock()
        self.write_lock = threading.Lock()
        self.last = self.started = time.monotonic()
        self.alive, self.reaped, self.closed = True, False, False
        master, slave = pty.openpty()
        self.fd = master
        self.process = None
        self.identity = None
        self.reader = None
        try:
            os.set_blocking(master, False)
            self.resize(120, 35)
            with paths.cwd(cwd) as (_, cwd_fd):
                self.process = subprocess.Popen([sys.executable, "-I", "-B", str(Path(__file__).with_name("_pty_child.py")), *argv],
                                                cwd=f"/proc/self/fd/{cwd_fd}", pass_fds=(cwd_fd,),
                                                stdin=slave, stdout=slave, stderr=slave,
                                                start_new_session=True, close_fds=True,
                                                env=visible_env[2] if visible_env else {**os.environ, "TERM": "xterm-256color"})
            self.identity = process_identity(self.process.pid)
            self.record.update(state="running", process=self.identity, result_verified=False)
            journal.write_json(sid + ".json", self.record)
            self.reader = threading.Thread(target=self._read, daemon=True)
            self.reader.start()
        except BaseException:
            if self.process is not None:
                # Popen's direct child has not been waited/reaped anywhere else;
                # even an immediate exit retains its PID until cleanup below.
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.process.wait(timeout=5)
            os.close(master)
            raise
        finally:
            os.close(slave)

    def visible(self):
        return self.display_process is not None and self.display_process.poll() is None

    def find_screen(self):
        if not self.visible_env:
            return None
        result = subprocess.run([self.visible_env[0], "-ls", self.screen_name],
                                capture_output=True, text=True, timeout=2, env=self.visible_env[2])
        match = re.search(r"\b(\d+\." + re.escape(self.screen_name) + r")\s", result.stdout)
        return match[1] if match else None

    def show_console(self):
        if self.visible():
            return
        if not self.visible_env:
            raise ValueError("start a new visible Linux terminal; an ordinary PTY is not a Screen session")
        deadline = time.monotonic() + 4
        while self.alive and time.monotonic() < deadline:
            self.screen_id = self.find_screen()
            if self.screen_id:
                break
            time.sleep(0.1)
        if not self.screen_id:
            raise ValueError("visible Screen session not available")
        screen, terminal, env = self.visible_env
        self.display_process = subprocess.Popen(
            [terminal, "--standalone", "--new-window", "--title", "BLAZAR Terminal " + self.sid[:8],
             "--", screen, "-x", self.screen_id], env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        # Ptyxis owns this window; never scan or attach to unrelated terminals.
        time.sleep(0.3)
        if self.display_process.poll() is not None:
            raise ValueError("graphical terminal did not open")

    def close_screen(self):
        if not self.visible_env:
            return
        try:
            screen_id = self.screen_id or self.find_screen()
            if screen_id:
                subprocess.run([self.visible_env[0], "-S", screen_id, "-X", "quit"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               env=self.visible_env[2], timeout=3)
        except (OSError, subprocess.SubprocessError):
            pass
        if self.display_process is not None:
            try:
                self.display_process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.display_process.terminate()
            except OSError:
                pass

    def resize(self, cols, rows):
        if type(cols) is not int or type(rows) is not int or not 20 <= cols <= 400 or not 5 <= rows <= 200:
            raise ValueError("terminal size outside supported bounds")
        # Check and ioctl share the descriptor-lifetime lock with _close_fd.
        # Initialization also uses this path: alive/closed and the lock are
        # already set before the first resize and before any process is spawned.
        with self.write_lock:
            if self.closed or not self.alive:
                raise ValueError("terminal session is closed or inactive")
            fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def _finish_process(self):
        with self.process_lock:
            if self.reaped:
                return
            self.close_screen()
            # As the parent we keep the process unreaped until group cleanup.
            if process_alive(self.identity):
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            code = self.process.wait(timeout=5)
            self.reaped = True
            self.record.update(state="finished" if code == 0 else "stopped", exit_code=code,
                               finished_at=time.time(), result_verified=True)
            try:
                self.journal.write_json(self.sid + ".json", self.record)
            except (OSError, ValueError):
                self.record.update(state="unknown", result_verified=False)

    def _read(self):
        try:
            while not self.closed:
                ready, _, _ = select.select([self.fd], [], [], 0.2)
                if not ready:
                    with self.process_lock:
                        if self.reaped or os.waitid(os.P_PID, self.process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                            break
                    continue
                data = os.read(self.fd, 65536)
                if not data:
                    break
                with self.lock:
                    self.buf.extend(data)
                    self.last = time.monotonic()
                    overflow = max(0, len(self.buf) - 1_000_000)
                    if overflow:
                        del self.buf[:overflow]
                        self.base += overflow
        except OSError:
            pass
        finally:
            self.alive = False
            try:
                self._finish_process()
            except (OSError, subprocess.SubprocessError):
                self.record.update(state="unknown", result_verified=False)
            self._close_fd()

    def write(self, data):
        raw = data.encode()
        if not raw or len(raw) > 16_000 or not self.alive:
            raise ValueError("invalid input or inactive session")
        delivered = 0
        deadline = time.monotonic() + 2
        with self.write_lock:
            if self.closed or not self.alive:
                raise ValueError("terminal session is closed or inactive")
            if self.record.get("last_input", {}).get("state") in {"prepared", "unknown"}:
                return {"ok": False, "bytes": 0, "outcome_unknown": True, "retry_safe": False,
                        "execution_state": "unknown", "error": "previous terminal input is uncertain; inspect it locally before any more input"}
            receipt = {"sha256": hashlib.sha256(raw).hexdigest(), "state": "prepared", "bytes": 0, "at": time.time()}
            self.record["last_input"] = receipt
            try:
                self.journal.write_json(self.sid + ".json", self.record)
            except (OSError, ValueError):
                receipt["state"] = "unknown"
                return {"ok": False, "bytes": 0, "outcome_unknown": False, "retry_safe": False,
                        "execution_state": "not_submitted", "error": "input intent could not be saved; no bytes sent; session input locked"}
            view = memoryview(raw)
            try:
                while view:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or self.closed or not self.alive:
                        break
                    _, writable, _ = select.select([], [self.fd], [], remaining)
                    if not writable:
                        break
                    try:
                        count = os.write(self.fd, view)
                    except BlockingIOError:
                        continue
                    except OSError:
                        break
                    delivered += count
                    view = view[count:]
                receipt.update(state="sent" if delivered == len(raw) else "unknown", bytes=delivered)
                self.journal.write_json(self.sid + ".json", self.record)
            except (OSError, ValueError):
                # A previous os.write may already have delivered a command.
                # Keep the in-memory lock even if saving unknown also fails;
                # the durable prepared receipt still forbids a safe replay.
                receipt.update(state="unknown", bytes=delivered)
                try:
                    self.journal.write_json(self.sid + ".json", self.record)
                except (OSError, ValueError):
                    pass
                return {"ok": False, "bytes": delivered, "outcome_unknown": True, "retry_safe": False,
                        "execution_state": "unknown", "error": "input may be delivered; final receipt unavailable; session input locked"}
            self.last = time.monotonic()
        if delivered != len(raw):
            return {"ok": False, "bytes": delivered, "outcome_unknown": delivered > 0,
                    "retry_safe": False, "execution_state": "unknown" if delivered else "not_submitted",
                    "error": "terminal input incomplete; inspect output; do not resend automatically"}
        return {"ok": True, "bytes": delivered}

    def output(self, offset=0, max_bytes=65536, normalize=True):
        if type(offset) is not int or offset < 0 or type(max_bytes) is not int or not 1 <= max_bytes <= 131072:
            raise ValueError("invalid terminal cursor/limit")
        with self.lock:
            start = min(max(offset - self.base, 0), len(self.buf))
            data = bytes(self.buf[start:start + max_bytes])
            text = data.decode("utf-8", "replace")
            if normalize:
                text = re.sub(r"\x1b\][^\x07]*(?:\x07|\x1b\\)", "", text)
                text = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", text).replace("\r\n", "\n")
                text = "\n".join(seg.split("\r")[-1] for seg in text.split("\n"))
            self.last = time.monotonic()
            return {"ok": True, "session_id": self.sid, "data": text, "offset": offset,
                    "next_offset": self.base + start + len(data), "alive": self.alive,
                    "buffered_bytes": len(self.buf), "lost_before_offset": self.base if offset < self.base else None}

    def stop(self):
        with self.process_lock:
            if not self.reaped and process_alive(self.identity):
                try:
                    os.killpg(self.process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            self._finish_process()
        self.alive = False
        # The reader must finish select/read before this descriptor can be
        # closed and recycled for another connection in the HTTP process.
        if self.reader is not None and self.reader is not threading.current_thread():
            self.reader.join(timeout=3)
        self._close_fd()

    def _close_fd(self):
        with self.write_lock:
            if not self.closed:
                self.closed = True
                os.close(self.fd)

    def info(self):
        return {"session_id": self.sid, "cwd": self.record["cwd"], "shell": self.record["shell"],
                "pid": self.identity["pid"], "alive": self.alive, "state": self.record["state"], "visible": self.visible()}


class Sessions:
    def __init__(self, state, paths):
        self.paths = paths
        self.journal = state.child("sessions", create=True)
        self.sessions = {}
        self.lock = threading.RLock()
        self.closed = threading.Event()
        threading.Thread(target=self._reap, daemon=True).start()

    def _reap(self):
        while not self.closed.wait(2):
            with self.lock:
                for session in self.sessions.values():
                    if session.alive and (time.monotonic() - session.last > 1800 or time.monotonic() - session.started > 7200):
                        session.stop()

    def start(self, body):
        shell = body.get("shell", "bash")
        visible = body.get("visible", False)
        if type(visible) is not bool:
            raise ValueError("visible must be boolean")
        argv = shell_argv(shell, body.get("command"))
        key = body.get("client_key")
        sid_requested = body.get("session_id")
        if key is not None and (not isinstance(key, str) or not 1 <= len(key) <= 200):
            raise ValueError("invalid session client_key")
        if sid_requested is not None and not re.fullmatch(r"[a-f0-9]{32}", sid_requested):
            raise ValueError("invalid session_id")
        if not key and not sid_requested:
            raise ValueError("stable client_key or existing session_id required")
        with self.paths.cwd(body.get("cwd")) as (cwd, _):
            request = {"argv": argv, "cwd": cwd}
            if visible:
                request["visible"] = True
            digest = fingerprint(request)
        key_hash = hashlib.sha256(key.encode()).hexdigest() if key else None
        with self.lock:
            for sid in self.journal.names():
                if not re.fullmatch(r"[a-f0-9]{32}\.json", sid):
                    continue
                record = self.journal.json(sid)
                if sid_requested == record.get("session_id") or key_hash and key_hash == record.get("key_sha256"):
                    if not sid_requested and record.get("request_sha256") != digest:
                        raise ValueError("session_key_conflict: arguments differ")
                    current = self.sessions.get(record["session_id"])
                    if current is not None and current.alive:
                        if visible:
                            current.show_console()
                        return {"ok": True, **current.info(), "reused": True}
                    return {"ok": False, "session_id": record["session_id"], "state": "interrupted_unknown",
                            "outcome_unknown": not record.get("result_verified", False), "retry_safe": False,
                            "error": "session ended or Agent restarted; inspect result; use an explicit new key for a new command"}
            if sid_requested:
                raise ValueError("unknown session_id; not starting a replacement")
            if sum(session.alive for session in self.sessions.values()) >= 4:
                raise ValueError("four concurrent sessions already active")
            if len(self.journal.names()) >= 1000:
                raise ValueError("session history limit reached; owner archival required")
            visible_env = visible_environment() if visible else None
            sid = secrets.token_hex(16)
            record = {"session_id": sid, "key_sha256": key_hash, "request_sha256": digest, "cwd": cwd,
                      "shell": shell, "state": "prepared", "created_at": time.time(), "result_verified": False}
            self.journal.write_json(sid + ".json", record, exclusive=True)
            try:
                session = PtySession(sid, argv, cwd, self.paths, record, self.journal, visible_env=visible_env)
            except (OSError, ValueError, subprocess.SubprocessError):
                return {"ok": False, "session_id": sid, "outcome_unknown": True, "retry_safe": False,
                        "error": "PTY start result unavailable; inspect workspace and journal; do not replay this key"}
            self.sessions[sid] = session
            if visible:
                try:
                    session.show_console()
                except (OSError, ValueError, subprocess.SubprocessError):
                    session.stop()
                    return {"ok": False, "session_id": sid, "error": "visible terminal failed; not replaying command",
                            "outcome_unknown": True, "retry_safe": False}
            return {"ok": True, **session.info(), "reused": False}

    def get(self, sid):
        with self.lock:
            session = self.sessions.get(sid)
        if session is None:
            raise ValueError("session not attached to this Agent; no replay or PID-only action")
        return session

    def input(self, body):
        keys = body.get("keys", [])
        if not isinstance(keys, list) or any(not isinstance(k, str) or k.lower() not in KEYS for k in keys):
            raise ValueError("unsupported terminal key")
        data = "".join(KEYS[k.lower()] for k in keys)
        if "text" in body:
            if not isinstance(body["text"], str):
                raise ValueError("text required")
            data += body["text"] + ("\r" if body.get("enter", True) else "")
        return {"session_id": body.get("session_id"), **self.get(body.get("session_id")).write(data)}

    def list(self):
        with self.lock:
            return {"ok": True, "sessions": [s.info() for s in self.sessions.values()],
                    "prior_sessions_replayed": False}

    def close(self):
        self.closed.set()
        with self.lock:
            for session in self.sessions.values():
                session.stop()
        self.journal.close()
