"""Shared, owner-enrolled interactive ConPTY sessions.

Uses the same native PTY and anonymous-pipe console as Personal Bridge.
No new network service, command grant, or desktop capture. Session IDs belong
to this MCP process. A disconnected/restarted server never replays a command.
"""
from __future__ import annotations

import atexit
import os
import re
import secrets
import subprocess
import threading
import time

from installers.safe_files import InstallError
from agents.windows.visible_console import VisibleConsole
from .files_terminal import executable_hash

KEYS = {"ctrl+c": "\x03", "ctrl+d": "\x04", "ctrl+z": "\x1a", "tab": "\t",
        "esc": "\x1b", "up": "\x1b[A", "down": "\x1b[B", "left": "\x1b[D",
        "right": "\x1b[C", "enter": "\r"}
MAX_BUFFER = 1_000_000


class Session:
    def __init__(self, sid, grant, cwd, runtime, visible):
        from winpty import PTY, Backend
        from agents.windows.browser_job import OwnedBrowserWorkerJob
        self.sid, self.grant, self.runtime = sid, grant, runtime
        self.console = None
        self.buffer, self.base = bytearray(), 0
        self.lock = threading.RLock()
        self.alive, self.closed = True, False
        self.pty = None
        self.job = None
        self.pid = None
        self.process_handle = None
        self.reader = None
        self.last_activity = self.created = time.monotonic()
        try:
            if visible:
                self.console = VisibleConsole(sid)
            size = (self.console.cols, self.console.rows) if self.console else (120, 35)
            self.pty = PTY(*size, backend=int(Backend.ConPTY))
            self.job = OwnedBrowserWorkerJob()
            # Exact pre-enrolled executable and argv, no implicit shell and no
            # inherited API credentials. The process is not an OS sandbox.
            allowed = {"systemroot","windir","systemdrive","temp","tmp","path","pathext",
                       "comspec","home","userprofile","localappdata","appdata","lang","lc_all"}
            env = {k:v for k,v in os.environ.items() if k.casefold() in allowed}
            envstr = "\0".join(k+"="+v for k,v in env.items())+"\0"
            if not self.pty.spawn(grant["argv"][0],
                                  " "+subprocess.list2cmdline(grant["argv"][1:]) if len(grant["argv"])>1 else None,
                                  cwd=str(cwd), env=envstr):
                raise OSError("PTY spawn failed")
            self.pid = self.pty.pid
            # Only the new PTY child is bound to this existing native Job
            # Object. We never accept a caller-supplied process ID or scan
            # unrelated processes. This follows the existing spawn/assign
            # boundary; not a suspended-launch guarantee.
            api = self.job.api
            handle = api.OpenProcess(0x0100 | 0x0001 | 0x1000 | 0x00100000, False, self.pid)
            if not handle:
                raise OSError("PTY process ownership unavailable")
            if not self.pty.isalive() or api.GetProcessId(handle)!=self.pid:
                api.CloseHandle(handle)
                raise OSError("PTY child identity changed")
            self.process_handle = handle
            if not api.AssignProcessToJobObject(self.job.handle, handle):
                # Only the exact retained newly-created process handle.
                from ctypes import wintypes
                api.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
                api.TerminateProcess.restype = wintypes.BOOL
                api.TerminateProcess(handle, 1)
                raise OSError("PTY child job assignment failed")
            self.reader = threading.Thread(target=self._read_loop, daemon=True)
            self.reader.start()
            if self.console:
                self.console.attach(self)
        except BaseException:
            self.stop()
            raise

    def visible(self):
        return self.console is not None and self.console.is_open()

    def show(self):
        if self.visible():
            return
        console = VisibleConsole(self.sid)
        try:
            self.pty.set_size(console.cols, console.rows)
            self.console = console
            console.attach(self, replay=False)
        except BaseException:
            console.close()
            raise

    def _read_loop(self):
        check_at = 0.0
        try:
            while self.alive:
                now = time.monotonic()
                if now >= check_at:
                    check_at = now + 1
                    # Revoking the existing local command/module revokes the
                    # live session too. No additional control-transfer state.
                    self.runtime.access()
                    if now-self.last_activity > 1800 or now-self.created > 7200:
                        break
                try:
                    chunk = self.pty.read(blocking=False)
                except Exception:
                    # Same nonblocking-reader behavior as Personal ConPTY.
                    chunk = ""
                if chunk:
                    data = chunk.encode("utf-8","replace") if isinstance(chunk,str) else chunk
                    with self.lock:
                        self.buffer.extend(data)
                        self.last_activity = now
                        excess = len(self.buffer)-MAX_BUFFER
                        if excess > 0:
                            del self.buffer[:excess]
                            self.base += excess
                elif not self.pty.isalive():
                    break
                else:
                    time.sleep(.03)
        except Exception:
            # No exception containing terminal content is exposed or logged.
            pass
        finally:
            self.stop()

    def write(self, text):
        if not self.alive:
            raise ValueError("terminal ended")
        self.runtime.access()
        self.pty.write(text)
        self.last_activity = time.monotonic()

    def output(self, offset, max_bytes):
        with self.lock:
            start = min(max(offset-self.base,0),len(self.buffer))
            data = bytes(self.buffer[start:start+max_bytes])
            return {"ok":True,"session_id":self.sid,"data":data.decode("utf-8","replace"),
                    "offset":offset,"next_offset":self.base+start+len(data),
                    "alive":self.alive,"visible":self.visible(),
                    "lost_before_offset":self.base if offset<self.base else None}

    def stop(self):
        with self.lock:
            if self.closed:
                return
            self.closed, self.alive = True, False
        if self.console:
            self.console.close()
        if self.pty:
            try:
                self.pty.cancel_io()
            except Exception:
                pass
        if self.job:
            self.job.close()
            handle=self.process_handle
            self.process_handle=None
            if handle:
                try:
                    from ctypes import wintypes
                    self.job.api.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]
                    self.job.api.WaitForSingleObject.restype=wintypes.DWORD
                    if self.job.api.WaitForSingleObject(handle,5000)!=0:
                        raise OSError("PTY exit not verified")
                finally:
                    self.job.api.CloseHandle(handle)
        if self.reader is not None and self.reader is not threading.current_thread():
            self.reader.join(timeout=3)
        if self.reader is None or self.reader is threading.current_thread() or not self.reader.is_alive():
            self.pty=None

    def info(self):
        return {"session_id":self.sid,"command_id":self.grant["id"],"pid":self.pid,
                "alive":self.alive,"visible":self.visible()}


class Sessions:
    def __init__(self, runtime):
        self.runtime = runtime
        self.sessions = {}
        self.keys = {}
        self.lock = threading.RLock()
        atexit.register(self.close)

    def start(self, command_id=None, client_key=None, session_id=None, visible=True):
        if type(visible) is not bool:
            raise ValueError("visible must be boolean")
        paths = self.runtime.access()
        with self.lock:
            if session_id:
                s=self.get(session_id)
                if not s.alive:
                    raise ValueError("terminal ended")
                if command_id is not None and command_id != s.grant["id"]:
                    raise ValueError("session command differs")
                if visible:
                    s.show()
                return {"ok":True,**s.info(),"reused":True}
            if not isinstance(command_id,str):
                raise ValueError("locally enrolled interactive command ID required")
            grant=next((g for g in self.runtime.initial.get("terminal_commands",[])
                        if g["id"]==command_id and g.get("interactive") is True),None)
            if grant is None:
                raise ValueError("no interactive owner grant")
            if executable_hash(grant["argv"][0])!=grant["sha256"]:
                raise ValueError("approved executable changed")
            if client_key is not None:
                if not isinstance(client_key,str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}",client_key):
                    raise ValueError("invalid client key")
                if client_key in self.keys:
                    s=self.get(self.keys[client_key])
                    if s.grant["id"]!=command_id or not s.alive:
                        raise ValueError("key already used; do not replay")
                    if visible:
                        s.show()
                    return {"ok":True,**s.info(),"reused":True}
            if sum(s.alive for s in self.sessions.values())>=4 or len(self.sessions)>=100:
                raise ValueError("session limit reached; close or reconnect")
            cwd=paths.check(grant["cwd"])
            if not cwd.is_dir():
                raise ValueError("working directory unavailable")
            sid=secrets.token_hex(16)
            s=Session(sid,grant,cwd,self.runtime,visible)
            self.sessions[sid]=s
            if client_key:
                self.keys[client_key]=sid
            return {"ok":True,**s.info(),"reused":False}

    def get(self,sid):
        if not isinstance(sid,str) or sid not in self.sessions:
            raise ValueError("session not attached to this MCP process")
        return self.sessions[sid]

    def input(self,session_id,text=None,enter=True,keys=None):
        self.runtime.access()
        keys=[] if keys is None else keys
        if not isinstance(keys,list) or len(keys)>100 or any(k not in KEYS for k in keys):
            raise ValueError("unsupported control key")
        if type(enter) is not bool or (text is not None and not isinstance(text,str)):
            raise ValueError("invalid terminal input")
        data="".join(KEYS[k] for k in keys)
        if text is not None:
            data+=text+("\r" if enter else "")
        if not data or len(data.encode("utf-8"))>16000:
            raise ValueError("invalid input length")
        self.get(session_id).write(data)
        return {"ok":True,"session_id":session_id,"bytes":len(data.encode("utf-8"))}

    def output(self,session_id,offset=0,max_bytes=65536):
        self.runtime.access()
        if type(offset) is not int or offset<0 or type(max_bytes) is not int or not 1<=max_bytes<=65536:
            raise ValueError("invalid output cursor or limit")
        return self.get(session_id).output(offset,max_bytes)

    def stop(self,session_id):
        self.runtime.access()
        self.get(session_id).stop()
        return {"ok":True,"stopped":True,"session_id":session_id}

    def list(self):
        self.runtime.access()
        return {"ok":True,"sessions":[s.info() for s in self.sessions.values()]}

    def close(self):
        for s in list(self.sessions.values()):
            try:
                s.stop()
            except Exception:
                pass
