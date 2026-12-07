"""OS-owned locks and exact owned process trees for the tunnel supervisor.

Windows children start suspended, enter a kill-on-close Job Object and only
then resume. No taskkill, process-name search, borrowed SSH process or PID-only
termination is used. The POSIX backend supports isolated OpenSSH fixtures.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time


class LockBusy(OSError):
    pass


def _win():
    if os.name != "nt":
        raise OSError("Windows API required")
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    H, D, B, P = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, ctypes.c_void_p
    signatures = {
        "CreateFileW": ([wintypes.LPCWSTR, D, D, P, D, D, H], H),
        "CloseHandle": ([H], B), "GetCurrentProcess": ([], H),
        "OpenProcess": ([D, B, D], H), "GetProcessTimes": ([H, P, P, P, P], B),
        "WaitForSingleObject": ([H, D], D), "TerminateProcess": ([H, wintypes.UINT], B),
        "QueryFullProcessImageNameW": ([H, D, wintypes.LPWSTR, P], B),
        "CreateJobObjectW": ([P, wintypes.LPCWSTR], H),
        "SetInformationJobObject": ([H, ctypes.c_int, P, D], B),
        "AssignProcessToJobObject": ([H, H], B),
        "TerminateJobObject": ([H, wintypes.UINT], B),
        "QueryInformationJobObject": ([H, ctypes.c_int, P, D, P], B),
        "CreateToolhelp32Snapshot": ([D, D], H),
        "Thread32First": ([H, P], B), "Thread32Next": ([H, P], B),
        "OpenThread": ([D, B, D], H), "GetProcessIdOfThread": ([H], D),
        "ResumeThread": ([H], D),
    }
    for name, (arguments, result) in signatures.items():
        fn = getattr(api, name); fn.argtypes, fn.restype = arguments, result
    return api


def _created(api, handle):
    values = [wintypes.FILETIME() for _ in range(4)]
    if not api.GetProcessTimes(handle, *(ctypes.byref(v) for v in values)):
        raise ctypes.WinError(ctypes.get_last_error())
    return str(values[0].dwHighDateTime << 32 | values[0].dwLowDateTime)


def _image(api, handle):
    length = wintypes.DWORD(32768)
    text = ctypes.create_unicode_buffer(length.value)
    if not api.QueryFullProcessImageNameW(handle, 0, text, ctypes.byref(length)):
        raise ctypes.WinError(ctypes.get_last_error())
    return os.path.normcase(os.path.realpath(text.value))


def process_identity(pid=None):
    pid = os.getpid() if pid is None else pid
    if type(pid) is not int or pid < 1:
        raise ValueError("invalid process identity")
    if os.name == "nt":
        api = _win(); handle = api.OpenProcess(0x101000, False, pid)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if api.WaitForSingleObject(handle, 0) != 258:
                raise ProcessLookupError("process exited")
            return {"pid": pid, "created": _created(api, handle), "image": _image(api, handle)}
        finally:
            api.CloseHandle(handle)
    raw = Path(f"/proc/{pid}/stat").read_text("ascii")
    fields = raw[raw.rfind(")") + 2:].split()
    if fields[0] == "Z":
        raise ProcessLookupError("process exited")
    return {"pid": pid, "created": fields[19], "image": os.path.realpath(f"/proc/{pid}/exe")}


def valid_identity(value):
    return (isinstance(value, dict) and set(value) == {"pid", "created", "image"}
            and type(value["pid"]) is int and value["pid"] > 0
            and isinstance(value["created"], str) and value["created"].isdigit()
            and len(value["created"]) <= 24 and isinstance(value["image"], str)
            and bool(value["image"]) and len(value["image"]) <= 32768)


def identity_alive(expected):
    if not valid_identity(expected):
        return False
    try:
        return process_identity(expected["pid"]) == expected
    except (FileNotFoundError, ProcessLookupError):
        return False
    except OSError as error:
        if os.name == "nt" and getattr(error, "winerror", None) == 87:
            return False
        raise


def terminate_identity(expected, timeout=5):
    """Guard watchdog only: compare creation time and image on the retained handle."""
    if not valid_identity(expected) or expected["pid"] == os.getpid():
        raise ValueError("invalid watchdog target")
    if os.name == "nt":
        api = _win(); handle = api.OpenProcess(0x101001, False, expected["pid"])
        if not handle:
            if ctypes.get_last_error() == 87:
                return False
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if (api.WaitForSingleObject(handle, 0) != 258 or
                    _created(api, handle) != expected["created"] or _image(api, handle) != expected["image"]):
                return False
            if not api.TerminateProcess(handle, 73):
                raise ctypes.WinError(ctypes.get_last_error())
            if api.WaitForSingleObject(handle, int(timeout * 1000)) != 0:
                raise TimeoutError("owned guard did not exit")
            return True
        finally:
            api.CloseHandle(handle)
    # Linux pidfd retains identity across PID reuse, unlike a later os.kill(pid).
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise OSError("pidfd required by the POSIX fixture watchdog")
    fd = os.pidfd_open(expected["pid"])
    try:
        if process_identity(expected["pid"]) != expected:
            return False
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        import select
        ready, _, _ = select.select([fd], [], [], timeout)
        if not ready:
            raise TimeoutError("owned guard did not exit")
        return True
    finally:
        os.close(fd)


class ProfileLock:
    """An open OS lock is authoritative; persistent lock-file existence is not."""
    def __init__(self, path):
        self.path, self.handle, self.fd = Path(path), None, None

    def acquire(self):
        from installers.safe_files import InstallError, no_links, private_new_file
        no_links(self.path)
        try:
            private_new_file(self.path, b"\0")
        except InstallError as error:
            if error.code != "FILE_EXISTS":
                raise
        if os.name == "nt":
            api = _win()
            handle = api.CreateFileW(str(self.path), 0xC0000000, 0, None, 3, 0x00200000, None)
            if handle is None or handle == ctypes.c_void_p(-1).value:
                error = ctypes.get_last_error()
                if error in {32, 33}:
                    raise LockBusy("profile is already owned")
                raise ctypes.WinError(error)
            try:
                from installers.safe_files import _assert_private_handle
                _assert_private_handle(handle)
            except Exception:
                api.CloseHandle(handle)
                raise
            self.handle = handle
        else:
            import fcntl
            fd = os.open(self.path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_mode & 0o077:
                    raise OSError("profile lock must be private")
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd); raise LockBusy("profile is already owned") from None
            except Exception:
                os.close(fd); raise
            self.fd = fd
        return self

    def close(self):
        if self.handle is not None:
            _win().CloseHandle(self.handle); self.handle = None
        if self.fd is not None:
            os.close(self.fd); self.fd = None

    def __enter__(self):
        return self.acquire()

    def __exit__(self, *_):
        self.close()


class OwnedProcess:
    """Retain the process handle and the entire bounded, kill-on-close child tree."""
    def __init__(self, argv, *, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                 stderr=subprocess.DEVNULL, env=None, cwd=None):
        self.proc = None; self.job = None; self.identity = None
        self._closed = False
        try:
            if os.name == "nt":
                self._create_job()
                self.proc = subprocess.Popen(argv, stdin=stdin, stdout=stdout, stderr=stderr,
                    env=env, cwd=cwd, close_fds=True, bufsize=0, creationflags=0x08000004)
                api = _win()
                if not api.AssignProcessToJobObject(self.job, int(self.proc._handle)):
                    raise ctypes.WinError(ctypes.get_last_error())
                self.identity = process_identity(self.proc.pid)
                self._resume()
            else:
                # No Python preexec_fn after reader threads have started: it
                # can deadlock in the fork child. A fresh isolated interpreter
                # sets parent-death protection, checks the parent, then execs.
                launcher = [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                            "--posix-owned", str(os.getpid()), *argv]
                self.proc = subprocess.Popen(launcher, stdin=stdin, stdout=stdout, stderr=stderr,
                    env=env, cwd=cwd, close_fds=True, bufsize=0, start_new_session=True)
                try:
                    self.identity = process_identity(self.proc.pid)
                    end = time.monotonic() + 2
                    expected_image = os.path.realpath(argv[0])
                    while self.identity["image"] != expected_image and time.monotonic() < end:
                        time.sleep(.005)
                        self.identity = process_identity(self.proc.pid)
                except ProcessLookupError:
                    # An unreaped direct child cannot have its PID reused.
                    self.identity = None
        except Exception:
            if self.proc is not None:
                try: self.proc.kill(); self.proc.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired): pass
            if self.job is not None:
                _win().CloseHandle(self.job); self.job = None
            raise

    def _create_job(self):
        class Basic(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]
        class Extended(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", Basic), ("IoInfo", ctypes.c_ulonglong * 6),
                        ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]
        api = _win(); self.job = api.CreateJobObjectW(None, None)
        if not self.job:
            raise ctypes.WinError(ctypes.get_last_error())
        info = Extended(); info.BasicLimitInformation.LimitFlags = 0x00002000  # KILL_ON_JOB_CLOSE
        if not api.SetInformationJobObject(self.job, 9, ctypes.byref(info), ctypes.sizeof(info)):
            raise ctypes.WinError(ctypes.get_last_error())

    def _resume(self):
        class Thread(ctypes.Structure):
            _fields_ = [("size", wintypes.DWORD), ("usage", wintypes.DWORD), ("tid", wintypes.DWORD),
                        ("pid", wintypes.DWORD), ("base", wintypes.LONG), ("delta", wintypes.LONG), ("flags", wintypes.DWORD)]
        api = _win(); snapshot = api.CreateToolhelp32Snapshot(4, 0); handle = None
        if snapshot == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            entry = Thread(); entry.size = ctypes.sizeof(entry); found = []
            more = api.Thread32First(snapshot, ctypes.byref(entry))
            while more:
                if entry.pid == self.proc.pid: found.append(entry.tid)
                more = api.Thread32Next(snapshot, ctypes.byref(entry))
            if len(found) != 1: raise OSError("suspended child primary thread is ambiguous")
            handle = api.OpenThread(2 | 0x0800, False, found[0])
            if not handle or api.GetProcessIdOfThread(handle) != self.proc.pid:
                raise OSError("suspended child thread ownership mismatch")
            if api.ResumeThread(handle) != 1:
                raise OSError("suspended child did not resume exactly once")
        finally:
            if handle: api.CloseHandle(handle)
            api.CloseHandle(snapshot)

    def active_count(self):
        if os.name != "nt":
            return 0 if self.proc.poll() is not None else 1
        class Accounting(ctypes.Structure):
            _fields_ = [("times", ctypes.c_longlong * 4), ("faults", wintypes.DWORD),
                        ("total", wintypes.DWORD), ("active", wintypes.DWORD), ("terminated", wintypes.DWORD)]
        info = Accounting()
        if not _win().QueryInformationJobObject(self.job, 1, ctypes.byref(info), ctypes.sizeof(info), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return int(info.active)

    def poll(self):
        return self.proc.poll()

    def terminate(self, timeout=5):
        if self._closed: return
        if os.name == "nt":
            if self.active_count() and not _win().TerminateJobObject(self.job, 75):
                raise ctypes.WinError(ctypes.get_last_error())
            end = time.monotonic() + timeout
            while self.active_count():
                if time.monotonic() >= end: raise TimeoutError("owned process tree termination unconfirmed")
                time.sleep(.02)
        else:
            # An unreaped direct child reserves its PID/PGID. After poll/wait
            # reaped it, a bare killpg could target a reused unrelated group.
            # POSIX is an isolated direct-SSH fixture backend, not the Windows
            # product's descendant-ownership guarantee.
            if self.proc.returncode is None:
                try: os.killpg(self.proc.pid, signal.SIGKILL)
                except ProcessLookupError: pass
        self.proc.wait(timeout=timeout)

    def close(self):
        if self._closed: return
        try:
            self.terminate()
        finally:
            if self.job is not None:
                _win().CloseHandle(self.job); self.job = None
            for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                if stream is not None:
                    try: stream.close()
                    except OSError: pass
            self._closed = True


if __name__ == "__main__":
    if os.name == "nt" or len(sys.argv) < 4 or sys.argv[1] != "--posix-owned":
        raise SystemExit(2)
    parent = int(sys.argv[2])
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        raise SystemExit(74)
    os.execvpe(sys.argv[3], sys.argv[3:], os.environ)
