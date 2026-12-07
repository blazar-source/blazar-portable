"""Windows owner-scoped lifetime for an isolated browser worker.

The Agent owns a non-inheritable Job Object configured with
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE. Chromium descendants launched by the
worker join the same job by default. If the Agent process crashes or is
terminated, the kernel closes its handle and reaps the isolated worker tree.

Only a process directly started by the caller may be assigned. Never use
enumeration/PID-only termination of existing processes or personal Chrome.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import subprocess


KILL_ON_JOB_CLOSE = 0x00002000
PROCESS_SET_QUOTA = 0x0100
PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9


class _BasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class _ExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimitInformation),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class OwnedBrowserWorkerJob:
    """A close-on-crash native handle; caller keeps it alive with the worker."""

    def __init__(self):
        if os.name != "nt":
            raise OSError("isolated browser Job Objects require Windows")
        api = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = wintypes.HANDLE
        api.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        api.CreateJobObjectW.restype = handle
        api.SetInformationJobObject.argtypes = [
            handle, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ]
        api.SetInformationJobObject.restype = wintypes.BOOL
        api.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        api.OpenProcess.restype = handle
        api.GetProcessId.argtypes = [handle]
        api.GetProcessId.restype = wintypes.DWORD
        api.AssignProcessToJobObject.argtypes = [handle, handle]
        api.AssignProcessToJobObject.restype = wintypes.BOOL
        api.CloseHandle.argtypes = [handle]
        api.CloseHandle.restype = wintypes.BOOL
        self.api = api
        self.handle = api.CreateJobObjectW(None, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        info = _ExtendedLimitInformation()
        info.BasicLimitInformation.LimitFlags = KILL_ON_JOB_CLOSE
        if not api.SetInformationJobObject(
            self.handle, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info), ctypes.sizeof(info)
        ):
            error = ctypes.WinError(ctypes.get_last_error())
            self.close()
            raise error

    def assign_new_child(self, child: subprocess.Popen) -> None:
        """Bind only the Popen-owned new child, never an enumerated process."""
        if not self.handle:
            raise OSError("browser job closed")
        if not isinstance(child, subprocess.Popen) or child.poll() is not None:
            raise ValueError("only live directly spawned child may be assigned")
        pid = int(child.pid)
        rights = PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION
        handle = self.api.OpenProcess(rights, False, pid)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if self.api.GetProcessId(handle) != pid:
                raise OSError("new worker PID identity changed")
            if not self.api.AssignProcessToJobObject(self.handle, handle):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            self.api.CloseHandle(handle)

    def close(self) -> None:
        handle = getattr(self, "handle", None)
        self.handle = None
        if handle:
            if not self.api.CloseHandle(handle):
                raise ctypes.WinError(ctypes.get_last_error())

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
