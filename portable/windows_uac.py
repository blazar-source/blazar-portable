"""One-operation local Windows UAC boundary.

Only a fixed, read-only DISM Hyper-V feature query may be launched. Never
elevate this application, a user-writable script, a shell, or an arbitrary
command. DISM may write its usual servicing log, but no feature is changed.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import ntpath
import os

OPERATION = "hyperv-feature-query"
DISM_ARGS = "/Online /Get-FeatureInfo /FeatureName:Microsoft-Hyper-V-All /English"
TIMEOUT_MS = 120_000

# SHELLEXECUTEINFOW's hIcon/hMonitor union occupies one HANDLE.
class _ShellExecuteInfo(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD), ("fMask", wintypes.ULONG),
        ("hwnd", wintypes.HWND), ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE), ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD), ("hIcon", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


def _result(state, **detail):
    return {"ok": state == "completed", "operation": OPERATION,
            "state": state, **detail}


def _launch_failure(code):
    state = {1223: "cancelled", 5: "denied", 1459: "unavailable"}.get(code, "launch_failed")
    return _result(state, winerror=code)


def _process_result(wait_status, exit_code=None):
    if wait_status != 0 or exit_code is None:
        return _result("outcome_unknown", retry_safe=False)
    if exit_code == 0:
        return _result("completed", exit_code=0)
    return _result("operation_failed", exit_code=exit_code)


def _native_query():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    kernel.GetCurrentProcessId.argtypes = []
    kernel.GetCurrentProcessId.restype = wintypes.DWORD
    kernel.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    kernel.ProcessIdToSessionId.restype = wintypes.BOOL
    kernel.GetSystemDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    kernel.GetSystemDirectoryW.restype = wintypes.UINT
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel.GetExitCodeProcess.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    shell.IsUserAnAdmin.argtypes = []
    shell.IsUserAnAdmin.restype = wintypes.BOOL
    shell.ShellExecuteExW.argtypes = [ctypes.POINTER(_ShellExecuteInfo)]
    shell.ShellExecuteExW.restype = wintypes.BOOL

    session = wintypes.DWORD()
    if not kernel.ProcessIdToSessionId(kernel.GetCurrentProcessId(), ctypes.byref(session)) or session.value == 0:
        return _result("unavailable", reason="interactive Windows session required")
    if shell.IsUserAnAdmin():
        # A fresh consent path must start from an ordinary token.
        return _result("already_elevated", reason="launch Portable with ordinary user rights")
    system = ctypes.create_unicode_buffer(32768)
    count = kernel.GetSystemDirectoryW(system, len(system))
    if not count or count >= len(system):
        return _result("unavailable", reason="native system directory unavailable")
    directory = system.value
    executable = ntpath.join(directory, "dism.exe")
    if not os.path.isfile(executable):
        return _result("unavailable", reason="native DISM executable unavailable")

    info = _ShellExecuteInfo()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = 0x00000040 | 0x00000100  # NOCLOSEPROCESS | NOASYNC
    info.lpVerb = "runas"
    info.lpFile = executable
    info.lpParameters = DISM_ARGS
    info.lpDirectory = directory
    info.nShow = 1  # SW_SHOWNORMAL: native consent and visible operation
    ctypes.set_last_error(0)
    if not shell.ShellExecuteExW(ctypes.byref(info)):
        return _launch_failure(ctypes.get_last_error())
    if not info.hProcess:
        return _result("outcome_unknown", retry_safe=False)
    try:
        wait = kernel.WaitForSingleObject(info.hProcess, TIMEOUT_MS)
        if wait != 0:
            # The operation might still be running. Never retry automatically
            # or terminate a privileged process from the ordinary Core.
            return _process_result(wait)
        code = wintypes.DWORD()
        if not kernel.GetExitCodeProcess(info.hProcess, ctypes.byref(code)):
            return _process_result(wait)
        return _process_result(wait, code.value)
    finally:
        kernel.CloseHandle(info.hProcess)


def query_hyperv(*, confirmed: bool = False):
    """Local owner-only diagnostic; does not read/write Portable configuration.

    Reports whether the query executed successfully, not the feature state
    itself. Native DISM output belongs to its local console. UAC display and
    consent depend on the OS policy and must be validated interactively.
    """
    if confirmed is not True:
        return _result("confirmation_required")
    if os.name != "nt":
        return _result("unavailable", reason="Windows only")
    try:
        return _native_query()
    except OSError as error:
        return _result("unavailable", winerror=getattr(error, "winerror", None))
