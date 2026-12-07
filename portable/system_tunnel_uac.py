"""Narrow Windows UAC request for ONE fixed official tunnel-client install.

Runs only the same frozen BLAZAR-Portable.exe with a fixed CLI operation and
no browser-controlled paths, arguments, URLs or secrets. This code never
elevates the normal wizard, its Python source checkout or arbitrary shell.
"""
from __future__ import annotations
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import stat

CONFIRM_SYSTEM = "install-official-tunnel-client-for-all-users"
COMMAND = "tunnel-client-system-install"
COMMAND_CONFIRM = "INSTALL-VERIFIED-OFFICIAL-TUNNEL"
MAX_WAIT_MS = 240000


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


def _result(state: str, **kwargs):
    return {"ok": state == "installed", "scope": "system", "state": state,
            "admin_required": True, **kwargs}


def _native_request(launch: dict) -> dict:
    from .tunnel_client_install import system_install_status
    if launch.get("kind") != "bundled":
        return _result("requires_bundle", message="Для системной установки используй готовый Portable EXE.")
    filename = Path(launch.get("command", "")).absolute()
    # Fixed frozen executable only. No user-controlled elevated script.
    if (filename.name.lower() != "blazar-portable.exe" or not filename.is_file()
        or filename.is_symlink() or
        getattr(filename.lstat(), "st_file_attributes", 0) &
            getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
        return _result("requires_bundle", message="Не найден проверенный Portable EXE.")
    if os.name != "nt":
        return _result("unavailable", message="Только Windows UAC.")

    kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    shell=ctypes.WinDLL("shell32",use_last_error=True)
    kernel.GetCurrentProcessId.argtypes=[];kernel.GetCurrentProcessId.restype=wintypes.DWORD
    kernel.ProcessIdToSessionId.argtypes=[wintypes.DWORD,ctypes.POINTER(wintypes.DWORD)]
    kernel.ProcessIdToSessionId.restype=wintypes.BOOL
    kernel.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]
    kernel.WaitForSingleObject.restype=wintypes.DWORD
    kernel.GetExitCodeProcess.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.DWORD)]
    kernel.GetExitCodeProcess.restype=wintypes.BOOL
    kernel.CloseHandle.argtypes=[wintypes.HANDLE];kernel.CloseHandle.restype=wintypes.BOOL
    shell.IsUserAnAdmin.argtypes=[];shell.IsUserAnAdmin.restype=wintypes.BOOL
    shell.ShellExecuteExW.argtypes=[ctypes.POINTER(_ShellExecuteInfo)]
    shell.ShellExecuteExW.restype=wintypes.BOOL

    session=wintypes.DWORD()
    if not kernel.ProcessIdToSessionId(kernel.GetCurrentProcessId(),ctypes.byref(session)) or session.value==0:
        return _result("unavailable", message="UAC требует интерактивного сеанса Windows.")
    params=COMMAND+" --confirm "+COMMAND_CONFIRM
    # If already elevated, execute the same fixed worker without another UAC.
    if shell.IsUserAnAdmin():
        from .tunnel_client_install import system_install_worker
        try:
            status=system_install_worker()
        except (ValueError,OSError) as exc:
            return _result("install_failed", message="Системная установка не завершилась.")
        return _result("installed" if status["installed"] else "install_failed")

    si=_ShellExecuteInfo()
    si.cbSize=ctypes.sizeof(si)
    si.fMask=0x40 | 0x100  # SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC
    si.lpVerb="runas"
    si.lpFile=str(filename)
    si.lpParameters=params
    si.lpDirectory=str(filename.parent)
    si.nShow=1
    ctypes.set_last_error(0)
    if not shell.ShellExecuteExW(ctypes.byref(si)):
        code=ctypes.get_last_error()
        return _result({1223:"cancelled",5:"denied"}.get(code,"uac_failed"),
                       message="Запрос Windows UAC отменён или не выполнен.")
    if not si.hProcess:
        return _result("outcome_unknown",retry_safe=False,
                       message="Windows не подтвердила завершение установки.")
    try:
        wait=kernel.WaitForSingleObject(si.hProcess,MAX_WAIT_MS)
        if wait!=0:
            return _result("outcome_unknown",retry_safe=False,
                           message="Установка могла продолжиться. Проверь состояние, не повторяя её вслепую.")
        exit_code=wintypes.DWORD()
        if not kernel.GetExitCodeProcess(si.hProcess,ctypes.byref(exit_code)):
            return _result("outcome_unknown",retry_safe=False,
                           message="Не удалось проверить результат установки.")
        status=system_install_status()
        if exit_code.value==0 and status.get("installed"):
            return _result("installed",version=status["version"])
        return _result("install_failed",message="Установка завершилась ошибкой; существующие службы не менялись.")
    finally:
        kernel.CloseHandle(si.hProcess)


def request_system_install(launch: dict, confirmation: object, *, dispatcher=None) -> dict:
    if confirmation != CONFIRM_SYSTEM:
        return _result("confirmation_required",message="Подтверди системную установку. Windows покажет UAC.")
    if os.name != "nt":
        return _result("unavailable",message="Windows UAC недоступен на этой системе.")
    return (dispatcher or _native_request)(launch)
