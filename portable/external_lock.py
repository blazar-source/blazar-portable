"""Nonblocking, crash-releasing locks for the external manager.

The marker is permanent; ownership is the open OS handle, not the marker's
existence. A pre-v2 empty lock is never guessed to be stale. Old builds fail
closed on the marker: do not run mixed manager revisions against one registry.
"""
from __future__ import annotations

from contextlib import contextmanager
import errno
import os
from pathlib import Path
import stat

from installers.safe_files import (
    absolute_path, private_new_file, InstallError, _windows_file_fd,
)

MARKER = b"BLAZAR external manager OS lock v1\n"


def _busy():
    return InstallError("LOCKED", "Внешний MCP сейчас занят другой операцией.")


@contextmanager
def _native_lock(fd):
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        import msvcrt

        class OVERLAPPED(ctypes.Structure):
            _fields_ = [
                ("Internal", ctypes.c_size_t),
                ("InternalHigh", ctypes.c_size_t),
                ("Offset", wintypes.DWORD),
                ("OffsetHigh", wintypes.DWORD),
                ("hEvent", wintypes.HANDLE),
            ]

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        lock = kernel.LockFileEx
        unlock = kernel.UnlockFileEx
        lock.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                         wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(OVERLAPPED)]
        unlock.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                           wintypes.DWORD, ctypes.POINTER(OVERLAPPED)]
        lock.restype = unlock.restype = wintypes.BOOL
        handle = msvcrt.get_osfhandle(fd)
        # Lock a byte beyond the marker so a competing reader can inspect it.
        region = OVERLAPPED()
        region.Offset = 4096
        if not lock(handle, 3, 0, 1, 0, ctypes.byref(region)):
            if ctypes.get_last_error() in (32, 33):
                raise _busy()
            raise InstallError("EXTERNAL_LOCK_FAILED", "Не удалось получить системную блокировку.")
        try:
            yield
        finally:
            unlock(handle, 0, 1, 0, ctypes.byref(region))
    else:
        import fcntl
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                raise _busy() from None
            raise
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)


@contextmanager
def external_lock(path: Path):
    path = absolute_path(path)
    if not path.exists():
        try:
            private_new_file(path, MARKER)
        except InstallError as exc:
            if exc.code != "FILE_EXISTS":
                raise
    fd = (_windows_file_fd(path, False) if os.name == "nt" else
          os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                  getattr(os, "O_NONBLOCK", 0)))
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                getattr(info, "st_file_attributes", 0) & 0x400 or
                (os.name != "nt" and (info.st_uid != os.getuid() or info.st_mode & 0o077))):
            raise InstallError("EXTERNAL_LOCK_NOT_PRIVATE", "Недопустимый файл блокировки.")
        if os.read(fd, len(MARKER) + 1) != MARKER:
            raise InstallError("EXTERNAL_LEGACY_LOCK",
                "Обнаружена старая блокировка. Сначала останови старый экземпляр менеджера.")
        with _native_lock(fd):
            yield
    finally:
        os.close(fd)
