"""BLAZAR Win32 foreground activation helper.

Runs in a separate subprocess with a strict parent timeout, so a Windows
input-queue deadlock cannot hang the main Agent. Never sends mouse/keyboard
events; never sets foreground lock timeout; never touches secure desktop.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import sys

from gui_input import Win32InputBackend
from gui_executor import allowed_window
from chrome_support import window_fingerprint


def safe_focus(hwnd: int) -> bool:
    if type(hwnd) is not int or hwnd <= 0:
        return False
    backend = Win32InputBackend()
    target = backend.window(hwnd)
    if target is None or not allowed_window(target):
        return False
    if not backend.desktop_unlocked() or not backend.modifiers_released():
        return False
    if backend.foreground() == hwnd:
        return True

    u = backend.user32
    k = backend.kernel32
    u.AttachThreadInput.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.BOOL]
    u.AttachThreadInput.restype = wintypes.BOOL
    u.PeekMessageW.argtypes = [ctypes.c_void_p, wintypes.HWND,
                               wintypes.UINT, wintypes.UINT, wintypes.UINT]
    u.PeekMessageW.restype = wintypes.BOOL
    k.GetCurrentThreadId.restype = wintypes.DWORD

    current = int(k.GetCurrentThreadId())
    foreground = backend.foreground()
    foreground_tid = int(u.GetWindowThreadProcessId(wintypes.HWND(foreground), None))
    target_tid = int(u.GetWindowThreadProcessId(wintypes.HWND(hwnd), None))
    if not foreground_tid or not target_tid or foreground == hwnd:
        return False

    # Creating a Win32 message queue is a prerequisite for AttachThreadInput.
    msg = ctypes.create_string_buffer(64)
    u.PeekMessageW(ctypes.byref(msg), None, 0, 0, 0)

    connected = []
    try:
        for other in (foreground_tid, target_tid):
            if other != current and other not in connected:
                if not u.AttachThreadInput(current, other, True):
                    return False
                connected.append(other)

        refreshed = backend.window(hwnd)
        if (refreshed is None or window_fingerprint(refreshed) != window_fingerprint(target)):
            return False
        if not backend.desktop_unlocked():
            return False
        u.SetForegroundWindow(wintypes.HWND(hwnd))
        return backend.foreground() == hwnd
    finally:
        for other in reversed(connected):
            u.AttachThreadInput(current, other, False)


def main() -> int:
    if len(sys.argv) != 2:
        return 2
    try:
        hwnd = int(sys.argv[1], 10)
        return 0 if safe_focus(hwnd) else 1
    except (ValueError, OSError, RuntimeError):
        return 1


if __name__ == "__main__":
    sys.exit(main())

