"""Test-only input in a console created by this test.

It never enumerates or attaches to the user's pre-existing windows.
Only a synthetic QA string is supplied; this is not production input.
"""
import ctypes
from ctypes import wintypes as W
import sys

k = ctypes.WinDLL("kernel32", use_last_error=True)
k.FreeConsole()
k.AttachConsole.argtypes = [W.DWORD]
k.AttachConsole.restype = W.BOOL
k.GetConsoleProcessList.argtypes = [ctypes.POINTER(W.DWORD), W.DWORD]
k.GetConsoleProcessList.restype = W.DWORD
k.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, W.LPVOID, W.DWORD, W.DWORD, W.HANDLE]
k.CreateFileW.restype = W.HANDLE
k.CloseHandle.argtypes = [W.HANDLE]
target = int(sys.argv[1])
if not k.AttachConsole(target):
    raise ctypes.WinError(ctypes.get_last_error())
members = (W.DWORD * 32)()
n = k.GetConsoleProcessList(members, len(members))
if n > len(members) or target not in members[:n]:
    raise RuntimeError("fixture console identity not confirmed")

class Key(ctypes.Structure):
    _fields_ = [("down", W.BOOL), ("repeat", W.WORD), ("vk", W.WORD),
                ("scan", W.WORD), ("char", W.WCHAR), ("controls", W.DWORD)]

class Payload(ctypes.Union):
    _fields_ = [("key", Key), ("padding", ctypes.c_byte * 16)]

class Event(ctypes.Structure):
    _fields_ = [("type", W.WORD), ("payload", Payload)]

k.WriteConsoleInputW.argtypes = [W.HANDLE, ctypes.POINTER(Event), W.DWORD, ctypes.POINTER(W.DWORD)]
k.WriteConsoleInputW.restype = W.BOOL
handle = k.CreateFileW("CONIN$", 0x40000000, 3, None, 3, 0, None)
if handle in (None, ctypes.c_void_p(-1).value):
    raise ctypes.WinError(ctypes.get_last_error())
try:
    text = sys.argv[2] + "\r"
    events = (Event * len(text))()
    for event, char in zip(events, text):
        event.type = 1
        event.payload.key = Key(True, 1, 13 if char == "\r" else 0, 0, char, 0)
    written = W.DWORD()
    if not k.WriteConsoleInputW(handle, events, len(events), ctypes.byref(written)) or written.value != len(events):
        raise RuntimeError("fixture input write failed")
finally:
    k.CloseHandle(handle)
    k.FreeConsole()
