"""Sprint 4I-B — explicit, local-consent Win32 SendInput.

The GUI executor is intentionally split into read-only inventory/capture and
single-use input plans. A remote commit alone never authorizes input: a human
must click Yes in a short-lived, local Windows dialog for each action.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import hashlib
import os
import time

if __package__:
    from .gui_executor import GUIError, GUIExecutor, Win32Backend, ACTION_TTL_SECONDS, APP_ALLOW
    from .chrome_support import window_fingerprint
else:
    from gui_executor import GUIError, GUIExecutor, Win32Backend, ACTION_TTL_SECONDS, APP_ALLOW
    from chrome_support import window_fingerprint

ULONG_PTR = ctypes.c_size_t
INPUT_MOUSE = 0
INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD), ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wintypes.DWORD), ("wParamL", wintypes.WORD),
        ("wParamH", wintypes.WORD),
    ]


class INPUT_DATA(ctypes.Union):
    _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT), ("hi", HARDWAREINPUT)]


class INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("data", INPUT_DATA)]


def keyboard_event(vk: int, scan: int, flags: int) -> INPUT:
    return INPUT(type=INPUT_KEYBOARD,
                 data=INPUT_DATA(ki=KEYBDINPUT(vk, scan, flags, 0, 0)))


def mouse_event(flags: int, data: int = 0) -> INPUT:
    return INPUT(type=INPUT_MOUSE,
                 data=INPUT_DATA(mi=MOUSEINPUT(0, 0, data & 0xFFFFFFFF, flags, 0, 0)))


class Win32InputBackend(Win32Backend):
    """Concrete SendInput and timed on-screen confirmation."""

    def _init_signatures(self):
        super()._init_signatures()
        u=self.user32
        u.SendInput.argtypes=[wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
        u.SendInput.restype=wintypes.UINT
        u.MessageBoxTimeoutW.argtypes=[
            wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR,
            wintypes.UINT, wintypes.WORD, wintypes.DWORD,
        ]
        u.MessageBoxTimeoutW.restype=ctypes.c_int
        u.OpenInputDesktop.argtypes=[wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        u.OpenInputDesktop.restype=wintypes.HANDLE
        u.CloseDesktop.argtypes=[wintypes.HANDLE]
        u.CloseDesktop.restype=wintypes.BOOL
        u.GetThreadDesktop.argtypes=[wintypes.DWORD]
        u.GetThreadDesktop.restype=wintypes.HANDLE
        u.GetUserObjectInformationW.argtypes=[
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        u.GetUserObjectInformationW.restype=wintypes.BOOL
        u.GetAsyncKeyState.argtypes=[ctypes.c_int]
        u.GetAsyncKeyState.restype=ctypes.c_short
        self.kernel32.GetCurrentThreadId.restype=wintypes.DWORD

    def _desktop_name(self, handle) -> str | None:
        buf=ctypes.create_unicode_buffer(256)
        needed=wintypes.DWORD()
        if not self.user32.GetUserObjectInformationW(
            handle, 2, buf, ctypes.sizeof(buf), ctypes.byref(needed)
        ):
            return None
        return buf.value

    def desktop_unlocked(self) -> bool:
        # Secure UAC / lock-screen desktop is not controllable. Treat any
        # inability to identify active desktop as a reason to refuse.
        u=self.user32
        current=u.GetThreadDesktop(self.kernel32.GetCurrentThreadId())
        if not current:
            return False
        active=u.OpenInputDesktop(0, False, 0x0001)
        if not active:
            return False
        try:
            curr_name=self._desktop_name(current)
            input_name=self._desktop_name(active)
            return bool(curr_name and curr_name.lower()=="default"
                        and input_name and input_name.lower()=="default")
        finally:
            u.CloseDesktop(active)

    def modifiers_released(self) -> bool:
        # Refuse clicks/typing when Ctrl, Alt, Shift, or Win key is held.
        return not any(self.user32.GetAsyncKeyState(k) & 0x8000
                       for k in (0x10,0x11,0x12,0x5B,0x5C))

    def approve(self, app: str, action: dict, hwnd: int) -> bool:
        kind=action["kind"]
        details=kind
        if kind in ("click","move"):
            details += f" (x={action['x']}, y={action['y']}, relative to window)"
        elif kind=="type":
            # Show the proposed text locally, but do not send it to any log.
            details += ": " + repr(action["text"][:160])
        elif kind=="key":
            details += ": " + action["key"]
        note=(
            "BLAZAR requests ONE action on your Windows desktop.\n\n"
            f"Application: {app}\nWindow handle: {hwnd}\n"
            f"Action: {details}\n\n"
            "Only click YES if you requested exactly this action.\n"
            "NO is the default. This dialog expires automatically after 15 seconds."
        )
        # MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST
        # No session is held open indefinitely waiting for confirmation.
        flags=0x4 | 0x30 | 0x100 | 0x40000
        return self.user32.MessageBoxTimeoutW(
            0, note, "BLAZAR — physical confirmation", flags, 0, 15_000
        )==6

    def _send(self, events: list[INPUT]) -> None:
        if not events:
            raise GUIError("empty event sequence")
        array=(INPUT*len(events))(*events)
        sent=self.user32.SendInput(len(events),array,ctypes.sizeof(INPUT))
        if sent != len(events):
            raise GUIError("Win32 SendInput refused action")

    def execute(self, action: dict, rect: dict, hwnd: int) -> bool:
        if not self.desktop_unlocked():
            raise GUIError("interactive desktop unavailable")
        if self.foreground()!=hwnd:
            raise GUIError("window focus changed")
        if not self.modifiers_released():
            raise GUIError("modifier keys pressed")
        kind=action["kind"]
        check=getattr(self,"check_pointer",None)
        permission=getattr(self,"check_permission",None)
        if kind=="activate":
            # Foreground is already a precondition. Do not unexpectedly
            # raise or focus a different window.
            return True
        if kind=="drag":
            initial=self.window(hwnd)
            if not initial:
                raise GUIError("drag target disappeared")
            identity=window_fingerprint(initial)
            start_x,start_y=rect["left"]+action["x"],rect["top"]+action["y"]
            end_x,end_y=rect["left"]+action["end_x"],rect["top"]+action["end_y"]
            if check:check(hwnd,start_x,start_y)
            if not self.user32.SetCursorPos(start_x,start_y):
                raise GUIError("SetCursorPos failed")
            steps=max(1,min(30,action["duration_ms"]//50))
            try:
                if check:check(hwnd,start_x,start_y)
                self._send([mouse_event(MOUSEEVENTF_LEFTDOWN)])
                for step in range(1,steps+1):
                    current=self.window(hwnd)
                    if (self.foreground()!=hwnd or not self.desktop_unlocked()
                            or not self.modifiers_released() or not current
                            or window_fingerprint(current)!=identity):
                        raise GUIError("drag window identity, focus or desktop changed")
                    x=round(start_x+(end_x-start_x)*step/steps)
                    y=round(start_y+(end_y-start_y)*step/steps)
                    if check:check(hwnd,x,y)
                    if not self.user32.SetCursorPos(x,y):
                        raise GUIError("SetCursorPos failed during drag")
                    time.sleep(action["duration_ms"]/steps/1000)
            finally:
                # Release even after a partial SendInput or lost focus; never
                # leave the user's desktop with a held mouse button.
                self._send([mouse_event(MOUSEEVENTF_LEFTUP)])
            return True
        if kind in ("move","click","right_click","double_click","scroll"):
            x=rect["left"]+action["x"]
            y=rect["top"]+action["y"]
            if check:check(hwnd,x,y)
            if not self.user32.SetCursorPos(x,y):
                raise GUIError("SetCursorPos failed")
            if self.foreground()!=hwnd:
                raise GUIError("window focus changed after cursor placement")
            if check:check(hwnd,x,y)
            if kind in ("click", "double_click"):
                events=[mouse_event(MOUSEEVENTF_LEFTDOWN),mouse_event(MOUSEEVENTF_LEFTUP)]
                if kind=="double_click":
                    events += [mouse_event(MOUSEEVENTF_LEFTDOWN),mouse_event(MOUSEEVENTF_LEFTUP)]
                self._send(events)
            elif kind=="right_click":
                self._send([mouse_event(0x0008),mouse_event(0x0010)])
            elif kind=="scroll":
                direction=action["key"]
                horizontal=direction in ("LEFT","RIGHT")
                delta=360 if direction in ("UP","RIGHT") else -360
                self._send([mouse_event(0x1000 if horizontal else 0x0800,delta)])
            return True
        if kind=="key":
            keys={"TAB":0x09,"ESC":0x1B,"BACKSPACE":0x08,"DELETE":0x2E,
                  "LEFT":0x25,"RIGHT":0x27,"UP":0x26,"DOWN":0x28,
                  "ENTER":0x0D,"HOME":0x24,"END":0x23,"PAGEUP":0x21,"PAGEDOWN":0x22,
                  "F5":0x74,"F6":0x75,"F11":0x7A,"PLUS":0xBB,"MINUS":0xBD,
                  "CTRL":0x11,"SHIFT":0x10,"ALT":0x12}
            parts=action["key"].split("+")
            codes=[keys[part] if part in keys else ord(part) for part in parts]
            events=[keyboard_event(vk,0,0) for vk in codes]
            events += [keyboard_event(vk,0,KEYEVENTF_KEYUP) for vk in reversed(codes)]
            try:
                self._send(events)
            finally:
                # Always release our synthesized modifiers, even if Windows
                # accepted only part of the sequence. Never leave Ctrl held.
                modifiers=[vk for vk in codes if vk in (0x10,0x11,0x12)]
                if modifiers:
                    self._send([keyboard_event(vk,0,KEYEVENTF_KEYUP) for vk in reversed(modifiers)])
            return True
        if kind=="type":
            for ch in action["text"]:
                if permission:permission()
                if self.foreground()!=hwnd or not self.desktop_unlocked():
                    raise GUIError("window focus or desktop changed during typing")
                if not self.modifiers_released():
                    raise GUIError("modifier key pressed during typing")
                scan=ord(ch)
                if scan<32 or scan>65535:
                    raise GUIError("unsupported Unicode character")
                self._send([keyboard_event(0,scan,KEYEVENTF_UNICODE),
                            keyboard_event(0,scan,KEYEVENTF_UNICODE|KEYEVENTF_KEYUP)])
                # Without pacing, modern Windows Notepad processes queued
                # VK_PACKET events after the next Unicode scan code replaces
                # the preceding one. This visibly repeats the last character
                # even though SendInput reports success. 60 ms verified on
                # actual Win11 Notepad for ASCII and Cyrillic (2026-11-11).
                time.sleep(0.06)
            return True
        raise GUIError("unsupported GUI action")


class GUIExecutorV2(GUIExecutor):
    """One-time, TTL-gated GUI input with local physical confirmation."""

    def __init__(self, capture_root, backend=None):
        super().__init__(capture_root,
                         backend=backend if backend is not None else Win32InputBackend())
        self._last_confirmation=0.0

    def status(self) -> dict:
        state=super().status()
        if state.get("ok"):
            state.update(version="0.2.0",input_enabled=True,
                         input_requires_local_confirmation=True,
                         confirmation_timeout_seconds=15)
        return state

    def prepare(self, hwnd, kind, *, x=0, y=0, text="", key="",
                end_x=None, end_y=None, duration_ms=350) -> dict:
        with self._lock:
            result=super().prepare(hwnd,kind,x=x,y=y,text=text,key=key,
                                   end_x=end_x,end_y=end_y,duration_ms=duration_ms)
            plan=self._pending[result["approval_id"]]
            # Fingerprint computed from real window state, NOT from remote args.
            w=plan["window"]
            plan["fingerprint"]=window_fingerprint(w)
            result["executable_in_this_release"]=True
            result["local_approval_timeout_seconds"]=15
            return result

    def commit(self, approval_id: str) -> dict:
        if not isinstance(approval_id,str) or not approval_id.startswith("gui-"):
            return {"ok":False,"error":"invalid approval identifier"}
        with self._lock:
            # Single use: pop BEFORE local UI is shown to avoid duplicate
            # requests racing on the same confirmation ID.
            plan=self._pending.pop(approval_id,None)
            if plan is None:
                return {"ok":False,"error":"unknown or already consumed approval"}
            try:
                if time.monotonic()-plan["created"] > ACTION_TTL_SECONDS:
                    raise GUIError("prepared action expired")
                w=plan["window"]
                hwnd=w["hwnd"]
                self._verify_unchanged(plan)
                if not self.backend.desktop_unlocked():
                    raise GUIError("desktop is locked or changed")
                if not self.backend.modifiers_released():
                    raise GUIError("modifier keys pressed")
                if time.monotonic()-self._last_confirmation<3:
                    raise GUIError("confirmation rate limit")
                self._last_confirmation=time.monotonic()
                approved=self.backend.approve(w["process"],plan["action"],hwnd)
                if not approved:
                    raise GUIError("physical Windows confirmation denied or timed out")
                if time.monotonic()-plan["created"] > ACTION_TTL_SECONDS:
                    raise GUIError("prepared action expired during confirmation")
                self._verify_unchanged(plan)
                if not self.backend.desktop_unlocked():
                    raise GUIError("desktop was locked during confirmation")
                if not self.backend.modifiers_released():
                    raise GUIError("modifier keys pressed")
                self.backend.execute(plan["action"],w["rect"],hwnd)
                return {"ok":True,"executed":True,"kind":plan["action"]["kind"],
                        "hwnd":hwnd,"local_confirmed":True}
            except (GUIError,OSError,ValueError,TypeError) as exc:
                return {"ok":False,"error":str(exc),"executed":False}

    def _verify_unchanged(self, plan: dict) -> None:
        hwnd=plan["window"]["hwnd"]
        current=self._target(hwnd)
        if window_fingerprint(current) != plan["fingerprint"]:
            raise GUIError("window changed since preparation")

