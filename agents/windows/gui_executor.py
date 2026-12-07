"""BLAZAR Sprint 4I — Windows GUI executor (staging 0.1.0).

Read-only desktop status/window inventory, opt-in window screenshots, and
two-step GUI input requiring local on-screen consent. No arbitrary shell,
clipboard, password entry, browser-profile attachment or silent system clicks.

Use dependency injection for unit tests; real Win32 input must NEVER be run
during staging tests.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import hashlib
import io
import os
from pathlib import Path
import re
import secrets
import threading
import time

from PIL import Image, ImageGrab
if __package__:
    from .chrome_support import (chrome_allowed, policy_paths, CHROME_KINDS, CHROME_KEYS, SCROLL_DIRECTIONS, window_fingerprint)
else:
    from chrome_support import (chrome_allowed, policy_paths, CHROME_KINDS, CHROME_KEYS, SCROLL_DIRECTIONS, window_fingerprint)


class GUIError(ValueError):
    pass


APP_ALLOW = frozenset({
    "notepad.exe", "code.exe", "unity.exe", "unity hub.exe",
    "mspaint.exe", "blender.exe", "devenv.exe",
})
SECRET_TITLE = re.compile(
    r"(?:\.vless\b|password|парол|secret|секрет|token|токен|ключ|"
    r"bank|банк|psb|псб|happ|vpn|credential|личный|приват)",
    flags=re.IGNORECASE,
)
def allowed_window(item: dict) -> bool:
    name = str(item.get("process", "")).lower()
    if SECRET_TITLE.search(item.get("title", "")):
        return False
    return chrome_allowed(item) if name == "chrome.exe" else name in APP_ALLOW


def allowed_apps() -> list[str]:
    return sorted(set(APP_ALLOW) | ({"chrome.exe"} if policy_paths() else set()))


KIND_ALLOW = frozenset({"activate", "click", "move", "type", "key"})
KEY_ALLOW = frozenset({"TAB", "ESC", "BACKSPACE", "DELETE", "LEFT", "RIGHT", "UP", "DOWN"})
ACTION_TTL_SECONDS = 50
MAX_SCREENSHOT_BYTES = 15_000_000
MAX_TEXT = 300


class Win32Backend:
    """User32 + kernel32, with window/pointer-size-correct types."""

    def __init__(self):
        if os.name != "nt":
            raise GUIError("Windows-only API")
        self.user32 = ctypes.WinDLL("user32", use_last_error=True)
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._init_signatures()

    def _init_signatures(self):
        u = self.user32
        k = self.kernel32
        u.GetForegroundWindow.restype = wintypes.HWND
        u.IsWindowVisible.argtypes = [wintypes.HWND]
        u.IsWindowVisible.restype = wintypes.BOOL
        u.IsIconic.argtypes = [wintypes.HWND]
        u.IsIconic.restype = wintypes.BOOL
        u.IsWindow.argtypes = [wintypes.HWND]
        u.IsWindow.restype = wintypes.BOOL
        u.GetWindowTextLengthW.argtypes = [wintypes.HWND]
        u.GetWindowTextLengthW.restype = ctypes.c_int
        u.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        u.GetWindowTextW.restype = ctypes.c_int
        u.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        u.GetWindowThreadProcessId.restype = wintypes.DWORD
        u.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
        u.GetWindowRect.restype = wintypes.BOOL
        u.GetSystemMetrics.argtypes = [ctypes.c_int]
        u.GetSystemMetrics.restype = ctypes.c_int
        u.SetForegroundWindow.argtypes = [wintypes.HWND]
        u.SetForegroundWindow.restype = wintypes.BOOL
        u.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
        u.SetCursorPos.restype = wintypes.BOOL
        u.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
        u.GetCursorPos.restype = wintypes.BOOL
        u.mouse_event.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                  wintypes.DWORD, ctypes.c_size_t]
        u.keybd_event.argtypes = [ctypes.c_ubyte, ctypes.c_ubyte, wintypes.DWORD, ctypes.c_size_t]
        u.MessageBoxW.argtypes = [wintypes.HWND, wintypes.LPCWSTR,
                                   wintypes.LPCWSTR, wintypes.UINT]
        u.MessageBoxW.restype = ctypes.c_int

        k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k.OpenProcess.restype = wintypes.HANDLE
        k.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        k.QueryFullProcessImageNameW.restype = wintypes.BOOL
        k.GetProcessTimes.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.FILETIME),
                                     ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME),
                                     ctypes.POINTER(wintypes.FILETIME)]
        k.GetProcessTimes.restype = wintypes.BOOL
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        k.CloseHandle.restype = wintypes.BOOL

    def geometry(self):
        u = self.user32
        return {
            "x": u.GetSystemMetrics(76), "y": u.GetSystemMetrics(77),
            "width": u.GetSystemMetrics(78), "height": u.GetSystemMetrics(79),
        }

    def foreground(self) -> int:
        return int(self.user32.GetForegroundWindow() or 0)

    def window(self, hwnd: int) -> dict | None:
        if not isinstance(hwnd, int) or isinstance(hwnd, bool) or hwnd <= 0 or hwnd > 2**64-1:
            return None
        w = wintypes.HWND(hwnd)
        if not self.user32.IsWindow(w) or not self.user32.IsWindowVisible(w):
            return None
        r = wintypes.RECT()
        if not self.user32.GetWindowRect(w, ctypes.byref(r)):
            return None
        if r.right - r.left < 80 or r.bottom - r.top < 50:
            return None
        n = min(1024, self.user32.GetWindowTextLengthW(w))
        buf = ctypes.create_unicode_buffer(n + 1)
        self.user32.GetWindowTextW(w, buf, n + 1)
        title = buf.value
        pid = wintypes.DWORD()
        self.user32.GetWindowThreadProcessId(w, ctypes.byref(pid))
        process = self.kernel32.OpenProcess(0x1000, False, int(pid.value))
        name = "unknown"
        process_path = None
        process_created = None
        if process:
            try:
                filename = ctypes.create_unicode_buffer(32768)
                size = wintypes.DWORD(len(filename))
                if self.kernel32.QueryFullProcessImageNameW(process, 0, filename, ctypes.byref(size)):
                    process_path = filename.value
                    name = Path(process_path).name.lower()
                created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
                if self.kernel32.GetProcessTimes(process, ctypes.byref(created),
                        ctypes.byref(exited), ctypes.byref(kernel), ctypes.byref(user)):
                    process_created = (int(created.dwHighDateTime) << 32) | int(created.dwLowDateTime)
            finally:
                self.kernel32.CloseHandle(process)
        return {
            "hwnd": hwnd, "pid": int(pid.value), "process": name,
            "process_path": process_path, "process_created": process_created,
            "title": title, "minimized": bool(self.user32.IsIconic(w)),
            "rect": {"left": int(r.left), "top": int(r.top),
                     "right": int(r.right), "bottom": int(r.bottom)},
            "active": hwnd == self.foreground(),
        }

    def windows(self) -> list[dict]:
        collected = []
        callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        def callback(hwnd, unused):
            item = self.window(int(hwnd))
            if item is not None and item["process"] != "unknown":
                collected.append(item)
            return True
        f = callback_type(callback)
        self.user32.EnumWindows.argtypes = [callback_type, wintypes.LPARAM]
        self.user32.EnumWindows.restype = wintypes.BOOL
        if not self.user32.EnumWindows(f, 0):
            raise GUIError("EnumWindows failed")
        return collected

    def image(self, rect: dict) -> bytes:
        image = ImageGrab.grab(
            bbox=(rect["left"], rect["top"], rect["right"], rect["bottom"]),
            all_screens=True,
        )
        out = io.BytesIO()
        image.save(out, format="PNG")
        return out.getvalue()

    @staticmethod
    def _chrome_frame_quality(png: bytes, size: tuple[int, int]) -> str:
        # A flat WebGL/page region can be a valid intentionally blank page,
        # but it is not evidence that the requested model is visible.
        with Image.open(io.BytesIO(png)) as image:
            if image.format != "PNG" or image.size != size:
                raise GUIError("Chrome capture geometry mismatch")
            width, height = image.size
            center = image.convert("RGB").crop((width//5, height//4, width*4//5, height*4//5))
            sample = center.resize((64,64), Image.Resampling.NEAREST)
            counts = {}
            for count,(r,g,b) in sample.getcolors(4096):
                color = (r//16,g//16,b//16)
                counts[color] = counts.get(color,0)+count
            color, count = max(counts.items(), key=lambda item:item[1])
            if count >= 4015 and max(color)-min(color) <= 1:
                return "possible_blank"
            return "nonuniform"

    def capture_chrome(self, item: dict) -> tuple[bytes, str]:
        # Only the already-authorized visible foreground window is eligible.
        # Direct HWND capture can avoid a grey compositor desktop rectangle.
        # Keep the existing crop as a fallback, never capture another window
        # or change focus, desktop settings, GPU or browser permissions.
        hwnd, rect = item["hwnd"], item["rect"]
        size = (rect["right"]-rect["left"], rect["bottom"]-rect["top"])
        expected = window_fingerprint(item)
        def stable():
            desktop = getattr(self, "desktop_unlocked", None)
            if callable(desktop) and not desktop():
                raise GUIError("Windows input desktop unavailable or locked")
            current = self.window(hwnd)
            if (not current or not current.get("active") or current.get("minimized")
                    or not allowed_window(current) or window_fingerprint(current) != expected):
                raise GUIError("Chrome window changed during capture")
        def direct():
            with ImageGrab.grab(window=hwnd) as image:
                out = io.BytesIO()
                image.save(out, format="PNG")
                return out.getvalue()
        for method, capture in (("chrome_hwnd", direct), ("visible_rect", lambda: self.image(rect))):
            stable()
            try:
                png = capture()
                if len(png)>MAX_SCREENSHOT_BYTES:raise GUIError("Chrome capture too large")
                quality = self._chrome_frame_quality(png,size)
            except (OSError, ValueError, TypeError):
                stable()
                continue
            stable()
            if quality == "nonuniform":
                return png, method
        raise GUIError("Chrome capture blank or unavailable; visual content unverified. Inspect the active tab or render the downloaded asset separately.")

    def approve(self, app: str, kind: str) -> bool:
        # On-screen local consent is required. Confirmation cannot be
        # supplied only by the remote assistant.
        note = (
            "BLAZAR requests a GUI action on this PC.\n\n"
            f"Application: {app}\nAction: {kind}\n\n"
            "Do you approve this one-time action?\n"
            "Choose No if you did not request it."
        )
        # MB_YESNO | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND
        flags = 0x0004 | 0x0030 | 0x40000 | 0x10000
        return self.user32.MessageBoxW(0, note, "BLAZAR Computer Use", flags) == 6

    def execute(self, action: dict, rect: dict, hwnd: int) -> bool:
        kind = action["kind"]
        if kind == "activate":
            return bool(self.user32.SetForegroundWindow(wintypes.HWND(hwnd)))
        if self.foreground() != hwnd:
            raise GUIError("target window lost focus")
        if kind in ("click", "move"):
            x = int(rect["left"] + action["x"])
            y = int(rect["top"] + action["y"])
            if not self.user32.SetCursorPos(x, y):
                raise GUIError("SetCursorPos failed")
            if kind == "click":
                self.user32.mouse_event(0x0002, 0, 0, 0, 0)
                self.user32.mouse_event(0x0004, 0, 0, 0, 0)
            return True
        if kind == "key":
            keys = {"TAB":0x09,"ESC":0x1B,"BACKSPACE":0x08,"DELETE":0x2E,
                    "LEFT":0x25,"RIGHT":0x27,"UP":0x26,"DOWN":0x28}
            k=keys[action["key"]]
            self.user32.keybd_event(k, 0, 0, 0)
            self.user32.keybd_event(k, 0, 0x0002, 0)
            return True
        if kind == "type":
            for ch in action["text"]:
                if self.foreground() != hwnd:
                    raise GUIError("focus changed during typing")
                char = ord(ch)
                if char > 65535:
                    raise GUIError("non-BMP text is not supported by this version")
                self.user32.keybd_event(0, 0, 0x0004, 0)
                # keybd_event does not accept Unicode. Must use SendInput.
                raise GUIError("typing disabled until Unicode SendInput E2E")
        raise GUIError("unsupported GUI action")


class GUIExecutor:
    def __init__(self, capture_root: str | Path, backend=None):
        self.root = Path(capture_root)
        self.backend = backend if backend is not None else Win32Backend()
        self._lock = threading.RLock()
        self._pending: dict[str, dict] = {}

    @staticmethod
    def _safe(item: dict, reveal_title=False) -> dict:
        title = item.get("title", "")
        name = str(item.get("process", "")).lower()
        blocked = not allowed_window(item)
        safe = {
            "hwnd": item["hwnd"], "pid": item["pid"], "process": name,
            "rect": dict(item["rect"]), "active": bool(item["active"]),
            "minimized": bool(item.get("minimized", False)),
            "eligible": not blocked,
        }
        if reveal_title and not blocked:
            safe["title"] = title[:120]
        else:
            safe["title"] = "[redacted]"
        return safe

    def status(self) -> dict:
        try:
            geom = self.backend.geometry()
            return {
                "ok": True, "version": "0.1.0",
                "display": geom, "foreground_hwnd": self.backend.foreground(),
                "chrome_capture_revision": "0.3.3-capture.1",
                "chrome_capture_methods": ["chrome_hwnd", "visible_rect"],
                "chrome_blank_frame_rejection": True,
                "input_enabled": False,  # First deployment is strictly read-only.
                "consent_required": True,
            }
        except Exception as exc:
            return {"ok": False, "error": type(exc).__name__}

    def windows(self, include_titles: bool = False, limit: int = 30) -> dict:
        if not isinstance(include_titles, bool) or not isinstance(limit, int) or limit<1 or limit>60:
            raise GUIError("invalid window listing options")
        rows=self.backend.windows()[:limit]
        return {"ok": True, "count": len(rows), "windows": [
            self._safe(item, include_titles) for item in rows
        ]}

    def _target(self, hwnd: int) -> dict:
        if not isinstance(hwnd, int) or isinstance(hwnd, bool):
            raise GUIError("invalid window id")
        item=self.backend.window(hwnd)
        if item is None:
            raise GUIError("window not available")
        if not self._safe(item)["eligible"]:
            raise GUIError("window is outside permitted applications or has sensitive content")
        if item["minimized"] or not item["active"]:
            raise GUIError("window must already be visible and foreground")
        return item

    def capture(self, hwnd: int) -> dict:
        with self._lock:
            desktop = getattr(self.backend, "desktop_unlocked", None)
            if callable(desktop) and not desktop():
                raise GUIError("Windows input desktop unavailable or locked")
            w=self._target(hwnd)
            r=w["rect"]
            width=r["right"]-r["left"]
            height=r["bottom"]-r["top"]
            if not (0 < width <= 8192 and 0 < height <= 8192) or width*height>18_000_000:
                raise GUIError("capture dimensions exceed limit")
            method="visible_rect"
            if w["process"]=="chrome.exe" and hasattr(self.backend,"capture_chrome"):
                png,method=self.backend.capture_chrome(w)
            else:
                png=self.backend.image(r)
            if callable(desktop) and not desktop():
                raise GUIError("Windows input desktop unavailable or locked")
            if window_fingerprint(self._target(hwnd))!=window_fingerprint(w):
                raise GUIError("Window changed during capture")
            if len(png)>MAX_SCREENSHOT_BYTES or png[:8]!=b"\x89PNG\r\n\x1a\n":
                raise GUIError("invalid or oversized PNG")
            self.root.mkdir(parents=True, exist_ok=True)
            name="gui-"+secrets.token_hex(12)+".png"
            dest=self.root/name
            # New file only, no overwrite.
            with dest.open("xb") as output:
                output.write(png)
                output.flush()
                os.fsync(output.fileno())
            return {"ok":True,"path":str(dest),"sha256":hashlib.sha256(png).hexdigest(),
                    "bytes":len(png),"hwnd":hwnd,"width":width,"height":height,
                    "capture_method":method}

    def prepare(self, hwnd: int, kind: str, *,
                x: int = 0, y: int = 0, text: str = "", key: str = "",
                end_x: int | None = None, end_y: int | None = None, duration_ms: int = 350) -> dict:
        if kind not in KIND_ALLOW | CHROME_KINDS:
            raise GUIError("action not allowed")
        with self._lock:
            item=self._target(hwnd)
            chrome = item["process"] == "chrome.exe"
            if not chrome and kind not in KIND_ALLOW:
                raise GUIError("extended browser action requires explicitly allowed Chrome")
            rect=item["rect"]
            width=rect["right"]-rect["left"]
            height=rect["bottom"]-rect["top"]
            if kind in ("click", "move", "right_click", "double_click", "scroll", "drag"):
                if not isinstance(x, int) or isinstance(x,bool) or not isinstance(y,int) or isinstance(y,bool):
                    raise GUIError("coordinates must be integers")
                if x<4 or y<4 or x>=width-4 or y>=height-4:
                    raise GUIError("coordinates outside safe window area")
            if kind == "drag":
                if type(end_x) is not int or type(end_y) is not int:
                    raise GUIError("drag destination must contain integer coordinates")
                if end_x<4 or end_y<4 or end_x>=width-4 or end_y>=height-4:
                    raise GUIError("drag destination outside safe window area")
                if type(duration_ms) is not int or not 50<=duration_ms<=1500:
                    raise GUIError("drag duration must be 50-1500 milliseconds")
            if kind == "type":
                if not isinstance(text,str) or not 1<=len(text)<=MAX_TEXT:
                    raise GUIError("text must be 1-300 characters")
                if any(ord(c)<32 or ord(c)>65535 for c in text):
                    raise GUIError("control / unsupported characters denied")
            if kind=="key" and key not in (CHROME_KEYS if chrome else KEY_ALLOW):
                raise GUIError("key denied")
            if kind=="scroll" and key not in SCROLL_DIRECTIONS:
                raise GUIError("scroll direction denied")
            if len(self._pending)>=4:
                self._pending={k:v for k,v in self._pending.items()
                               if time.monotonic()-v["created"]<ACTION_TTL_SECONDS}
            if len(self._pending)>=4:
                raise GUIError("too many pending actions")
            token="gui-"+secrets.token_hex(16)
            plan={"kind":kind,"x":x,"y":y,"text":text,"key":key}
            if kind=="drag":
                plan.update(end_x=end_x,end_y=end_y,duration_ms=duration_ms)
            self._pending[token]={
                "created":time.monotonic(),"window":item,"action":plan,
            }
            return {
                "ok":True, "approval_id":token,
                "expires_seconds":ACTION_TTL_SECONDS,
                "target":{"hwnd":hwnd,"process":item["process"]},
                "action":{"kind":kind,"x":x if kind in ("click","move","right_click","double_click","scroll") else None,
                          "y":y if kind in ("click","move","right_click","double_click","scroll") else None,
                          "text_length":len(text) if kind=="type" else 0,
                          "key":key if kind=="key" else None},
                "requires_local_consent":True,
                "executable_in_this_release":False,
            }

    def cancel(self, approval_id: str) -> dict:
        with self._lock:
            if approval_id not in self._pending:
                return {"ok":False,"error":"approval not found"}
            del self._pending[approval_id]
            return {"ok":True,"cancelled":True}

    def commit(self, approval_id: str) -> dict:
        # Intentional fail-closed in 4I-A. Enabling input requires separate
        # approval, Unicode SendInput implementation and live-user E2E.
        with self._lock:
            self._pending.pop(approval_id, None)
        return {"ok":False,"error":"GUI input disabled in 4I-A (read-only acceptance)"}

