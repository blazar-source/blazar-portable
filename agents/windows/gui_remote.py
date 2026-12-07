"""BLAZAR Sprint 4I-C — trusted, expiring remote Computer Use sessions.

Remote user controls their Windows workstation over authenticated BLAZAR MCP.
No unattended physical YES/NO prompt or per-click consent.

The remote session is a short-lived capability, never persisted to disk.
Scope is limited to explicit allowlisted applications and the existing
Windows HWND/PID/title/rect / unlocked-desktop safeguards. Ordinary actions
execute only inside an active remote session. Sensitive apps stay blocked.
"""
from __future__ import annotations

import secrets
import time
import ctypes
from ctypes import wintypes
from pathlib import Path
import subprocess
import sys

from gui_input import GUIExecutorV2, Win32InputBackend, GUIError
from gui_executor import APP_ALLOW, SECRET_TITLE, allowed_window, allowed_apps
from chrome_support import window_fingerprint


REMOTE_SESSION_MAX_MINUTES = 120
REMOTE_SESSION_DEFAULT_MINUTES = 60
REMOTE_SESSION_REGEX = __import__("re").compile(r"^grs-[a-f0-9]{40}$")


class Win32RemoteBackend(Win32InputBackend):
    def focus_window(self, hwnd: int) -> bool:
        if not self.desktop_unlocked():
            raise GUIError("desktop locked")
        if self.foreground() == hwnd:
            return True
        target = self.window(hwnd)
        if not target or not allowed_window(target):
            return False
        helper = Path(__file__).with_name("gui_focus_helper.py")
        if not helper.is_file():
            raise GUIError("Win32 focus helper unavailable")
        try:
            proc = subprocess.run(
                [sys.executable, str(helper), str(hwnd)],
                stdin=subprocess.DEVNULL,
                capture_output=True, timeout=5, shell=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        return proc.returncode == 0 and self.foreground() == hwnd


class GUIExecutorRemote(GUIExecutorV2):
    def __init__(self, capture_root, backend=None, clock=None):
        super().__init__(capture_root,
                         backend=backend if backend is not None else Win32RemoteBackend())
        self._remote_sessions = {}
        self._clock = clock if clock is not None else time.monotonic

    def status(self):
        state = super().status()
        if state.get("ok"):
            state.update(
                version="0.4.0-chrome-rc1",
                remote_sessions_enabled=True,
                remote_sessions=self._remote_status_count(),
                local_per_click_confirmation=False,
                input_requires_local_confirmation=False,
                consent_required=False,
                confirmation_timeout_seconds=0,
                remote_session_max_minutes=REMOTE_SESSION_MAX_MINUTES,
            )
        return state

    def _remote_status_count(self):
        self._expire_remote_sessions()
        return len(self._remote_sessions)

    def _expire_remote_sessions(self):
        now = self._clock()
        expired = [sid for sid, s in self._remote_sessions.items()
                   if now >= s["expires_at"]]
        for sid in expired:
            del self._remote_sessions[sid]

    def remote_begin(self, minutes=REMOTE_SESSION_DEFAULT_MINUTES):
        if isinstance(minutes, bool) or not isinstance(minutes, int) or not 1 <= minutes <= REMOTE_SESSION_MAX_MINUTES:
            return {"ok": False, "error": "remote session duration must be 1-120 minutes"}
        with self._lock:
            self._expire_remote_sessions()
            if self._remote_sessions:
                return {"ok": False, "error": "a remote GUI session is already active; end it first"}
            if not self.backend.desktop_unlocked():
                return {"ok": False, "error": "Windows input desktop unavailable or locked"}
            session_id="grs-"+secrets.token_hex(20)
            self._remote_sessions[session_id] = {
                "started": self._clock(),
                "expires_at": self._clock() + minutes * 60,
                "actions": 0,
                "minutes": minutes,
            }
            return {
                "ok": True, "session_id": session_id,
                "expires_minutes": minutes, "input_mode": "remote_trusted",
                "local_popup_required": False, "allowed_apps": allowed_apps(),
                "max_actions": 1000,
            }

    def remote_status(self):
        with self._lock:
            self._expire_remote_sessions()
            return {
                "ok": True, "active": bool(self._remote_sessions),
                "count": len(self._remote_sessions),
                "remaining_seconds": max(
                    (max(0, int(s["expires_at"]-self._clock()))
                     for s in self._remote_sessions.values()), default=0),
                "actions": sum(s["actions"] for s in self._remote_sessions.values()),
            }

    def remote_end(self, session_id):
        with self._lock:
            try:
                self._remote_session(session_id)
            except GUIError as exc:
                return {"ok": False, "error": str(exc)}
            del self._remote_sessions[session_id]
            self._pending.clear()
            return {"ok": True, "ended": True}

    def _remote_session(self, session_id):
        self._expire_remote_sessions()
        if not isinstance(session_id, str) or not REMOTE_SESSION_REGEX.fullmatch(session_id):
            raise GUIError("invalid remote session ID")
        s=self._remote_sessions.get(session_id)
        if s is None:
            raise GUIError("remote GUI session expired, ended, or not found")
        if s["actions"] >= 1000:
            raise GUIError("remote GUI action limit reached")
        return s

    def remote_action(self, session_id, hwnd, kind, *, x=0, y=0, text="", key="",
                      end_x=None, end_y=None, duration_ms=350):
        """Authorized remote action, no physical dialog. Strict target check."""
        with self._lock:
            try:
                s=self._remote_session(session_id)
                # Same application/title/geometry validations as legacy prepare.
                staged=super().prepare(hwnd, kind, x=x, y=y, text=text, key=key,
                                       end_x=end_x,end_y=end_y,duration_ms=duration_ms)
                approval_id=staged["approval_id"]
                plan=self._pending.pop(approval_id)
                self._verify_unchanged(plan)
                if not self.backend.desktop_unlocked():
                    raise GUIError("input desktop is not accessible")
                if not self.backend.modifiers_released():
                    raise GUIError("modifier keys pressed")
                item=plan["window"]
                # Recheck at the very last moment.
                self._verify_unchanged(plan)
                executed=self.backend.execute(plan["action"], item["rect"], hwnd)
                if not executed:
                    raise GUIError("Win32 input did not complete")
                s["actions"] += 1
                return {"ok": True, "executed": True, "kind": kind,
                        "hwnd": hwnd, "local_popup_required": False,
                        "actions": s["actions"]}
            except (GUIError, ValueError, TypeError, OSError) as exc:
                return {"ok": False, "executed": False, "error": str(exc)}

    def remote_focus(self, session_id, hwnd):
        """Make a safe allowed window foreground (no remote shell or Alt+Tab)."""
        with self._lock:
            try:
                s=self._remote_session(session_id)
                if isinstance(hwnd, bool) or not isinstance(hwnd, int) or hwnd <= 0:
                    raise GUIError("invalid HWND")
                item=self.backend.window(hwnd)
                if not item:
                    raise GUIError("window not found")
                if not allowed_window(item):
                    raise GUIError("application or sensitive window is denied")
                if not self.backend.desktop_unlocked():
                    raise GUIError("desktop locked")
                if not self.backend.modifiers_released():
                    raise GUIError("modifier key held")
                if not self.backend.focus_window(hwnd):
                    raise GUIError("Windows refused to focus the window")
                latest=self.backend.window(hwnd)
                if not latest or window_fingerprint(latest) != window_fingerprint(item) or not latest["active"]:
                    raise GUIError("window identity/focus changed")
                s["actions"] += 1
                return {"ok": True, "focused": True, "hwnd": hwnd,
                        "local_popup_required": False}
            except (GUIError, OSError, ValueError, TypeError) as exc:
                return {"ok": False, "focused": False, "error": str(exc)}

    def commit(self, approval_id):
        # The old 15-second modal workflow is deliberately unavailable.
        # Remote actions use explicit, expiring session capabilities instead.
        with self._lock:
            self._pending.pop(approval_id, None)
        return {"ok": False, "error": "legacy local YES/NO confirmation retired; use remote GUI session"}



