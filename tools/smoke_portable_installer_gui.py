"""Exercise actual NSIS wizard pages on a disposable Windows CI runner.

Unlike the /S lifecycle tests, this launches the visible setup, offline Repair
and uninstaller and drives their native Next/Finish buttons. Win32 window
messages (not coordinate clicks) also work on runners without an unlocked
interactive desktop. This is *not* visual/first-logon acceptance.

NEVER execute this against the owner's Windows workstation or live Bridge.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import subprocess
import time

from tools.build_portable_installer import BUNDLE, INSTALLER
from tools.smoke_portable_binary import no_python_env
from tools.smoke_portable_installer import (
    OWNER_FILE, OWNER_LINE, registry_location, sha,
)


APP_TITLE = "BLAZAR MCP Bridge Portable"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\BLAZAR-MCP-Portable"
BM_GETCHECK = 0x00F0
BM_SETCHECK = 0x00F1
BST_UNCHECKED = 0
BST_CHECKED = 1
WM_GETTEXT = 0x000D
GWL_STYLE = -16
CHECKBOX_STYLES = {2, 3, 5, 6}
WM_COMMAND = 0x0111
SMTO_ABORTIFHUNG = 0x0002
NEXT_ID = 1  # nsis-dev/nsis: Contrib/Modern UI 2/Interface.nsh
WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM) if os.name == "nt" else None


class NSISDesktop:
    """Inspect a genuine, visible NSIS modal dialog, without mouse injection."""

    def __init__(self) -> None:
        self.user32 = ctypes.WinDLL("user32", use_last_error=True)
        self.user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
        self.user32.EnumWindows.restype = wintypes.BOOL
        self.user32.EnumChildWindows.argtypes = [wintypes.HWND, WNDENUMPROC, wintypes.LPARAM]
        self.user32.EnumChildWindows.restype = wintypes.BOOL
        self.user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        self.user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        self.user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
        self.user32.GetWindowLongW.restype = wintypes.LONG
        self.user32.GetDlgItem.argtypes = [wintypes.HWND, ctypes.c_int]
        self.user32.GetDlgItem.restype = wintypes.HWND
        self.user32.IsWindowEnabled.argtypes = [wintypes.HWND]
        self.user32.IsWindowVisible.argtypes = [wintypes.HWND]
        self.user32.IsWindow.argtypes = [wintypes.HWND]
        self.user32.IsWindow.restype = wintypes.BOOL
        self.user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        self.user32.GetWindowThreadProcessId.restype = wintypes.DWORD
        self.user32.SendMessageTimeoutW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
                                                  wintypes.LPARAM, wintypes.UINT, wintypes.UINT,
                                                  ctypes.POINTER(ctypes.c_size_t)]
        self.user32.SendMessageTimeoutW.restype = wintypes.LPARAM

    def _text(self, hwnd: int) -> str:
        result = ctypes.create_unicode_buffer(512)
        self.user32.GetWindowTextW(hwnd, result, len(result))
        return result.value

    def _cls(self, hwnd: int) -> str:
        result = ctypes.create_unicode_buffer(128)
        self.user32.GetClassNameW(hwnd, result, len(result))
        return result.value

    def _enumerate(self, parent: int | None = None) -> list[int]:
        found: list[int] = []
        @WNDENUMPROC
        def collect(hwnd: int, _param: int) -> bool:
            found.append(hwnd)
            return True

        if parent is None:
            self.user32.EnumWindows(collect, 0)
        else:
            self.user32.EnumChildWindows(parent, collect, 0)
        return found

    def main_window(self) -> int | None:
        windows = [hwnd for hwnd in self._enumerate()
                   if self._cls(hwnd) == "#32770"
                   and APP_TITLE in self._text(hwnd)
                   and self.user32.IsWindowVisible(hwnd)]
        if len(windows) > 1:
            raise RuntimeError("Multiple BLAZAR wizard windows visible; no window selected")
        return windows[0] if windows else None

    def owner_pid(self, hwnd: int) -> int:
        pid = wintypes.DWORD()
        self.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        return pid.value

    def bound_window(self, hwnd: int, pid: int) -> int | None:
        """Never switch to another top-level dialog after starting this wizard."""
        if not self.user32.IsWindow(hwnd) or not self.user32.IsWindowVisible(hwnd):
            return None
        if (not pid or self.owner_pid(hwnd) != pid or self._cls(hwnd) != "#32770"
                or APP_TITLE not in self._text(hwnd)):
            raise AssertionError("Original NSIS wizard identity changed; refusing to click")
        return hwnd if self.user32.IsWindowEnabled(hwnd) else None

    def _next(self, hwnd: int) -> tuple[int, str, bool]:
        button = self.user32.GetDlgItem(hwnd, NEXT_ID)
        if not button or self._cls(button) != "Button":
            raise AssertionError(f"NSIS Next control ID=1 is missing; {self.describe(hwnd)}")
        return button, self._text(button), bool(self.user32.IsWindowEnabled(button))

    def describe(self, hwnd: int) -> str:
        children = [(self._cls(h), self._text(h)[:100]) for h in self._enumerate(hwnd)]
        named = [(cls, label) for cls, label in children if label]
        return f"title={self._text(hwnd)!r}, children={named[:22]!r}"

    def _send(self, hwnd: int, message: int, wparam: int, lparam: int) -> int:
        result = ctypes.c_size_t(0)
        sent = self.user32.SendMessageTimeoutW(hwnd, message, wparam, lparam,
                                                SMTO_ABORTIFHUNG, 5000, ctypes.byref(result))
        if not sent:
            raise AssertionError(f"Win32 UI message failed: {message:x}, error={ctypes.get_last_error()}")
        return result.value

    def _control_text(self, hwnd: int) -> str:
        # GetWindowTextW cannot reliably read a control in another process.
        # WM_GETTEXT is a system message with cross-process string marshalling.
        buffer = ctypes.create_unicode_buffer(512)
        self._send(hwnd, WM_GETTEXT, len(buffer), ctypes.addressof(buffer))
        return buffer.value

    def press_next(self, hwnd: int) -> str:
        assert self.user32.IsWindowEnabled(hwnd), "NSIS dialog is blocked by another window"
        button, caption, enabled = self._next(hwnd)
        assert enabled, f"Next button disabled: {self.describe(hwnd)}"
        assert caption.strip(), f"Next caption empty: {self.describe(hwnd)}"
        print(f"NSIS_GUI_BUTTON {caption!r}", flush=True)
        # NSIS uses the standard button notification in WM_COMMAND.
        self._send(hwnd, WM_COMMAND, NEXT_ID, button)
        return caption

    def launch_checkbox(self, hwnd: int) -> int | None:
        # The MUI finish page is built dynamically in a different process.
        # Its sole checkbox is the optional launch action.
        owner = self.owner_pid(hwnd)
        options = []
        for child in self._enumerate(hwnd):
            if (not self.user32.IsWindowVisible(child)
                    or self.owner_pid(child) != owner or self._cls(child) != "Button"
                    or (self.user32.GetWindowLongW(child, GWL_STYLE) & 0xF) not in CHECKBOX_STYLES):
                continue
            # This exact MUI2 Finish page has one checkbox (optional launch).
            # Its caption may be localized; uniqueness and native ownership
            # are the selection boundary, not the UI text.
            options.append(child)
        if len(options) > 1:
            raise AssertionError("Multiple optional launch controls; refusing to choose")
        return options[0] if options else None

    def uncheck_launch(self, hwnd: int) -> None:
        checkbox = wait_for(lambda: self.launch_checkbox(hwnd), 10,
                            "Finish page did not expose the expected launch checkbox")
        state = self._send(checkbox, BM_GETCHECK, 0, 0)
        assert state in (BST_CHECKED, BST_UNCHECKED), "Unexpected checkbox state"
        if state == BST_CHECKED:
            # MUI2 reads BM_GETCHECK on page leave. Set the native control
            # directly rather than relying on BM_CLICK/focus on a CI desktop.
            self._send(checkbox, BM_SETCHECK, BST_UNCHECKED, 0)
        assert self._send(checkbox, BM_GETCHECK, 0, 0) == BST_UNCHECKED, (
            "Optional launch remains enabled; refuse to Finish")
        print("NSIS_GUI_OPTIONAL_LAUNCH_DISABLED_PASS", flush=True)


def wait_for(test, timeout: float, failure: str):
    deadline = time.monotonic() + timeout
    last_error = ""
    while time.monotonic() < deadline:
        try:
            result = test()
            if result:
                return result
        except (OSError, RuntimeError) as error:
            last_error = str(error)
        time.sleep(0.15)
    raise AssertionError(f"{failure}. {last_error}")


def finish_caption(caption: str) -> bool:
    normalized = caption.replace("&", "").strip().lower()
    return any(word in normalized for word in ("готово", "завершить", "finish", "close", "закрыть"))


def start_wizard(desktop: NSISDesktop, executable: Path) -> tuple[subprocess.Popen, int]:
    assert desktop.main_window() is None, "Previous wizard still visible; refuse a new launch"
    process = subprocess.Popen([str(executable)], env=no_python_env(),
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        window = wait_for(desktop.main_window, 40, f"No NSIS wizard window for {executable.name}")
    except Exception:
        process.poll()
        print(f"GUI_START_FAILURE process_exit={process.returncode}", flush=True)
        raise
    print("NSIS_GUI_VISIBLE", desktop.describe(window), flush=True)
    return process, window


def close_wizard(desktop: NSISDesktop, process: subprocess.Popen) -> None:
    wait_for(lambda: desktop.main_window() is None, 25, "NSIS window did not close after Finish")
    # NSIS sometimes delegates its UI to a temporary process. Its launcher
    # may exit before Finish; in either case it must not be left running.
    try:
        result = process.wait(timeout=15)
    except subprocess.TimeoutExpired as error:
        raise AssertionError("NSIS GUI launcher remained running") from error
    assert result == 0, f"NSIS GUI process returned {result}"


def complete_setup(desktop: NSISDesktop, executable: Path, is_ready) -> None:
    process, window = start_wizard(desktop, executable)
    original = window
    pid = desktop.owner_pid(original)
    assert desktop.bound_window(original, pid), "Initial wizard is not enabled"
    _, caption, _ = desktop._next(window)
    assert not finish_caption(caption), f"Unexpected initial GUI page: {desktop.describe(window)}"
    desktop.press_next(window)  # Welcome -> real file installation

    def ready_to_finish():
        hwnd = desktop.bound_window(original, pid)
        if not hwnd or not is_ready():
            return None
        _, label, enabled = desktop._next(hwnd)
        return hwnd if enabled and finish_caption(label) and desktop.launch_checkbox(hwnd) else None

    try:
        window = wait_for(ready_to_finish, 120, f"NSIS setup did not reach Finish: {executable.name}")
    except AssertionError:
        current = desktop.bound_window(original, pid)
        print("NSIS_GUI_SETUP_STATE", desktop.describe(current) if current else "Original window unavailable", flush=True)
        raise
    desktop.uncheck_launch(window)
    assert desktop.bound_window(original, pid) == window, "Wizard identity changed before Finish"
    desktop.press_next(window)
    close_wizard(desktop, process)


def complete_uninstall(desktop: NSISDesktop, executable: Path, is_removed) -> None:
    process, window = start_wizard(desktop, executable)
    original = window
    pid = desktop.owner_pid(original)
    assert desktop.bound_window(original, pid), "Initial wizard is not enabled"
    desktop.press_next(window)  # Uninstall welcome -> confirmation

    def confirm():
        hwnd = desktop.bound_window(original, pid)
        if not hwnd:
            return None
        _, label, enabled = desktop._next(hwnd)
        return hwnd if enabled and any(w in label.lower() for w in ("удалить", "uninstall")) else None

    window = wait_for(confirm, 25, "NSIS uninstaller did not show confirmation")
    print("NSIS_GUI_CONFIRMATION", desktop.describe(window), flush=True)
    desktop.press_next(window)  # Confirm -> real file removal

    def ready_to_finish():
        hwnd = desktop.bound_window(original, pid)
        if not hwnd or not is_removed():
            return None
        _, label, enabled = desktop._next(hwnd)
        return hwnd if enabled and finish_caption(label) else None

    window = wait_for(ready_to_finish, 120, "NSIS uninstaller did not reach Finish")
    desktop.press_next(window)
    close_wizard(desktop, process)


def main() -> None:
    assert os.name == "nt" and os.environ.get("GITHUB_ACTIONS") == "true" \
        and os.environ.get("RUNNER_OS") == "Windows", "Disposable Windows GitHub CI only"
    assert INSTALLER.is_file(), "Build installer first"
    local = Path(os.environ["LOCALAPPDATA"])
    target = local / "Programs" / "BLAZAR-MCP-Portable"
    settings = local / "Blazar" / "Portable" / "settings.json"
    assert not target.exists() and not settings.exists() and registry_location() is None, (
        "Refuse GUI test over any previous install or personal data")

    desktop = NSISDesktop()
    assert desktop.main_window() is None, "Unexpected BLAZAR wizard already open"
    core = target / "BLAZAR-Portable.exe"
    repair = target / "Repair-BLAZAR-Portable.exe"
    uninstaller = target / "Uninstall-BLAZAR-Portable.exe"
    marker = target / OWNER_FILE
    resource = target / "_internal" / "portable" / "modules.json"
    expected = sha(BUNDLE / "_internal" / "portable" / "modules.json")

    complete_setup(desktop, INSTALLER, lambda: all(p.is_file() for p in
                   (core, repair, uninstaller, resource, marker)) and registry_location() == str(target))
    assert marker.read_text(encoding="ascii").strip() == OWNER_LINE
    receipt = json.loads(subprocess.check_output([str(core), "--package-check"],
                                               text=True, timeout=90, env=no_python_env()))
    assert receipt["ok"] and receipt["frozen"] and receipt["core_tools"] == 1
    print("WINDOWS_REAL_GUI_INSTALL_PASS", flush=True)

    resource.write_bytes(b"CI GUI repair fixture: replace damaged known resource")
    assert sha(resource) != expected
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text('{"keep_gui_test":true}\n', encoding="utf-8")
    sentinel = target / "keep-my-note.txt"
    sentinel.write_text("leave me untouched", encoding="utf-8")
    complete_setup(desktop, repair, lambda: sha(resource) == expected)
    assert sentinel.read_text(encoding="utf-8") == "leave me untouched"
    assert settings.read_text(encoding="utf-8") == '{"keep_gui_test":true}\n'
    print("WINDOWS_REAL_GUI_OFFLINE_REPAIR_PASS", flush=True)

    complete_uninstall(desktop, uninstaller,
                       lambda: registry_location() is None and not core.exists() and not marker.exists())
    assert sentinel.read_text(encoding="utf-8") == "leave me untouched"
    assert settings.read_text(encoding="utf-8") == '{"keep_gui_test":true}\n'
    assert not uninstaller.exists() and not repair.exists()
    assert not (Path(os.environ["APPDATA"]) / "Microsoft" / "Windows" / "Start Menu" /
                "Programs" / "BLAZAR MCP Bridge Portable").exists()
    print("WINDOWS_REAL_GUI_UNINSTALL_PRESERVES_USER_DATA_PASS", flush=True)

    # Remove only these two test-created sentinels, not the application tree.
    sentinel.unlink()
    target.rmdir()
    settings.unlink()
    settings.parent.rmdir()
    settings.parent.parent.rmdir()
    print("WINDOWS_NATIVE_GUI_WIZARD_CI_ACCEPTED", flush=True)


if __name__ == "__main__":
    main()
