"""Explicit Chrome opt-in policy; no browser profiles, cookies or CDP ports.

Keep gui_apps.json beside the installed GUI modules, outside the shared bundle.
An operator must verify the executable's Authenticode signature when enrolling
a path. Runtime eligibility additionally requires a native process creation
time, an exact canonical executable path and the original window safeguards.
"""
from __future__ import annotations

import json
import ntpath
from pathlib import Path

POLICY_FILE = Path(__file__).with_name("gui_apps.json")
CHROME_KINDS = frozenset({"activate", "click", "move", "type", "key",
                          "right_click", "double_click", "scroll", "drag"})
CHROME_KEYS = frozenset({
    "TAB", "SHIFT+TAB", "ESC", "BACKSPACE", "DELETE", "LEFT", "RIGHT",
    "UP", "DOWN", "ENTER", "SHIFT+ENTER", "HOME", "END", "PAGEUP", "PAGEDOWN",
    "CTRL+L", "CTRL+T", "CTRL+W", "CTRL+TAB", "CTRL+SHIFT+TAB", "CTRL+R",
    "CTRL+F", "CTRL+A", "CTRL+O", "CTRL+S", "CTRL+PLUS", "CTRL+MINUS",
    "CTRL+0", "ALT+LEFT", "ALT+RIGHT", "F5", "F6", "F11",
})
SCROLL_DIRECTIONS = frozenset({"UP", "DOWN", "LEFT", "RIGHT"})


def canonical_exe(value: object) -> str:
    if not isinstance(value, str) or not value or any(ord(c) < 32 for c in value):
        return ""
    if not ntpath.isabs(value) or value.startswith(("\\\\", "\\?\\")):
        return ""
    path = ntpath.normcase(ntpath.normpath(value))
    return path if ntpath.basename(path) == "chrome.exe" else ""


def policy_paths(path: Path | None = None) -> frozenset[str]:
    target = path or POLICY_FILE
    try:
        if target.is_symlink() or not target.is_file() or target.stat().st_size > 16384:
            return frozenset()
        value = json.loads(target.read_text(encoding="utf-8-sig"))
        if not isinstance(value, dict) or value.get("version") != 1:
            return frozenset()
        chrome = value.get("chrome")
        if not isinstance(chrome, dict) or chrome.get("enabled") is not True:
            return frozenset()
        entries = chrome.get("executable_paths")
        if not isinstance(entries, list) or not 1 <= len(entries) <= 3:
            return frozenset()
        normalized = [canonical_exe(entry) for entry in entries]
        if not all(normalized) or len(set(normalized)) != len(normalized):
            return frozenset()
        return frozenset(normalized)
    except (OSError, ValueError, TypeError):
        return frozenset()


def chrome_allowed(item: dict, path: Path | None = None) -> bool:
    created = item.get("process_created")
    return bool(
        str(item.get("process", "")).lower() == "chrome.exe"
        and type(created) is int and created > 0
        and canonical_exe(item.get("process_path")) in policy_paths(path)
    )


def window_fingerprint(item: dict) -> tuple:
    return (item["hwnd"], item["pid"], item["process"],
            item.get("process_path"), item.get("process_created"),
            item["title"], dict(item["rect"]))
