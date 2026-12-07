"""Non-secret installation choices with atomic, restrictive local writes."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import stat
import tempfile

from .catalog import SUPPORTED_TOPOLOGIES, enabled_tools

DEFAULTS = {
    "schema_version": 1,
    "topology": "local",
    "enabled_modules": ["core"],
    "permissions": {"allowed_roots": []},
}


def default_path() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if not base:
            raise ValueError("LOCALAPPDATA unavailable; pass --config")
        return Path(base) / "Blazar" / "Portable" / "settings.json"
    base = os.environ.get("XDG_CONFIG_HOME")
    return (Path(base) if base else Path.home() / ".config") / "blazar-portable" / "settings.json"


def validate(settings: dict) -> dict:
    if not isinstance(settings, dict) or set(settings) != set(DEFAULTS):
        raise ValueError("unexpected settings fields")
    if settings["schema_version"] != 1 or settings["topology"] not in SUPPORTED_TOPOLOGIES:
        raise ValueError("invalid settings version or topology")
    enabled = settings["enabled_modules"]
    if (not isinstance(enabled, list) or any(not isinstance(v, str) for v in enabled)
            or len(set(enabled)) != len(enabled) or "core" not in enabled):
        raise ValueError("invalid enabled modules")
    enabled_tools(settings)
    permissions = settings["permissions"]
    if not isinstance(permissions, dict) or not {"allowed_roots"}.issubset(permissions) or set(permissions)-{"allowed_roots","terminal_commands","gui_apps","blender","reaper","sfx","mail","linux-agent","gateway","chrome_file_access"}:
        raise ValueError("invalid permissions")
    if permissions.get("chrome_file_access", "workspaces") not in ("workspaces", "user_files"):
        raise ValueError("invalid Chrome file access mode")
    roots = permissions["allowed_roots"]
    if (not isinstance(roots, list) or len(roots) > 32
            or any(not isinstance(v, str) for v in roots) or len(set(roots)) != len(roots)):
        raise ValueError("invalid allowed roots")
    # A preserved workspace list is not an active grant in Chrome user_files
    # mode. Moving an old project or unplugging its disk must not disable
    # ordinary Chrome operations. If Files & Terminal or workspace mode uses
    # the list, retain the original existence and link checks.
    inactive_roots = ("chrome" in enabled and
                      permissions.get("chrome_file_access") == "user_files" and
                      "files-terminal" not in enabled)
    for root in roots:
        if not root or len(root) > 1024 or not Path(root).is_absolute():
            raise ValueError("allowed root must be an absolute directory path")
        if not inactive_roots and (not Path(root).is_dir() or Path(root).is_symlink()):
            raise ValueError("allowed root must be an existing, non-link directory")
    if "terminal_commands" in permissions:
        from .files_terminal import validate_grants
        validate_grants(permissions["terminal_commands"])
    if "gui_apps" in permissions:
        from .computer_use import validate_apps
        validate_apps(permissions["gui_apps"])
    if "blender" in permissions:
        from .blender_module import validate_config
        validate_config(permissions["blender"])
    if "reaper" in permissions:
        from .reaper_module import validate_config
        validate_config(permissions["reaper"])
    if "sfx" in permissions:
        from .sfx_module import validate_config
        validate_config(permissions["sfx"])
    if "mail" in permissions:
        from .mail_module import validate_config
        validate_config(permissions["mail"])
    if "linux-agent" in permissions:
        from .linux_module import validate_config
        validate_config(permissions["linux-agent"])
    if "gateway" in permissions:
        from .gateway_module import validate_config
        validate_config(permissions["gateway"])
    return copy.deepcopy(settings)


def read(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise ValueError("settings file is missing or a symbolic link; run init")
    if path.stat().st_size > 65536:
        raise ValueError("settings file too large")
    return validate(json.loads(path.read_text(encoding="utf-8")))


def write(path: Path, settings: dict, *, create_only: bool = False) -> None:
    data = validate(settings)
    if path.is_symlink() or (create_only and path.exists()):
        raise ValueError("settings target exists or is a symbolic link")
    if path.exists() and not path.is_file():
        raise ValueError("settings target is not a regular file")
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if path.parent.is_symlink():
        raise ValueError("settings parent cannot be a symbolic link")
    encoded = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    descriptor, temp_name = tempfile.mkstemp(prefix=".blazar-settings-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp_name, stat.S_IRUSR | stat.S_IWUSR)
        if path.is_symlink() or (create_only and path.exists()):
            raise ValueError("settings target changed during write")
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
