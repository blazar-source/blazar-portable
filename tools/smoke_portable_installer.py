"""Live per-user Windows installer/repair/uninstall pilot on an ephemeral CI VM.

Never run on the owner's personal Windows workstation. Only GitHub-hosted
Windows CI can opt into this script. No system services or global Python.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import winreg

from tools.smoke_portable_binary import no_python_env
from tools.build_portable_installer import INSTALLER, BUNDLE


UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\BLAZAR-MCP-Portable"
OWNER_FILE = ".blazar-portable-gui.owner"
OWNER_LINE = "BLAZAR-MCP-PORTABLE-USER-INSTALL-v1"


def registry_location() -> str | None:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as handle:
            return winreg.QueryValueEx(handle, "InstallLocation")[0]
    except FileNotFoundError:
        return None


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def execute(target: Path, *args: str, timeout: int = 120, expected: int | None = 0):
    result = subprocess.run([str(target), *args], env=no_python_env(),
                            capture_output=True, encoding="utf-8", errors="replace",
                            timeout=timeout, check=False)
    if expected == 0:
        assert result.returncode == 0, (target, result.returncode, result.stdout, result.stderr)
    elif expected is not None:
        assert result.returncode != 0, (target, result.stdout, result.stderr)
    return result


def main() -> None:
    assert os.name == "nt" and os.environ.get("GITHUB_ACTIONS") == "true", "Ephemeral CI only"
    root = Path(os.environ["LOCALAPPDATA"])
    target = root / "Programs" / "BLAZAR-MCP-Portable"
    config = root / "Blazar" / "Portable" / "settings.json"
    assert not target.exists(), "Refuse to test over an existing installation"
    assert not config.exists(), "Refuse to modify somebody else's settings"
    assert registry_location() is None, "Refuse to replace any existing uninstall record"
    assert INSTALLER.is_file(), "Build installer first"

    execute(INSTALLER, "/S", timeout=120)
    installed = target / "BLAZAR-Portable.exe"
    repair = target / "Repair-BLAZAR-Portable.exe"
    uninstall = target / "Uninstall-BLAZAR-Portable.exe"
    marker = target / OWNER_FILE
    assert installed.is_file() and repair.is_file() and uninstall.is_file()
    assert marker.read_text(encoding="ascii").strip() == OWNER_LINE
    assert Path(registry_location() or "") == target
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as handle:
        uninstall_command = winreg.QueryValueEx(handle, "UninstallString")[0]
        assert uninstall_command == f'"{uninstall}"', uninstall_command
    print("WINDOWS_USER_INSTALL_PASS", flush=True)

    checked = execute(installed, "--package-check", timeout=90)
    receipt = json.loads(checked.stdout)
    assert receipt["ok"] and receipt["frozen"] and receipt["core_tools"] == 1
    assert receipt["launch"]["command"] == str(installed.resolve())
    print("INSTALLED_NO_PYTHON_PATH_PASS", flush=True)

    resource = target / "_internal" / "portable" / "modules.json"
    source = BUNDLE / "_internal" / "portable" / "modules.json"
    assert resource.is_file() and source.is_file()
    expected_sha = sha(source)
    resource.write_bytes(b"CI-corruption-to-repair")  # Test's exact installed file.
    assert sha(resource) != expected_sha
    execute(repair, "/S", timeout=120)
    assert sha(resource) == expected_sha, "Repair did not restore a damaged Core resource"
    assert marker.read_text(encoding="ascii").strip() == OWNER_LINE
    print("WINDOWS_USER_REPAIR_PASS", flush=True)

    with tempfile.TemporaryDirectory(prefix="blazar-foreign-uninstaller-") as temp:
        foreign_uninstaller = Path(temp) / "Not-Our-Install.exe"
        shutil.copy2(uninstall, foreign_uninstaller)
        result = execute(foreign_uninstaller, "/S", timeout=30, expected=None)
        # NSIS may normalize an .onInit Abort exit status to 0 after relaunch
        # from its temporary self-copy. The actual no-deletion guarantee wins.
        assert installed.is_file() and marker.is_file() and resource.is_file(), (
            "Copied uninstaller touched the real app", result.returncode)
        assert registry_location() == str(target)
    print("WINDOWS_COPIED_UNINSTALLER_DENIAL_PASS", flush=True)

    # Existing user-created data must survive removal, even inside $INSTDIR.
    sentinel = target / "user-note.txt"
    sentinel.write_text("Do not remove my note", encoding="utf-8")
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text('{"test_only":"keep"}\n', encoding="utf-8")
    execute(uninstall, "/S", timeout=120)
    for _ in range(100):
        if not installed.exists() and registry_location() is None:
            break
        time.sleep(0.2)
    assert not installed.exists() and not marker.exists()
    assert not repair.exists() and not uninstall.exists()
    assert registry_location() is None
    assert sentinel.read_text(encoding="utf-8") == "Do not remove my note"
    assert config.read_text(encoding="utf-8") == '{"test_only":"keep"}\n'
    menu = Path(os.environ["APPDATA"]) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "BLAZAR MCP Bridge Portable"
    assert not menu.exists(), "Uninstaller left its Start menu shortcuts"
    print("WINDOWS_USER_UNINSTALL_PRESERVES_DATA_PASS", flush=True)

    # Foreign-dir denial: previous user's note survived, so a new installer
    # must refuse to claim or overwrite this directory without its marker.
    execute(INSTALLER, "/S", timeout=30, expected=2)
    assert sentinel.is_file() and not marker.exists() and not installed.exists()
    print("WINDOWS_FOREIGN_DIR_DENIAL_PASS", flush=True)

    # Only the CI test's own sentinels are removed. No recursive directory
    # deletion; the installer has already deleted its exact managed files.
    sentinel.unlink()
    target.rmdir()
    with tempfile.TemporaryDirectory(prefix="blazar-link-guard-") as temp:
        foreign = Path(temp)
        foreign_sentinel = foreign / "keep.txt"
        foreign_sentinel.write_text("do not touch", encoding="utf-8")
        try:
            target.symlink_to(foreign, target_is_directory=True)
        except (OSError, NotImplementedError):
            print("WINDOWS_JUNCTION_TEST_SKIPPED", flush=True)
        else:
            try:
                execute(INSTALLER, "/S", timeout=30, expected=3)
                assert foreign_sentinel.read_text(encoding="utf-8") == "do not touch"
                assert not (foreign / OWNER_FILE).exists()
                print("WINDOWS_JUNCTION_DENIAL_PASS", flush=True)
            finally:
                target.unlink()
    config.unlink()
    config.parent.rmdir()
    config.parent.parent.rmdir()
    print("WINDOWS_INSTALLER_LIFECYCLE_ACCEPTED", flush=True)


if __name__ == "__main__":
    main()
