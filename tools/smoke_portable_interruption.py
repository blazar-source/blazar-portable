"""Deterministic CI-only interrupted-install and interrupted-repair recovery.

A second installer compiled with BLAZAR_CI_ABORT_AFTER_TEN_FILES deliberately
aborts after ten exact payload files. It must NEVER be uploaded or released.
Only the separate normal offline installer repairs the intentionally partial
state. This tests *retry recoverability*, NOT atomic power-loss rollback.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import time

from tools.build_portable_installer import CI_FAULT_INSTALLER, INSTALLER, BUNDLE
from tools.smoke_portable_installer import (
    OWNER_FILE, OWNER_LINE, execute, registry_location, sha,
)


def main() -> None:
    assert os.name == "nt" and os.environ.get("GITHUB_ACTIONS") == "true", "Disposable Windows CI only"
    user_data = Path(os.environ["LOCALAPPDATA"])
    target = user_data / "Programs" / "BLAZAR-MCP-Portable"
    settings = user_data / "Blazar" / "Portable" / "settings.json"
    assert not target.exists() and not settings.exists() and registry_location() is None
    assert INSTALLER.is_file() and CI_FAULT_INSTALLER.is_file()

    # A simulated hard interruption in first install leaves only files the
    # product intentionally started to own. Rerunning setup must finish them.
    execute(CI_FAULT_INSTALLER, "/S", timeout=90, expected=None)
    marker = target / OWNER_FILE
    assert marker.read_text(encoding="ascii").strip() == OWNER_LINE, (
        "Interrupted new install has no recoverable product ownership marker")
    assert registry_location() is None, "Premature Windows registration before payload finished"
    assert any(path.is_file() and path != marker for path in target.rglob("*")), (
        "CI fault probe did not extract any payload files before abort")
    print("WINDOWS_PARTIAL_INSTALL_OWNER_RECOVERABLE_PASS", flush=True)

    execute(INSTALLER, "/S", timeout=120)
    installed = target / "BLAZAR-Portable.exe"
    repair = target / "Repair-BLAZAR-Portable.exe"
    uninstaller = target / "Uninstall-BLAZAR-Portable.exe"
    resource = target / "_internal" / "portable" / "modules.json"
    assert installed.is_file() and repair.is_file() and uninstaller.is_file()
    assert registry_location() == str(target) and resource.is_file()
    receipt = json.loads(execute(installed, "--package-check", timeout=90).stdout)
    assert receipt["ok"] and receipt["frozen"] and receipt["core_tools"] == 1
    print("WINDOWS_INTERRUPTED_FIRST_INSTALL_RETRY_PASS", flush=True)

    # During repair, a test-only binary overwrites the first ten files and
    # exits; the saved offline Repair must complete from this mixed state.
    expected_sha = sha(BUNDLE / "_internal" / "portable" / "modules.json")
    resource.write_bytes(b"CI intentional corruption before interrupted repair")
    assert sha(resource) != expected_sha
    execute(CI_FAULT_INSTALLER, "/S", timeout=90, expected=None)
    assert registry_location() == str(target) and repair.is_file()
    assert sha(resource) != expected_sha, "Fault probe ran past the expected abort point"
    execute(repair, "/S", timeout=120)
    assert sha(resource) == expected_sha
    assert marker.read_text(encoding="ascii").strip() == OWNER_LINE
    print("WINDOWS_INTERRUPTED_REPAIR_RETRY_PASS", flush=True)

    # User-owned files must still survive after both recovery paths.
    sentinel = target / "keep-my-file.txt"
    sentinel.write_text("preserve me", encoding="utf-8")
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text('{"ci_keep":true}\n', encoding="utf-8")
    execute(uninstaller, "/S", timeout=120)
    for _ in range(100):
        if not installed.exists() and registry_location() is None:
            break
        time.sleep(0.2)
    assert not installed.exists() and registry_location() is None
    assert sentinel.read_text(encoding="utf-8") == "preserve me"
    assert settings.read_text(encoding="utf-8") == '{"ci_keep":true}\n'
    sentinel.unlink()
    target.rmdir()
    settings.unlink()
    settings.parent.rmdir()
    settings.parent.parent.rmdir()
    CI_FAULT_INSTALLER.unlink()
    print("WINDOWS_INTERRUPTION_RECOVERY_CI_ACCEPTED", flush=True)


if __name__ == "__main__":
    main()
