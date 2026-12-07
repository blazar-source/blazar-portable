"""Build the separate, console-free Windows Portable tunnel recovery launcher.

PRIVATE QA ONLY. Must be invoked after the main Core PyInstaller one-dir build.
Onefile makes the helper independent of Core's _internal folder; it is copied
beside Core so the exact NSIS installer manifest picks it up automatically.
No changes to user startup tasks, profiles or the running Personal Bridge.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NAME = "BLAZAR-Portable-Recovery.exe"
RECEIPT = "portable-recovery-package.json"
ENTRYPOINT = "portable.recovery_entry"


def gui_pe(binary: bytes) -> bool:
    """Check that the packaged PE uses IMAGE_SUBSYSTEM_WINDOWS_GUI (2)."""
    try:
        if len(binary) < 0x100 or binary[:2] != b"MZ":
            return False
        offset = struct.unpack_from("<I", binary, 0x3c)[0]
        if offset < 0x40 or offset + 24 + 70 > len(binary):
            return False
        return (binary[offset:offset+4] == b"PE\0\0"
                and struct.unpack_from("<H", binary, offset+24+68)[0] == 2)
    except (ValueError, struct.error):
        return False


def command(root: Path, temporary_dist: Path, work_dir: Path,
            *, interpreter: str | None = None) -> list[str]:
    path = root / "portable" / "recovery_entry.py"
    if not path.is_file() or path.is_symlink():
        raise ValueError("Missing or unsafe Portable recovery entrypoint")
    return [
        interpreter or sys.executable, "-m", "PyInstaller",
        "--clean", "--noconfirm", "--onefile", "--windowed",
        "--disable-windowed-traceback", "--noupx",
        "--name", NAME.removesuffix(".exe"),
        "--paths", str(root),
        "--distpath", str(temporary_dist),
        "--workpath", str(work_dir / "pyinstaller"),
        "--specpath", str(work_dir / "spec"),
        "--collect-data", "mcp",
        "--copy-metadata", "mcp",
        "--hidden-import", "win32crypt",
        "--hidden-import", "win32security",
        "--hidden-import", "portable.tunnel_runtime_key",
        "--hidden-import", "portable.tunnel_client_install",
        "--hidden-import", "portable.tunnel_profile_check",
        "--hidden-import", "portable.chatgpt_tunnel",
        "--add-data", f"{root / 'portable' / 'modules.json'}{os.pathsep}portable",
        "--add-data", f"{root / 'portable' / 'clients.json'}{os.pathsep}portable",
        str(path),
    ]


def build(core_bundle: Path, work_dir: Path, *, root: Path = ROOT,
          interpreter: str | None = None, runner=None, verify_smoke: bool = True,
          public_windows: bool = False) -> dict:
    if os.name != "nt":
        raise RuntimeError("The GUI recovery executable must be built on Windows")
    core_bundle = core_bundle.resolve(strict=True)
    root = root.resolve(strict=True)
    if core_bundle.is_symlink() or not (core_bundle / "BLAZAR-Portable.exe").is_file():
        raise ValueError("First build an isolated, complete Windows Core bundle")
    work_dir.mkdir(parents=True, exist_ok=True)
    if work_dir.is_symlink():
        raise ValueError("Unsafe recovery build work directory")
    for name in (NAME, RECEIPT):
        target = core_bundle / name
        if target.exists() or target.is_symlink():
            raise ValueError("Recovery payload already exists: rebuild Core in a clean directory")

    run = runner or subprocess.run
    with tempfile.TemporaryDirectory(prefix="recovery-pe-", dir=work_dir) as d:
        stage = Path(d)
        args = command(root, stage, work_dir, interpreter=interpreter)
        if public_windows:
            from public_windows_payload import freeze
            freeze(args, cwd=str(root), runner=run)
        else:
            run(args, cwd=str(root), check=True, timeout=1200)
        candidate = stage / NAME
        if not candidate.is_file() or candidate.is_symlink():
            raise RuntimeError("PyInstaller did not produce the recovery GUI EXE")
        blob = candidate.read_bytes()
        if len(blob) < 100_000 or len(blob) > 512 * 1024 * 1024 or not gui_pe(blob):
            raise RuntimeError("Recovery PE failed size or GUI-subsystem verification")

        if verify_smoke:
            # Use a *nonexistent* synthetic configuration: the opt-out tick
            # returns immediately, without touching user settings, keyring or
            # task scheduler. No OpenAI connection is made.
            with tempfile.TemporaryDirectory(prefix="recovery-off-", dir=work_dir) as off:
                config = Path(off) / "settings.json"
                result = run([str(candidate), "--config", str(config), "tunnel-recovery-run"],
                             cwd=str(root), stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             check=False, timeout=90)
                if result.returncode != 0 or config.exists():
                    raise RuntimeError("Windowed recovery launcher opt-out smoke failed")
        digest = hashlib.sha256(blob).hexdigest()
        shutil.copyfile(candidate, core_bundle / NAME)
        receipt = {"entrypoint": ENTRYPOINT, "sha256": digest}
        # Fixed, nonsecret public package receipt. Kept adjacent to the GUI PE
        # and protected by the NSIS exact-file manifest.
        (core_bundle / RECEIPT).write_text(
            json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8", newline="\n",
        )
        if hashlib.sha256((core_bundle / NAME).read_bytes()).hexdigest() != digest:
            raise RuntimeError("Recovery file copy failed integrity verification")
        return {"sha256": digest, "size": len(blob), "subsystem": "Windows GUI",
                "smoke": "PASS" if verify_smoke else "NOT_RUN",
                "entrypoint": ENTRYPOINT}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-bundle", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--public-windows", action="store_true")
    args = parser.parse_args()
    result = build(args.core_bundle, args.work_dir, public_windows=args.public_windows)
    print("BLAZAR_RECOVERY_WINDOWED_PASS " + json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
