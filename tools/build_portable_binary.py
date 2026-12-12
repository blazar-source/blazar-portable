"""Build an unsigned, self-contained *private* Windows/Linux Core bundle.

Run on a clean GitHub Actions runner with Python 3.11, pinned Core and
PyInstaller. This builder does not install anything on end-user machines.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]

# Runtime modules are collected by PyInstaller; installer scripts and examples
# stay inspectable next to them. These paths are mandatory, never best-effort.
TUNNEL_DATA = (
    "installers/install-tunnel.ps1",
    "installers/tunnel-task-watchdog.ps1",
    "installers/tunnel_server.py",
    "installers/install-tunnel-server.py",
    "tools/blazar-tunnel.ps1",
    "templates/tunnel-profile.example.json",
    "templates/tunnel-server.example.json",
    "docs/TUNNEL_RECOVERY.md",
    "docs/TUNNEL_TASKS.md",
    "docs/TUNNEL_SERVER.md",
)


def tunnel_data_arguments(root: Path = ROOT) -> list[str]:
    arguments = []
    for relative in TUNNEL_DATA:
        path = root / relative
        if not path.is_file() or path.is_symlink() or path.stat().st_size == 0:
            raise ValueError(f"Tunnel recovery payload missing or unsafe: {relative}")
        arguments.extend(["--add-data", f"{path}{os.pathsep}{Path(relative).parent.as_posix()}"])
    return arguments


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-windows", action="store_true", help="Exclude OS-only CRT and unused MFC from Windows distribution")
    parser.add_argument("--dist-dir", type=Path, default=ROOT / "dist",
                        help="Separate candidate output; does not select a live installation")
    parser.add_argument("--work-dir", type=Path, default=ROOT / "build",
                        help="Separate PyInstaller build cache and generated specification")
    options = parser.parse_args()
    dist = options.dist_dir.resolve()
    work = options.work_dir.resolve()
    if sys.version_info[:2] != (3, 11):
        raise SystemExit("Private binary build requires audited Python 3.11")
    arguments = [
        sys.executable, "-m", "PyInstaller", "--clean", "--noconfirm", "--onedir",
        "--name", "BLAZAR-Portable", "--paths", str(ROOT),
        "--distpath", str(dist), "--workpath", str(work / "pyinstaller"),
        "--specpath", str(work / "spec"),
        "--collect-data", "mcp",
        "--copy-metadata", "mcp", "--hidden-import", "portable.wizard",
        "--hidden-import", "agents.windows.tunnel_runtime",
        "--hidden-import", "agents.windows.tunnel_process",
        "--hidden-import", "agents.windows.tunnel_policy",
        "--hidden-import", "agents.windows.agent_channel",
        "--hidden-import", "agents.windows.agent_settings",
        *tunnel_data_arguments(),
        "--add-data", f"{ROOT / 'portable' / 'ui'}{os.pathsep}portable/ui",
        "--add-data", f"{ROOT / 'portable' / 'modules.json'}{os.pathsep}portable",
        "--add-data", f"{ROOT / 'portable/chrome_extension'}{os.pathsep}portable/chrome_extension",
        *[part for name in ("server.cjs", "worker_auth.cjs", "worker_network.cjs", "profile_policy.cjs", "upload_grants.cjs", "package.json", "package-lock.json")
          for part in ("--add-data", f"{ROOT / 'agents/windows/playwright-worker' / name}{os.pathsep}agents/windows/playwright-worker")],
        str(ROOT / "portable" / "desktop_entry.py"),
    ]
    if os.name != "nt":
        # Linux hook discovery imports setuptools/pkg_resources even though the
        # Portable MCP server never uses them. Their runtime hook may pull an
        # unbundled backports namespace and crash before Core starts.
        arguments[-1:-1] = ["--exclude-module", "pkg_resources",
                            "--exclude-module", "setuptools"]
    if os.name == "nt":
        arguments[-1:-1]=[
            "--hidden-import", "win32security",
            "--collect-all", "winpty",
            "--copy-metadata", "pywinpty",
            "--hidden-import", "win32com.client",
            "--add-data", f"{ROOT / 'installers/browser-owner-login.ps1'}{os.pathsep}installers",
        ]
        arguments[-1:-1] = ["--add-data", f"{ROOT / 'portable/computer_use_payload'}{os.pathsep}portable/computer_use_payload"]
        subprocess.run([sys.executable, str(ROOT / "tools/prepare_browser_payload.py")],
                       cwd=ROOT, check=True, timeout=600)
        for name in ("node.exe", "node-LICENSE.txt", "playwright-core.tgz"):
            arguments[-1:-1] = ["--add-data",
                f"{ROOT / 'portable/browser_payload' / name}{os.pathsep}portable/browser_payload"]
    if options.public_windows:
        if os.name != "nt":
            raise SystemExit("Public Windows packaging must run on Windows")
        from public_windows_payload import freeze
        freeze(arguments, cwd=ROOT)
    else:
        subprocess.run(arguments, cwd=ROOT, check=True, timeout=1200)
    exe = dist / "BLAZAR-Portable" / ("BLAZAR-Portable.exe" if os.name == "nt" else "BLAZAR-Portable")
    if not exe.is_file():
        raise SystemExit("PyInstaller did not produce the expected executable")
    if os.name == "nt":
        # Package the independent GUI-subsystem recovery helper beside Core.
        # Its builder verifies PE subsystem, SHA-256 and a real opt-out smoke.
        subprocess.run(
            [sys.executable, str(ROOT / "tools/build_recovery_windowed.py"),
             "--core-bundle", str(exe.parent),
               "--work-dir", str(work / "windowed-recovery"),
               *(["--public-windows"] if options.public_windows else [])],
            cwd=ROOT, check=True, timeout=1500,
        )
    # Keep project license and copyright notice beside the executable.
    # The NSIS manifest includes these same files automatically.
    for name in ("LICENSE", "NOTICE"):
        shutil.copyfile(ROOT / name, exe.parent / name)
    print(f"Private unsigned bundle built: {exe}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
