"""Owner-local optional Computer Use preparation. No enrollment or input here.

The ordinary External MCP Manager still asks the owner to add and publish
the prepared STDIO descriptor. Nothing runs as administrator, opens a port,
modifies global Python/PATH, or changes the live Personal Bridge.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import urllib.request
import ssl
import zipfile

from installers.safe_files import (
    absolute_path, no_links, private_new_file, private_staging,
    read_regular, json_bytes, InstallError,
)
from .external_lock import external_lock

PAYLOAD = Path(__file__).resolve().parent / "computer_use_payload"
UPSTREAM_VERSION = "0.9.1"
PYTHON_VERSION = "3.14.6"
UV_VERSION = "0.11.21"
UV_URL = f"https://github.com/astral-sh/uv/releases/download/{UV_VERSION}/uv-x86_64-pc-windows-msvc.zip"
UV_SHA256 = "ace861f360c6de2babedc1607d0f454b6b09a820dbc8182dc15af927e4df9589"
UV_SIZE = 23452481
LOCK_SHA256 = "ebf4b7522eaed1eca232573aa195695d6e504aa95b5fbb9b7b7b202b0528827f"
MIT_SHA256 = "20ced59173768e20e91a43e3a80443aa1200b129c134f07f0cc45779747a1743"
FILES = ("requirements.lock.txt", "Windows-MCP-LICENSE.txt", "launch.py", "windows-mcp.toml")
OWNER = b"BLAZAR managed Computer Use 0.9.1 v1\n"


def supported():
    return os.name == "nt" and platform.machine().lower() in {"amd64", "x86_64"}


def _digest(path):
    no_links(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_payload():
    for name in FILES:
        path = PAYLOAD / name
        no_links(path)
        if not path.is_file() or path.stat().st_size > 2_000_000:
            raise ValueError("COMPUTER_USE_PAYLOAD_MISSING")
    for name, expected in (("requirements.lock.txt", LOCK_SHA256),
                           ("Windows-MCP-LICENSE.txt", MIT_SHA256),
                           ("launch.py", "42172cf91d90f87d3fadddf1fdefcec998dafbb458d719038b9643cb86af1f77"),
                           ("windows-mcp.toml", "8d1b6cca018b3e58ac3fbf10a948a083125f2be97eab99d13f053a3e140484eb")):
        raw = (PAYLOAD / name).read_text(encoding="utf-8").encode("utf-8")
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError("COMPUTER_USE_PAYLOAD_HASH_MISMATCH")
    return True


def root_path(config):
    config = absolute_path(Path(config).absolute())
    return config.with_name(config.name + ".computer-use-0.9.1")


def _runtime_paths(root):
    base = root / "python" / "cpython-3.14.6-windows-x86_64-none" / "python.exe"
    python = root / "runtime" / "Scripts" / "python.exe"
    return base, python


def _descriptor(root):
    if read_regular(root / "owner.txt", private=True) != OWNER:
        raise ValueError("COMPUTER_USE_OWNER_MISMATCH")
    receipt = json.loads(read_regular(root / "prepared.json", limit=65536, private=True))
    base, python = _runtime_paths(root)
    package = root / "runtime" / "Lib" / "site-packages" / "windows_mcp"
    reviewed = [base, base.with_name("python314.dll"),
                root / "runtime" / "pyvenv.cfg", root / "launch.py",
                root / "windows-mcp.toml", root / "requirements.lock.txt",
                root / "Windows-MCP-LICENSE.txt", package / "__main__.py",
                package / "desktop" / "control.py",
                package / "desktop" / "control_win32.py",
                package / "tools" / "snapshot.py", package / "tools" / "input.py",
                package / "tools" / "control_notifications.py"]
    if receipt.get("version") != 1 or receipt.get("upstream") != UPSTREAM_VERSION:
        raise ValueError("COMPUTER_USE_RECEIPT_MISMATCH")
    expected = receipt.get("files")
    actual = {p.relative_to(root).as_posix(): _digest(p) for p in (python, *reviewed)}
    if expected != actual:
        raise ValueError("COMPUTER_USE_RUNTIME_CHANGED")
    # Same owner-reviewed descriptor as a manually installed local MCP.
    return {"alias": "cu", "program": str(python), "argv": ["-I", str(root / "launch.py")],
            "cwd": str(root), "review_files": [str(p) for p in reviewed] + [str(root/"prepared.json")],
            "env_names": []}


def _fetch_uv(root):
    import certifi
    ctx = ssl.create_default_context(cafile=certifi.where())
    archive = root / "uv.zip"
    req = urllib.request.Request(UV_URL, headers={"User-Agent": "BLAZAR-Portable-Computer-Use"})
    with urllib.request.urlopen(req, context=ctx, timeout=30) as src, archive.open("xb") as out:
        if not src.geturl().startswith("https://"):
            raise ValueError("COMPUTER_USE_DOWNLOAD_REDIRECT")
        total = 0
        while block := src.read(1024 * 1024):
            total += len(block)
            if total > UV_SIZE:
                raise ValueError("COMPUTER_USE_DOWNLOAD_SIZE")
            out.write(block)
    if total != UV_SIZE or _digest(archive) != UV_SHA256:
        raise ValueError("COMPUTER_USE_UV_HASH_MISMATCH")
    with zipfile.ZipFile(archive) as z:
        entries = [x for x in z.infolist() if x.filename.split("/")[-1] == "uv.exe"]
        if len(entries) != 1 or entries[0].file_size > 100_000_000:
            raise ValueError("COMPUTER_USE_UV_ARCHIVE")
        with z.open(entries[0]) as src, (root / "uv.exe").open("xb") as out:
            shutil.copyfileobj(src, out)
    archive.unlink()


def _env(root):
    # Explicitly inherit only ordinary Windows process environment, never
    # credentials, arbitrary UV_* settings, PYTHONPATH, or project settings.
    names = {"SYSTEMROOT", "WINDIR", "COMSPEC", "PATH", "PATHEXT", "TEMP", "TMP",
             "HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "USERNAME",
             "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMDATA", "SYSTEMDRIVE",
             "HOMEDRIVE", "HOMEPATH", "OS", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS"}
    env = {k:v for k,v in os.environ.items() if k.upper() in names}
    env.update(UV_PYTHON_INSTALL_DIR=str(root / "python"), UV_NO_MODIFY_PATH="1",
               UV_NO_PROGRESS="1", UV_NO_CONFIG="1", UV_NO_CACHE="1",
               UV_PYTHON_DOWNLOADS="manual", PYTHONUTF8="1")
    return env


def _run(root, argv, timeout=300):
    from agents.windows.tunnel_process import OwnedProcess
    child = OwnedProcess([str(a) for a in argv], cwd=str(root), env=_env(root),
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE)
    try:
        out, _ = child.proc.communicate(timeout=timeout)
        if child.proc.returncode:
            raise ValueError("COMPUTER_USE_DEPENDENCY_SETUP_FAILED")
        return out.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        raise ValueError("COMPUTER_USE_DEPENDENCY_SETUP_TIMEOUT") from None
    finally:
        child.close()


def _install(root):
    for name in FILES:
        # Keep release-owned inputs unmodified (UTF-8; canonical text hashes).
        private_new_file(root/name, (PAYLOAD/name).read_text(encoding="utf-8").encode("utf-8"))
    _fetch_uv(root)
    uv = root / "uv.exe"
    base, python = _runtime_paths(root)
    _run(root, [uv, "python", "install", PYTHON_VERSION, "--no-bin", "--no-registry",
                "--install-dir", root/"python"], 300)
    if not base.is_file():
        raise ValueError("COMPUTER_USE_PYTHON_MISSING")
    _run(root, [uv, "venv", "--no-project", "--python", base, root/"runtime"], 120)
    _run(root, [uv, "pip", "sync", "--require-hashes", "--only-binary", ":all:",
                "--strict", "--default-index", "https://pypi.org/simple",
                "--python", python, root/"requirements.lock.txt"], 600)
    # This imports metadata only; does not initialize or control the desktop.
    report = json.loads(_run(root, [python, "-I", "-B", "-c",
        "import sys,json,importlib.metadata as m; print(json.dumps({'python':'.'.join(map(str,sys.version_info[:3])),'windows_mcp':m.version('windows-mcp'),'fastmcp':m.version('fastmcp')}))"], 30))
    if report != {"python": PYTHON_VERSION, "windows_mcp": UPSTREAM_VERSION, "fastmcp": "4.2.5"}:
        raise ValueError("COMPUTER_USE_VERSION_MISMATCH")
    package = root / "runtime" / "Lib" / "site-packages" / "windows_mcp"
    reviewed = [python, base, base.with_name("python314.dll"),
                root / "runtime" / "pyvenv.cfg", root / "launch.py",
                root / "windows-mcp.toml", root / "requirements.lock.txt",
                root / "Windows-MCP-LICENSE.txt", package / "__main__.py",
                package / "desktop" / "control.py",
                package / "desktop" / "control_win32.py",
                package / "tools" / "snapshot.py", package / "tools" / "input.py",
                package / "tools" / "control_notifications.py"]
    private_new_file(root/"prepared.json", json_bytes({
        "version": 1, "upstream": UPSTREAM_VERSION, "python": PYTHON_VERSION,
        "files": {p.relative_to(root).as_posix(): _digest(p) for p in reviewed},
    }))


def prepare(config):
    if not supported():
        raise ValueError("COMPUTER_USE_WINDOWS_X64_REQUIRED")
    from .settings import read
    from .external_manager import open_manager
    read(config)
    check_payload()
    root = root_path(config)
    # No automatic replacement of any existing local MCP registration.
    manager = open_manager(config)
    if manager and any(c.alias == "cu" for c in manager.registry.list()):
        raise ValueError("COMPUTER_USE_ALREADY_ENROLLED")
    with external_lock(root.with_name(root.name + ".lock")):
        no_links(root)
        if root.exists():
            return _descriptor(root)
        stage = private_staging(root.parent, ".cu-prepare-")
        owned = False
        try:
            private_new_file(stage/"owner.txt", OWNER)
            stage.rename(root)
            owned = True
            _install(root)
            return _descriptor(root)
        except Exception:
            # Remove only this invocation's new, never-enrolled preparation.
            # Do not silently overwrite an existing runtime or profile.
            if owned and root.is_dir():
                no_links(root)
                shutil.rmtree(root)
            elif stage.is_dir():
                shutil.rmtree(stage)
            raise
