"""Build the self-contained BLAZAR tunnel recovery source kit.

The existing enrolled HMAC-v1 Windows Agent is a separate prerequisite. This
fixed allowlist does not import the full product installer or copy owner docs,
client packages, credentials, Git history, runtime state, or frozen binaries.
No archive is created until the complete source closure passes validation.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import zipfile


ROOT = Path(__file__).absolute().parents[1]
KIT_VERSION = "1.0.3"
ARCHIVE_PREFIX = "blazar-tunnel-recovery/"
ZIP_TIMESTAMP = (2026, 11, 27, 0, 0, 0)
MAX_SOURCE_BYTES = 2_000_000
REQUIRED_FILES = frozenset({
    "agents/windows/tunnel_runtime.py",
    "agents/windows/tunnel_process.py",
    "agents/windows/tunnel_policy.py",
    "agents/windows/agent_channel.py",
    "agents/windows/agent_settings.py",
    "installers/safe_files.py",
    "installers/install-tunnel.ps1",
    "installers/tunnel-task-watchdog.ps1",
    "installers/tunnel-watchdog-quiet.cs",
    "installers/tunnel_server.py",
    "installers/install-tunnel-server.py",
    "tools/blazar-tunnel.ps1",
    "tools/smoke_tunnel_recovery.py",
    "tools/smoke_tunnel_server.py",
    "tools/build_tunnel_recovery.py",
    "tests/test_tunnel_recovery.py",
    "tests/test_tunnel_congestion.py",
    "tests/test_tunnel_server.py",
    "tests/test_tunnel_tasks.py",
    "tests/test_tunnel_release.py",
    "docs/TUNNEL_RECOVERY.md",
    "docs/TUNNEL_TASKS.md",
    "docs/TUNNEL_SERVER.md",
    "docs/TUNNEL_RECOVERY_ACCEPTANCE.md",
    "docs/evidence/TUNNEL_SERVER_RECOVERY_2026-11-27.json",
    "docs/evidence/TUNNEL_WINDOWS_RECOVERY_2026-11-27.json",
    "docs/evidence/TUNNEL_TASKS_RECOVERY_2026-11-27.json",
    "templates/tunnel-profile.example.json",
    "templates/tunnel-server.example.json",
})
OPTIONAL_FILES = frozenset({
    "agents/__init__.py", "agents/windows/__init__.py",
    "installers/__init__.py", "tools/__init__.py", "tests/__init__.py",
})

README = """# BLAZAR tunnel recovery — source kit

This kit installs the profile-specific Windows tunnel supervisor and its
independent Task Scheduler watchdog, and provides a dedicated Linux server
policy installer. It includes the source, templates, fault fixtures and recorded
acceptance evidence needed to review and reproduce that recovery mechanism.

## Requirements and scope

- Windows: Python 3.11 or later, Windows PowerShell 5.1, an OpenSSH client,
  strict SSH host-key pins, and an existing enrolled BLAZAR Windows Agent using
  the HMAC-v1 channel. The Agent and its pairing secret are installed separately.
- Server: Linux, Python 3.11 or later, OpenSSH and the configured systemd SSH
  unit. The separate server installer requires root for its dedicated account
  and scoped policy. Existing shared accounts are not adopted automatically.
- Source files must remain at their installed paths because the task receipt
  pins the runtime and import closure. Keep profiles and credentials in their
  owner-private runtime directories, outside this distributable kit.

## Installation

1. Read [recovery architecture and profile](docs/TUNNEL_RECOVERY.md), then copy
   and configure [the Windows template](templates/tunnel-profile.example.json)
   in a private directory. Select explicit SSH routes and reverse ports.
2. Follow [the dedicated server preflight and migration](docs/TUNNEL_SERVER.md)
   using [the server template](templates/tunnel-server.example.json). Existing
   sessions retain their old policy until the first coordinated migration.
3. Follow the **Source distribution** instructions in
   [Windows Run/Watchdog tasks](docs/TUNNEL_TASKS.md). Run Preflight first, then
   Install with the same reviewed config, Python executable and SourceScript.
4. Check the supervisor's status and a fresh authenticated roundtrip. A running
   task or an unsigned HTTP 401 is not acceptance of the channel.

Installing the kit does not automatically replace a legacy controller or
reconfigure VPN, Android, AM02, other profiles, or an existing Agent service.
The compatibility and initial transition procedure is in the linked guides.

## Reproduce the checks

From the extracted kit root:

```sh
python -B -m unittest discover -s tests -p 'test_tunnel_*.py' -v
python -B tools/smoke_tunnel_recovery.py
python -B tools/smoke_tunnel_server.py
python -B tools/smoke_tunnel_recovery.py --openssh-fixture tools/smoke_tunnel_server.py
```

The server fixture requires Linux and OpenSSH. Native Task Scheduler acceptance
uses two temporary fixture tasks only when its documented opt-in is set;
ordinary discovery only parses the scripts on Windows. A skipped platform
suite is not evidence of acceptance on that platform.

See [recorded acceptance and its limits](docs/TUNNEL_RECOVERY_ACCEPTANCE.md).
This kit contains source, not the separately built Portable executable or a
full legacy BLAZAR distribution. No live deployment follows from building it.

## Verify and rebuild

[SHA256SUMS](SHA256SUMS) covers every other archive entry, including
[BUILD-RECEIPT.json](BUILD-RECEIPT.json). The receipt records exact source and
generated README hashes, the payload digest, and Git revision/selected-path
dirty state when that metadata is available. Source hashes identify the actual
working-tree bytes; a recorded commit alone does not imply a clean checkout.

```sh
python -B tools/build_tunnel_recovery.py --out /outside/source/recovery-source.zip
```

The output must be outside the source tree and must not already exist. Entry
order, permissions, ZIP timestamps and generated text are fixed. Repeated
builds from the same bytes and revision metadata are deterministic on the same
Python/compression implementation. Main and Portable kits can have different
Git revision metadata; compare `payload_sha256` and per-file hashes for source
parity. Rebuilding an extracted kit without Git records unavailable revision
metadata, rather than copying an unverified commit claim from a prior receipt.
"""

_PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
_CREDENTIAL = re.compile(r"\b(?:ghp_|github_pat_|sk-proj-)[A-Za-z0-9_-]{20,}")
_PUBLIC_KEY = re.compile(r"\b(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp\d+)\s+[A-Za-z0-9+/]{80,}={0,3}")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_ADDRESS_HOST = re.compile(r"\b((?:\d{1,3}[-.]){3}\d{1,3})\.(?:sslip\.io|nip\.io)\b", re.I)
_WORKER_HOST = re.compile(r"\b[a-z0-9-]+\.[a-z0-9-]+\.workers\.dev\b", re.I)
_DEVICES = {"con", "prn", "aux", "nul", *("com" + str(i) for i in range(1, 10)), *("lpt" + str(i) for i in range(1, 10))}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def no_links(path: Path, *, allow_missing=False) -> None:
    for item in (path, *path.parents):
        try:
            info = item.lstat()
        except FileNotFoundError:
            if allow_missing:
                continue
            raise ValueError("missing source path") from None
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("link or reparse path forbidden")
        if item != path and not stat.S_ISDIR(info.st_mode):
            raise ValueError("path parent is not a directory")


def verify_archive_paths(files) -> None:
    seen = set()
    for name, data in files:
        if not isinstance(name, str):
            raise ValueError("unsafe recovery archive path")
        path = PurePosixPath(name)
        if (not isinstance(data, bytes) or not name or path.is_absolute() or ".." in path.parts
                or str(path) != name or "\\" in name or ":" in name
                or any(ord(c) < 32 for c in name)
                or any(part.endswith((".", " ")) or part.split(".", 1)[0].casefold() in _DEVICES for part in path.parts)):
            raise ValueError("unsafe recovery archive path")
        folded = name.casefold()
        if folded in seen:
            raise ValueError("duplicate recovery archive path")
        seen.add(folded)


def _read_source(path: Path) -> bytes:
    no_links(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > MAX_SOURCE_BYTES:
        raise ValueError("source must be a bounded single-link regular file")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(before, opened) or not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
            raise ValueError("source changed while opening")
        data = stream.read(MAX_SOURCE_BYTES + 1)
        after = os.fstat(stream.fileno())
    if len(data) > MAX_SOURCE_BYTES or opened.st_size != after.st_size or opened.st_mtime_ns != after.st_mtime_ns:
        raise ValueError("source changed or exceeded size limit")
    return data


def _scan(name: str, data: bytes) -> None:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError:
        raise ValueError("non-UTF-8 recovery source: " + name) from None
    if any(p.search(text) for p in (_PRIVATE_KEY, _CREDENTIAL, _PUBLIC_KEY)):
        raise ValueError("credential or key material in recovery source: " + name)
    candidates = _IPV4.findall(text) + [value.replace("-", ".") for value in _ADDRESS_HOST.findall(text)]
    for value in candidates:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if address.is_global:
            raise ValueError("public infrastructure address in recovery source: " + name)
    if _WORKER_HOST.search(text):
        raise ValueError("personal Worker endpoint in recovery source: " + name)


def source_files(root: Path = ROOT):
    root = Path(os.path.abspath(root))
    no_links(root)
    missing = sorted(name for name in REQUIRED_FILES if not os.path.lexists(root / name))
    if missing:
        raise ValueError("missing recovery files: " + ", ".join(missing))
    result = []
    for name in sorted(REQUIRED_FILES | OPTIONAL_FILES):
        path = root / name
        if name in OPTIONAL_FILES and not os.path.lexists(path):
            continue
        data = _read_source(path)
        _scan(name, data)
        result.append((name, data))
    verify_archive_paths(result)
    return result


def revision_info(root: Path, selected: list[str]) -> dict:
    """Read metadata only; never stage, modify Git config or include repo paths."""
    unavailable = {"commit": None, "selected_paths_dirty": None, "kind": "working_tree_snapshot"}
    def git(*args):
        result = subprocess.run(["git", "--no-optional-locks", "-C", str(root), *args], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=8, check=False)
        if result.returncode:
            raise ValueError("Git metadata unavailable")
        return result.stdout.decode("utf-8", "strict").strip()
    try:
        if Path(git("rev-parse", "--show-toplevel")).resolve() != root.resolve():
            return unavailable
        commit = git("rev-parse", "--verify", "HEAD")
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
            return unavailable
        dirty = bool(git("status", "--porcelain=v1", "--untracked-files=all", "--", *selected))
        return {"commit": commit, "selected_paths_dirty": dirty, "kind": "working_tree_snapshot"}
    except (OSError, ValueError, UnicodeError, subprocess.TimeoutExpired):
        return unavailable


def _manifest(files) -> bytes:
    return "".join(sha256(data) + "  " + name + "\n" for name, data in sorted(files)).encode("utf-8")


def build(destination: Path, root: Path = ROOT) -> dict:
    root = Path(os.path.abspath(root))
    destination = Path(os.path.abspath(destination))
    if os.path.lexists(destination):
        raise ValueError("archive already exists; choose a new destination")
    no_links(destination.parent, allow_missing=True)
    if destination.is_relative_to(root):
        raise ValueError("archive must be outside the source tree")
    files = source_files(root)
    verify_archive_paths(files)
    names = {name for name, _ in files}
    if REQUIRED_FILES - names or names - (REQUIRED_FILES | OPTIONAL_FILES):
        raise ValueError("recovery source closure mismatch")
    provenance = revision_info(root, sorted(names | OPTIONAL_FILES))
    if source_files(root) != files:
        raise ValueError("recovery source changed during snapshot")
    files.append(("README.md", README.encode("utf-8")))
    payload_digest = sha256(_manifest(files))
    receipt = {
        "schema_version": 1, "artifact": "blazar-tunnel-recovery-source", "kit_version": KIT_VERSION,
        "state": "source_candidate_not_installed", "source": provenance,
        "payload_sha256": payload_digest,
        "hash_coverage": "allowlisted source files and generated README; SHA256SUMS separately covers this receipt",
        "requires_existing_hmac_v1_windows_agent": True,
        "files": {name: {"bytes": len(data), "sha256": sha256(data)} for name, data in sorted(files)},
    }
    files.append(("BUILD-RECEIPT.json", canonical(receipt)))
    files.append(("SHA256SUMS", _manifest(files)))
    verify_archive_paths(files)
    destination.parent.mkdir(parents=True, exist_ok=True)
    no_links(destination.parent)
    created = None
    try:
        with destination.open("xb") as output:
            created = os.fstat(output.fileno())
            with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
                for name, data in sorted(files):
                    entry = zipfile.ZipInfo(ARCHIVE_PREFIX + name, date_time=ZIP_TIMESTAMP)
                    entry.create_system = 3
                    entry.external_attr = 0o100644 << 16
                    entry.compress_type = zipfile.ZIP_DEFLATED
                    archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
            output.flush(); os.fsync(output.fileno())
    except Exception:
        # Never unlink somebody else's replacement after a failed write.
        if created is not None:
            try:
                if os.path.samestat(created, destination.lstat()): destination.unlink()
            except OSError:
                pass
        raise
    return {"archive": str(destination), "files": len(files), "bytes": destination.stat().st_size,
            "sha256": sha256(destination.read_bytes()), "payload_sha256": payload_digest,
            "source": provenance, "status": "source_candidate_not_installed_not_published"}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(build(args.out), indent=2, sort_keys=True)); return 0
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        print(json.dumps({"ok": False, "error": str(error)}), file=sys.stderr); return 2


if __name__ == "__main__":
    raise SystemExit(main())
