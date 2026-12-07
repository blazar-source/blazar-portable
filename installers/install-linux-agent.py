#!/usr/bin/env python3
"""Fresh user-space Linux Agent installation. No services, SSH or in-place update."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import stat
import sys

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agents.linux import VERSION
from agents.linux.paths import validate_roots
from agents.linux.storage import canonical, open_directory, StateDirectory
from installers.install import verify_manifest
from installers.safe_files import InstallError, no_links


SOURCE = Path(__file__).resolve().parents[1]
LINUX_FILES = {f"agents/linux/{name}" for name in (
    "__init__.py", "agent.py", "storage.py", "paths.py", "jobs.py", "job_worker.py", "git_ops.py",
    "sessions.py", "_pty_child.py", "README.md", "admin_relay.py")}
REQUIRED = LINUX_FILES | {"bridge/server/agent_channel.py", "agents/windows/workspace_paths.py"}
INSTALLED_ROOT_ENTRIES = {"agents", "bridge", "runtime", "installation.json", "SHA256SUMS", "launch.sh"}


def _json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n").encode()


def _manifest_bytes(selected):
    return "".join(f"{digest}  {path}\n" for path, digest in sorted(selected.items())).encode()


def _launch_bytes(target):
    return ("#!/usr/bin/env bash\nset -euo pipefail\nexec " + shlex.quote(sys.executable) + " -I -B " + shlex.quote(str(target / "agents/linux/agent.py")) + " --base " + shlex.quote(str(target / "runtime")) + "\n").encode()


def _read(path, limit, *, private=False):
    path = canonical(path)
    parent = open_directory(path.parent)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, "rb") as stream:
        value = os.fstat(stream.fileno())
        if not stat.S_ISREG(value.st_mode) or value.st_nlink != 1:
            raise ValueError("input must be a regular single-link file")
        if private and (value.st_uid != os.getuid() or value.st_mode & 0o077):
            raise ValueError("pairing import must be private and owned by the installer user")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input file too large")
    return data


def _config(raw):
    value = json.loads(raw)
    if not isinstance(value, dict) or set(value) != {"allowed_roots", "port"} or type(value["port"]) is not int or not 1024 <= value["port"] <= 65535:
        raise ValueError("Linux config needs only allowed_roots and port (1024–65535)")
    return value


def _token(path):
    # Pairing file is read locally, never passed as argv content or printed.
    token = _read(path, 1024, private=True).decode("ascii").strip()
    from bridge.server.agent_channel import AgentChannel
    AgentChannel(token)  # Validate the same format used by runtime.
    return token


def preflight(config, target, *, source=SOURCE, pairing=None):
    if not sys.platform.startswith("linux") or os.getuid() == 0:
        raise ValueError("ordinary Linux user required; root installation is not supported")
    config, target, source = canonical(config), canonical(target), canonical(source)
    no_links(target)
    if os.path.lexists(target):
        raise ValueError("target already exists; existing installations are never overwritten")
    if target == Path(target.anchor) or source == target or source in target.parents or target in source.parents:
        raise ValueError("target must be separate from source")
    fd = open_directory(target.parent)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("target parent must be owned by you and not writable by group/others")
        parent_identity = (info.st_dev, info.st_ino)
    finally:
        os.close(fd)
    raw_config = _read(config, 16384)
    value = _config(raw_config)
    value["allowed_roots"] = validate_roots(value["allowed_roots"], target)
    checked, manifest_sha256 = verify_manifest(source)
    entries = dict(checked)
    if not REQUIRED <= entries.keys():
        raise ValueError("release manifest is missing Linux Agent dependencies")
    selected = {path: entries[path] for path in sorted(REQUIRED)}
    if pairing is not None:
        _token(canonical(pairing))
    return {"ok": True, "phase": "preflight", "component": "linux-agent", "version": VERSION,
            "source": str(source), "config_file": str(config), "config_sha256": hashlib.sha256(raw_config).hexdigest(),
            "manifest_sha256": manifest_sha256,
            "selected_manifest_sha256": hashlib.sha256(_manifest_bytes(selected)).hexdigest(),
            "runtime_config_sha256": hashlib.sha256(_json_bytes(value)).hexdigest(),
            "launch_sha256": hashlib.sha256(_launch_bytes(target)).hexdigest(),
            "target": str(target), "parent_identity": list(parent_identity), "selected": selected,
            "config": value, "pairing_file": str(pairing) if pairing is not None else None,
            "service_changed": False, "remote_connection_verified": False}


def apply(plan):
    current = preflight(plan["config_file"], plan["target"], source=plan["source"], pairing=plan["pairing_file"])
    if current != plan:
        raise ValueError("preflight changed; review a new plan")
    source, target = Path(plan["source"]), Path(plan["target"])
    parent_fd = open_directory(target.parent)
    stage = None
    identity = None
    try:
        meta = os.fstat(parent_fd)
        if [meta.st_dev, meta.st_ino] != plan["parent_identity"]:
            raise ValueError("target parent changed")
        stage = target.parent / (".blazar-linux-install-" + secrets.token_hex(16))
        os.mkdir(stage.name, mode=0o700, dir_fd=parent_fd)
        info = os.stat(stage.name, dir_fd=parent_fd, follow_symlinks=False)
        identity = (info.st_dev, info.st_ino)
        with StateDirectory(stage, expected=identity) as staging:
            for relative, expected in plan["selected"].items():
                data = _read(source / relative, 2_000_000)
                if hashlib.sha256(data).hexdigest() != expected:
                    raise ValueError("release changed during staging")
                opened, directory = [], staging
                try:
                    for part in Path(relative).parts[:-1]:
                        directory = directory.child(part, create=True)
                        opened.append(directory)
                    directory.write(Path(relative).name, data, exclusive=True)
                finally:
                    for directory in reversed(opened):
                        directory.close()
            with staging.child("runtime", create=True, exclusive=True) as private:
                private.write_json("agent_config.json", plan["config"], exclusive=True)
                token = _token(Path(plan["pairing_file"])) if plan["pairing_file"] is not None else secrets.token_urlsafe(48)
                private.write("token.txt", (token + "\n").encode("ascii"), exclusive=True)
            staging.write("launch.sh", _launch_bytes(target), exclusive=True)
            launch_fd = os.open("launch.sh", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=staging.fd)
            try:
                os.fchmod(launch_fd, 0o700)
            finally:
                os.close(launch_fd)
            metadata = {"schema_version": 1, "component": "linux-agent", "version": VERSION,
                        "source_manifest_sha256": plan["manifest_sha256"], "target": str(target), "service_installed": False,
                        "selected_manifest_sha256": plan["selected_manifest_sha256"], "config_source_sha256": plan["config_sha256"],
                        "runtime_files": {"runtime/agent_config.json": plan["runtime_config_sha256"]},
                        "launch_sha256": plan["launch_sha256"]}
            staging.write_json("installation.json", metadata, exclusive=True)
            staging.write("SHA256SUMS", _manifest_bytes(plan["selected"]), exclusive=True)
            staging.assert_current()
        # Atomic no-clobber publication, including an intervening empty directory.
        libc = ctypes.CDLL(None, use_errno=True)
        rename = getattr(libc, "renameat2", None)
        if rename is None:
            raise ValueError("atomic installation requires renameat2")
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        check_fd = open_directory(target.parent)
        try:
            check = os.fstat(check_fd)
            if [check.st_dev, check.st_ino] != plan["parent_identity"]:
                raise ValueError("target parent changed before publication")
        finally:
            os.close(check_fd)
        if rename(parent_fd, os.fsencode(stage.name), parent_fd, os.fsencode(target.name), 1):
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        stage = None
        os.fsync(parent_fd)
    finally:
        if stage is not None:
            try:
                info = os.stat(stage.name, dir_fd=parent_fd, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == identity and info.st_uid == os.getuid():
                    shutil.rmtree(stage.name, dir_fd=parent_fd)
            except OSError:
                pass
        os.close(parent_fd)
    return {"ok": True, "phase": "installed", "component": "linux-agent", "version": VERSION,
            "target": str(target), "launch": str(target / "launch.sh"), "pairing_file": str(target / "runtime/token.txt"),
            "service_changed": False, "remote_connection_verified": False,
            "next": "start launch.sh in an ordinary user terminal; transfer pairing via a trusted channel and verify signed health"}


def inspect(target):
    """Read-only local installation evidence; never read token bytes or connect."""
    target = canonical(target)
    with StateDirectory(target) as installed:
        # The launcher adds this root to sys.path. An unmanifested bridge.py or
        # agents.py here can shadow the verified namespace-package closure.
        if set(installed.names()) != INSTALLED_ROOT_ENTRIES:
            raise ValueError("installed root contains unexpected or missing entries")
        metadata = installed.json("installation.json")
        if (metadata.get("schema_version") != 1 or metadata.get("component") != "linux-agent"
                or metadata.get("target") != str(target) or metadata.get("service_installed") is not False):
            raise ValueError("invalid Linux Agent installation metadata")
        entries, manifest_sha256 = verify_manifest(target)
        if set(dict(entries)) != REQUIRED or manifest_sha256 != metadata.get("selected_manifest_sha256"):
            raise ValueError("installed manifest does not match exact Linux Agent closure")
        def exact_tree(directory, prefix):
            expected = {name[len(prefix):].split("/", 1)[0] for name in REQUIRED if name.startswith(prefix)}
            if set(directory.names()) != expected:
                raise ValueError("installed source tree contains unexpected or missing files")
            for name in expected:
                child_prefix = prefix + name + "/"
                if any(item.startswith(child_prefix) for item in REQUIRED):
                    with directory.child(name) as child:
                        exact_tree(child, child_prefix)
        for name in ("agents", "bridge"):
            with installed.child(name) as directory:
                exact_tree(directory, name + "/")
        for relative, expected in entries:
            if hashlib.sha256(_read(target / relative, 2_000_000, private=True)).hexdigest() != expected:
                raise ValueError("installed source changed during inspection")
        launcher_sha256 = hashlib.sha256(installed.read("launch.sh", 16384)).hexdigest()
        if launcher_sha256 != metadata.get("launch_sha256"):
            raise ValueError("installed launcher changed")
        with installed.child("runtime") as runtime:
            raw_config = runtime.read("agent_config.json", 16384)
            value = _config(raw_config)
            value["allowed_roots"] = validate_roots(value["allowed_roots"], target)
            config_sha256 = hashlib.sha256(raw_config).hexdigest()
            if config_sha256 != metadata.get("runtime_files", {}).get("runtime/agent_config.json"):
                raise ValueError("installed runtime config changed")
            token_fd = os.open("token.txt", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=runtime.fd)
            try:
                info = os.fstat(token_fd)  # Metadata only; no secret byte is read.
                token_private = (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
                                 and not info.st_mode & 0o077 and 32 <= info.st_size <= 1024)
            finally:
                os.close(token_fd)
            if not token_private:
                raise ValueError("installed pairing file is not private and regular")
    return {"ok": True, "component": "linux-agent", "version": metadata.get("version"), "target": str(target),
            "source_manifest_sha256": metadata.get("source_manifest_sha256"), "selected_manifest_sha256": manifest_sha256,
            "verified_files": len(entries), "runtime_config": value, "runtime_config_sha256": config_sha256,
            "launch_sha256": launcher_sha256, "pairing_file_present_private": token_private,
            "dependency_state": "stdlib_only", "dependency_import_verified": False,
            "service_changed": False, "live_verified": False, "remote_connection_verified": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--pairing-file", type=Path)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    try:
        plan = preflight(args.config, args.target, pairing=args.pairing_file)
        result = apply(plan) if args.apply else {k: v for k, v in plan.items() if k not in {"selected", "source"}}
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (OSError, ValueError, InstallError) as error:
        print(json.dumps({"ok": False, "error": type(error).__name__, "message": str(error) if isinstance(error, ValueError) else "installation refused; existing services were not changed"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
