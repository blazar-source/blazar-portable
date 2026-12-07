"""Local owner-only maintenance for the bundled browser runtime.

Never traverse the user's browser workspace, capture files or upload grants.
Only replace the isolated worker directory. Unknown/damaged retired files
remain quarantined, while verified stock files can be removed exactly.
"""
from __future__ import annotations

import ctypes
import hashlib
import secrets
from contextlib import contextmanager
import json
import os
from pathlib import Path
import stat
import shutil

from installers.safe_files import (InstallError, _windows_api, _assert_private_handle,
    no_links, private_new_file, private_staging, read_regular, atomic_json)
from . import browser_deps as deps


class WorkerLease:
    """Non-inheritable exclusive Windows file handle, released by process exit."""
    def __init__(self, root: Path):
        if os.name != "nt":
            raise ValueError("Browser maintenance is Windows only")
        path = root / "worker-owner.lock"
        no_links(path)
        if not path.exists():
            try:
                private_new_file(path, b"BLAZAR portable worker lease v1\n")
            except InstallError as exc:
                if exc.code != "FILE_EXISTS":
                    raise
        no_links(path)
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Invalid Browser lease file")
        _, kernel = _windows_api()
        handle = kernel.CreateFileW(str(path), 0x80000000, 0, None, 3, 0x00200080, None)
        if handle in (None, ctypes.c_void_p(-1).value):
            raise ValueError("Browser is in use; close all Portable MCP clients and retry")
        self.kernel, self.handle = kernel, handle
        try:
            _assert_private_handle(handle)
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.handle is not None:
            self.kernel.CloseHandle(self.handle)
            self.handle = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


@contextmanager
def profile_maintenance_lease(root):
    marker=root/"browser-workspaces/default/profile-use.lock"
    token=("maintenance:"+secrets.token_hex(16)).encode("ascii")
    try:private_new_file(marker,token)
    except InstallError as exc:
        raise ValueError("Profile reserved; close native browser before maintenance") from exc
    try:yield
    finally:
        if read_regular(marker,private=True)==token:marker.unlink()

def owner_root(config, *, allow_upgrade=False):
    from .browser import state_root, VERSION
    root = state_root(config)
    no_links(root)
    # A receipt from a foreign installation or unprotected directory is not
    # sufficient. Require exact private metadata and the original profile policy.
    receipt = json.loads(read_regular(root / "portable-browser.json", private=True).decode("utf-8"))
    expected = {"version": 2, "worker_version": VERSION, "config_name": config.name,
                "dependency_mode": "bundled", "node_version": deps.NODE_VERSION,
                "playwright_version": deps.PLAYWRIGHT_VERSION}
    previous={**expected,"worker_version":"0.4.2"}
    if receipt != expected and not (allow_upgrade and receipt==previous):
        raise ValueError("Unsupported Browser receipt; legacy migration is not automatic")
    policy = root / "browser-workspaces/default/profile.json"
    expected_policy = {"version": 2, "enabled": True, "name": "default",
                       "scope": "public_https", "hosts": None}
    if json.loads(read_regular(policy, private=True).decode("utf-8")) != expected_policy:
        raise ValueError("Browser profile policy changed; refusing maintenance")
    data = root / "browser-workspaces/default/chrome-data"
    no_links(data)
    if not data.is_dir():
        raise ValueError("Dedicated Browser profile missing; refusing maintenance")
    return root


def check_worker_path(worker):
    no_links(worker)
    if worker.exists() and not worker.is_dir():
        raise ValueError("Unexpected Browser worker path")


def stock_files():
    from .browser import SOURCE, WORKER_FILES
    for name in WORKER_FILES:
        yield name, read_regular(SOURCE / name)
    yield "node.exe", deps.verified_node(deps.PAYLOAD / "node.exe")
    yield "node-LICENSE.txt", read_regular(deps.PAYLOAD / "node-LICENSE.txt", limit=2_000_000)
    for name, content in deps.archive_files(deps.verified_archive(deps.PAYLOAD / "playwright-core.tgz")):
        yield "node_modules/playwright-core/" + name, content


def prune_stock(retired):
    """Delete only byte-identical shipped files; never recursively delete old trees."""
    parents = set()
    removed = 0
    for relative, content in stock_files():
        path = retired.joinpath(*relative.split("/"))
        if not path.exists():
            continue
        try:
            no_links(path)
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != len(content):
                continue
            if read_regular(path, limit=max(len(content),1), private=True) != content:
                continue
            path.unlink()
            removed += 1
            parents.update(parent for parent in path.parents if parent != retired and retired in parent.parents)
        except (OSError, InstallError):
            # Preserve damaged, inaccessible, linked, or user-added files.
            continue
    for parent in sorted(parents,key=lambda x:len(x.parts),reverse=True):
        try:
            no_links(parent)
            parent.rmdir()
        except (OSError, InstallError):
            pass
    try:
        retired.rmdir()
        retired.parent.rmdir()
        remaining = None
    except OSError:
        remaining = str(retired.parent)
    return {"stock_files_removed": removed, "retained": remaining}


def repair(config):
    from .browser import SOURCE, WORKER_FILES, check_runtime
    root = owner_root(config,allow_upgrade=True)
    deps.check_payload()
    worker = root / "browser-worker"
    with WorkerLease(root), profile_maintenance_lease(root):
        from .browser import VERSION
        receipt_path=root/"portable-browser.json"
        old_raw=read_regular(receipt_path,private=True)
        old_receipt=json.loads(old_raw)
        upgraded=False
        check_worker_path(worker)
        stage = private_staging(root, ".worker-new-")
        retired = None
        published = False
        try:
            for name in WORKER_FILES:
                private_new_file(stage / name, read_regular(SOURCE / name))
            deps.install_payload(stage)
            if worker.exists():
                quarantine = private_staging(root, ".worker-retired-")
                retired = quarantine / "worker"
                worker.rename(retired)
            try:
                stage.rename(worker)
                published = True
                if old_receipt["worker_version"]!=VERSION:
                    atomic_json(receipt_path,{**old_receipt,"worker_version":VERSION},hashlib.sha256(old_raw).hexdigest())
                    upgraded=True
                check_runtime(config)
            except BaseException:
                if upgraded:
                    current=read_regular(receipt_path,private=True)
                    atomic_json(receipt_path,old_receipt,hashlib.sha256(current).hexdigest())
                if published:
                    worker.rename(stage)
                if retired is not None and retired.exists() and not worker.exists():
                    retired.rename(worker)
                    retired.parent.rmdir()
                raise
        finally:
            if stage.exists():
                # Only the freshly created private stage, never an old worker.
                shutil.rmtree(stage)
        retained = prune_stock(retired) if retired is not None else {"stock_files_removed":0,"retained":None}
        return {"ok": True, "action": "repair", "profile_preserved": True, **retained}


def remove(config):
    from .settings import read
    root = owner_root(config,allow_upgrade=True)
    deps.check_payload()
    worker = root / "browser-worker"
    with WorkerLease(root), profile_maintenance_lease(root):
        if "browser" in read(config)["enabled_modules"]:
            raise ValueError("Disable Browser before removing its installed components")
        check_worker_path(worker)
        if not worker.exists():
            return {"ok":True,"action":"remove","already_removed":True,"profile_preserved":True,
                    "stock_files_removed":0,"retained":None}
        quarantine = private_staging(root, ".worker-retired-")
        retired = quarantine / "worker"
        worker.rename(retired)
        # Commit point: the worker is no longer executable from its registered path.
        return {"ok":True,"action":"remove","profile_preserved":True,**prune_stock(retired)}
