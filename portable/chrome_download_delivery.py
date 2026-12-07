"""Resumable delivery of an attributed, completed browser download.

The Native Host owns one independent local disk worker. A queued receipt
survives MCP disconnects and is recovered when the owner-enabled host
reconnects. Never reissue the browser download or delete its source.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import threading
import time

from agents.windows.workspace_paths import WorkspacePaths
from installers.safe_files import InstallError, no_links
from .resumable_transfer import _fingerprint, _journal, _load, _authorized, resume_copy
from .external_lock import external_lock
from .terminal_jobs import get_json, put
from .chrome_file_access import transfer_paths


def permission_key(config):
    return hashlib.sha256(json.dumps(_authorized(config), sort_keys=True,
                                     ensure_ascii=True).encode()).hexdigest()


def source_paths(source, ident, name):
    from .chrome_transfer import ID
    source = Path(source)
    if (not ID.fullmatch(ident) or not source.is_absolute() or
            source.name != name or source.parent.name != ident or
            source.parent.parent.name != "BLAZAR-Transfers"):
        raise ValueError("Download source does not match attributed receipt")
    return WorkspacePaths([source.parent])


def prepare_delivery(config, folder, ident, download, result):
    if (result.get("ok") is not True or result.get("state") != "complete"
            or type(result.get("size")) is not int or result["size"] < 0):
        raise ValueError("Expected complete attributed browser download")
    source = Path(result["filename"])
    paths = source_paths(source, ident, download["name"])
    sp, sr = paths._candidate(source)
    permissions = _authorized(config)
    dest = transfer_paths(config, permissions, download["destination"])
    dp, dr = dest._candidate(download["destination"])
    if sp == dp:
        raise ValueError("Source and destination must differ")
    with paths._directory(sp.parent, sr) as parent:
        with paths._file(parent, sp.name, read=True, directory=False) as (stream, info):
            identity = _fingerprint(stream, info)
            if identity["size"] != result["size"]:
                raise ValueError("Completed download size changed")
    with dest._directory(dp.parent, dr) as parent:
        try:
            with dest._file(parent, dp.name, directory=False):
                pass
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError("Destination exists")
    rec = {"version": 1, "id": ident, "source": str(sp),
           "destination": str(dp), "name": download["name"],
           "source_info": identity, "permission_key": permission_key(config)}
    put(folder / "delivery.json", rec)
    return {"ok": True, "transfer_id": ident, "state": "save_queued",
            "bytes": 0, "total_bytes": identity["size"]}


def load_delivery(config, folder, ident):
    rec = get_json(folder / "delivery.json")
    download = get_json(folder / "download.json")
    if (rec.get("version") != 1 or rec.get("id") != ident or
            rec.get("destination") != download.get("destination") or
            rec.get("name") != download.get("name")):
        raise ValueError("Delivery receipt binding differs")
    if permission_key(config) != rec["permission_key"]:
        raise ValueError("Original owner file permission changed")
    paths = source_paths(rec["source"], ident, rec["name"])
    transfer_paths(config, _authorized(config), rec["destination"])._candidate(rec["destination"])
    return rec, paths


def delivery_status(config, folder, ident):
    rec, _ = load_delivery(config, folder, ident)
    total = rec["source_info"]["size"]
    offset = 0
    try:
        journal = _journal(config, rec["source"], rec["destination"], create=False)
        checkpoint = _load(journal)
        if checkpoint["source_info"] == rec["source_info"]:
            offset = checkpoint["offset"]
    except (OSError, ValueError, InstallError):
        pass
    return {"ok": True, "transfer_id": ident, "state": "saving",
            "bytes": offset, "total_bytes": total,
            "historical_checkpoint": True}


def deliver(config, folder, ident, stop):
    """Run one local copy, independently of any MCP caller."""
    try:
        with external_lock(folder / "delivery.lock"):
            if (folder / "result.json").exists() or stop.is_set():
                return
            try:
                rec, paths = load_delivery(config, folder, ident)
                result = resume_copy(config, rec["source"], rec["destination"],
                                     cancelled=stop.is_set,
                                     _source_paths=paths,
                                     _expected_source_info=rec["source_info"])
                if result["state"] == "copied":
                    put(folder / "result.json", {
                        "ok": True, "state": "saved", "path": result["path"],
                        "bytes": result["bytes"], "sha256": result["sha256"],
                        "resumed_bytes": result["resumed_bytes"]})
            except InterruptedError:
                # A normal host disconnect pauses the local copy. Resume
                # only this durable receipt after a new authorized connection.
                return
            except (OSError, ValueError, RuntimeError, InstallError) as exc:
                if not stop.is_set():
                    # Preserve source and partial receipt for inspection. Do
                    # not spin on a damaged/changed destination.
                    put(folder / "result.json", {
                        "ok": False, "state": "save_failed",
                        "error": "Local delivery could not complete; original download preserved",
                        "error_type": type(exc).__name__, "retry_safe": False})
    except (OSError, ValueError, InstallError):
        # Busy or inaccessible lock: no second writer and no terminal claim.
        return


class DeliveryRunner:
    """Independent local monitor and disk worker in the native host.

    Browser checks use the existing read-only download_check route. The
    worker never issues another download_start or acts on an uncertain
    legacy save claim. Disk I/O and journal enumeration stay off the native
    message loop. Disconnect checkpoints the current copy; the next enabled
    host automatically finds the same receipt.
    """
    def __init__(self, root):
        self.root = root
        self.stop = threading.Event()
        self.thread = None

    def tick(self, config):
        if self.stop.is_set() or (self.thread and self.thread.is_alive()):
            return
        self.thread = threading.Thread(target=self._run, args=(config,),
            name="blazar-download-delivery", daemon=True)
        self.thread.start()

    def _run(self, config):
        from .chrome_native import permitted
        from .chrome_transfer import ID, status
        while not self.stop.is_set():
            try:
                permitted(self.root, config)
                base = self.root / "transfers"
                if base.exists():
                    no_links(base)
                    for folder in base.iterdir():
                        if self.stop.is_set():
                            break
                        ident = folder.name.removeprefix("req-")
                        if not folder.name.startswith("req-") or not ID.fullmatch(ident):
                            continue
                        try:
                            no_links(folder)
                            if (not folder.is_dir() or (folder / "result.json").exists()
                                    or not (folder / "download.json").is_file()):
                                continue
                            if (not (folder / "delivery.json").exists()
                                    and (folder / "started.json").is_file()
                                    and not (folder / "save-claimed.json").exists()):
                                # Only an attributed browser status check, not
                                # another submission. It can queue delivery.
                                status(self.root, config, ident, _background=True)
                            if ((folder / "delivery.json").is_file()
                                    and not (folder / "result.json").exists()):
                                deliver(config, folder, ident, self.stop)
                        except (OSError, ValueError, RuntimeError, InstallError):
                            continue
            except (OSError, ValueError, RuntimeError, InstallError):
                pass
            self.stop.wait(2.0)

    def close(self):
        self.stop.set()
        if self.thread is not None:
            self.thread.join(timeout=3)
