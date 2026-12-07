"""Metadata-only preparation and verification of ordinary Chrome batch pickers.

A prepared folder is a live tree, not an immutable snapshot. The assistant
uses the actual browser chooser once after preparation. No file content or
absolute local paths cross Native Messaging. A matching browser FileList
does not prove cloud completion. Directory changes are checked again after
selection; they cannot retract bytes already disclosed by a website.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import time

from agents.windows.workspace_paths import _absolute, _identity, _plain
from installers.safe_files import InstallError, no_links
from .chrome_file_access import transfer_paths, mode
from .external_lock import external_lock
from .resumable_transfer import _authorized, _fingerprint, _save
from .terminal_jobs import get_json, put

BATCH_REF = re.compile(r"batch:([0-9a-f]{32})\Z")


def canonical(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def digest_rows(rows):
    h = hashlib.sha256()
    for row in sorted(rows):
        h.update(row.encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()


def permission_key(permissions):
    return hashlib.sha256(json.dumps(permissions, ensure_ascii=True,
                                     sort_keys=True).encode()).hexdigest()


def selection(config, value, *, permissions=None):
    """Recognize an absolute directory or an explicit JSON array of files.

    Existing single absolute file paths return None and retain the old route.
    The public MCP argument remains a string for adapter compatibility.
    """
    if not isinstance(value, str):
        raise ValueError("Expected local path")
    permissions = _authorized(config) if permissions is None else permissions
    if value.startswith("["):
        values = json.loads(value)
        if not isinstance(values, list) or not values or any(not isinstance(x, str) for x in values):
            raise ValueError("Expected a nonempty explicit file list")
        paths = []
        seen = set()
        for v in values:
            path = _absolute(v)
            access = transfer_paths(config, permissions, path)
            access.check(path)
            if not stat.S_ISREG(_plain(path.lstat()).st_mode):
                raise ValueError("Multiple selection must contain files, not folders")
            key = os.path.normcase(str(path))
            if key in seen:
                raise ValueError("Duplicate selected path")
            seen.add(key)
            paths.append(str(path))
        return {"mode": "multiple", "paths": paths}
    path = _absolute(value)
    access = transfer_paths(config, permissions, path)
    access.check(path)
    if stat.S_ISDIR(_plain(path.lstat()).st_mode):
        return {"mode": "folder", "paths": [str(path)]}
    return None


def scan(config, spec, *, expected_permission, cancelled=None, progress=None):
    """Read metadata of the exact approved selection, no byte-size/count cap."""
    from .chrome_transfer import file_suffix
    permissions = _authorized(config)
    if permission_key(permissions) != expected_permission:
        raise ValueError("Owner file access changed")
    if spec["mode"] not in {"folder", "multiple"}:
        raise ValueError("Invalid selection mode")
    raw_paths = spec["paths"]
    if not raw_paths or (spec["mode"] == "folder" and len(raw_paths) != 1):
        raise ValueError("Invalid selection paths")
    web_rows, identity_rows = [], []
    total = 0
    last = time.monotonic()

    def check(force=False):
        nonlocal last
        if cancelled is not None and cancelled():
            raise InterruptedError("Batch preparation paused")
        now = time.monotonic()
        if force or now - last >= .5:
            if permission_key(_authorized(config)) != expected_permission:
                raise ValueError("Owner file access changed")
            if progress:
                progress(len(web_rows), total)
            last = now

    def add_file(access, parent, child, relative):
        nonlocal total
        check()
        if mode(permissions) == "workspaces":
            file_suffix(child)
        with access._file(parent, child.name, read=True, directory=False) as (stream, info):
            identity = _fingerprint(stream, info)
            size = identity["size"]
            web_rows.append(canonical([relative, size, identity["mtime_ns"] // 1_000_000]))
            identity_rows.append(canonical([str(child), identity]))
            total += size

    if spec["mode"] == "multiple":
        for v in raw_paths:
            access = transfer_paths(config, permissions, v)
            path, root = access._candidate(v)
            with access._directory(path.parent, root) as parent:
                add_file(access, parent, path, path.name)
    else:
        access = transfer_paths(config, permissions, raw_paths[0])
        base, root = access._candidate(raw_paths[0])
        pending = [base]
        while pending:
            check()
            path = pending.pop()
            access._candidate(path)
            with access._directory(path, root) as parent:
                identity_rows.append(canonical([str(path), list(_identity(parent.info)), "directory"]))
                with os.scandir(path) as entries:
                    for entry in entries:
                        child = path / entry.name
                        access._candidate(child)
                        info = _plain(child.lstat())
                        if stat.S_ISDIR(info.st_mode):
                            pending.append(child)
                        else:
                            rel = base.name + "/" + child.relative_to(base).as_posix()
                            add_file(access, parent, child, rel)
    check(True)
    if not web_rows:
        raise ValueError("Browser file-list selection cannot represent an empty folder")
    return {"mode": spec["mode"], "count": len(web_rows), "size": total,
            "metadata_sha256": digest_rows(web_rows),
            "identity_sha256": digest_rows(identity_rows)}


def queue(root, config, args, spec):
    from .chrome_native import permitted
    from .chrome_transfer import new_folder
    if not args["selector"].startswith("ref:"):
        raise ValueError("Take a fresh snapshot of the file input")
    permitted(root, config)
    ident = secrets.token_hex(16)
    new_folder(root, ident, {
        "kind": "batch_picker", "version": 1, "id": ident,
        "tab_id": args["tab_id"], "expected_origin": args["expected_origin"],
        "selection": spec, "permission_key": permission_key(_authorized(config)),
    }, "batch-picker.json")
    return {"ok": True, "transfer_id": ident, "state": "preparing_batch",
            "selection_mode": spec["mode"], "provider_completion": "not_checked"}


def _record(config, folder, ident):
    record = get_json(folder / "batch-picker.json")
    if record.get("id") != ident or record.get("version") != 1:
        raise ValueError("Invalid batch receipt")
    if permission_key(_authorized(config)) != record["permission_key"]:
        raise ValueError("Original owner file access changed")
    return record


def _terminal(folder, state, *, ok=False, **fields):
    result = {"ok": ok, "state": state, "retry_safe": False,
              "provider_completion": "not_checked", **fields}
    put(folder / "result.json", result)
    return result


def arm(root, config, args, ident):
    """Explicit second step using a fresh snapshot after asynchronous scan."""
    from .chrome_native import permitted, connection, call
    from .chrome_transfer import folder_for
    from .browser_maintenance import WorkerLease
    from .chrome_picker import unknown, PICKER_TTL_SECONDS

    permitted(root, config)
    folder = folder_for(root, ident)
    with WorkerLease(folder):
        record = _record(config, folder, ident)
        if ((folder / "arm-intent.json").exists() or (folder / "result.json").exists()):
            return unknown(ident)
        if (args["tab_id"] != record["tab_id"] or
                args["expected_origin"] != record["expected_origin"] or
                not args["selector"].startswith("ref:")):
            raise ValueError("Prepared batch must use the same tab/origin and fresh input ref")
        if not (folder / "batch-summary.json").exists():
            return {"ok": True, "transfer_id": ident, "state": "preparing_batch"}
        summary = get_json(folder / "batch-summary.json")
        conn = connection(root)
        public = {**args, "transfer_id": ident, "batch": {
            k: summary[k] for k in ("mode", "count", "size", "metadata_sha256")},
            "expires_ms": int((time.time() + PICKER_TTL_SECONDS) * 1000)}
        put(folder / "arm-intent.json", {"connection": conn, "args": public})
        result = call(root, config, "picker_arm", **public)
        if connection(root) != conn:
            return unknown(ident)
        if result.get("ok") and result.get("state") == "awaiting_picker":
            put(folder / "started.json", {"state": "awaiting_picker"})
            return {"ok": True, "transfer_id": ident, "state": "awaiting_picker",
                    "transport": "native_file_picker", "files": summary["count"],
                    "size": summary["size"], "selection_mode": summary["mode"],
                    "selection_only": True, "provider_completion": "not_checked",
                    "next": "Use the same tab's normal chooser to select the exact prepared files or folder, then inspect transfer status and actual provider result."}
        if result.get("execution_state") == "not_submitted":
            denied = _terminal(folder, "not_submitted",
                               error="Native batch picker could not be armed")
            return {"transfer_id": ident, **denied}
        return unknown(ident)


def status(root, config, folder, ident):
    from .chrome_native import permitted, connection, call
    from .chrome_picker import unknown
    try:
        permitted(root, config)
        record = _record(config, folder, ident)
        if (folder / "result.json").exists():
            return {"transfer_id": ident, **get_json(folder / "result.json")}
        if (folder / "observed.json").exists():
            return {"ok": True, "transfer_id": ident, "state": "verifying_batch",
                    "provider_completion": "not_checked"}
        if not (folder / "batch-summary.json").exists():
            progress = {}
            if (folder / "batch-progress.json").exists():
                progress = get_json(folder / "batch-progress.json")
            return {"ok": True, "transfer_id": ident, "state": "preparing_batch", **progress}
        summary = get_json(folder / "batch-summary.json")
        if not (folder / "arm-intent.json").exists():
            return {"ok": True, "transfer_id": ident, "state": "batch_ready",
                    "files": summary["count"], "size": summary["size"],
                    "selection_mode": summary["mode"], "next_path": "batch:" + ident,
                    "provider_completion": "not_checked"}
        intent = get_json(folder / "arm-intent.json")
        if connection(root) != intent["connection"]:
            return unknown(ident)
        result = call(root, config, "picker_status", tab_id=record["tab_id"],
                      expected_origin=record["expected_origin"], transfer_id=ident)
        if connection(root) != intent["connection"] or result.get("ok") is not True:
            return unknown(ident)
        state = result.get("state")
        if state in {"awaiting_picker", "verifying_selection"}:
            return {"ok": True, "transfer_id": ident, "state": state,
                    "provider_completion": "not_checked"}
        if state == "picker_cancelled_or_unchanged":
            return {"transfer_id": ident, **_terminal(folder, state, ok=True)}
        if state == "selection_observed":
            # Never enumerate a large folder synchronously inside an MCP call.
            put(folder / "observed.json", {"time": time.time()})
            return {"ok": True, "transfer_id": ident, "state": "verifying_batch",
                    "provider_completion": "not_checked"}
        return unknown(ident)
    except (OSError, ValueError, RuntimeError, InstallError, KeyError, TypeError):
        return unknown(ident)


def process(config, folder, ident, stop):
    """Local scan and post-selection revalidation, independent of chat."""
    try:
        with external_lock(folder / "batch-scan.lock"):
            if stop.is_set() or (folder / "result.json").exists():
                return
            prepared = (folder / "batch-summary.json").exists()
            if prepared and not (folder / "observed.json").exists():
                return
            try:
                record = _record(config, folder, ident)
            except (OSError, ValueError, InstallError, KeyError, TypeError):
                _terminal(folder, "outcome_unknown" if prepared else "not_submitted",
                          error="Owner file access or preparation receipt changed")
                return
            def progress(count, total):
                if not prepared:
                    _save(folder / "batch-progress.json", {"files_scanned": count, "bytes_scanned": total})
            try:
                result = scan(config, record["selection"],
                              expected_permission=record["permission_key"],
                              cancelled=stop.is_set, progress=progress)
                if stop.is_set():
                    return
                if not prepared:
                    put(folder / "batch-summary.json", result)
                    return
                if result != get_json(folder / "batch-summary.json"):
                    _terminal(folder, "outcome_unknown", error="Source selection changed")
                else:
                    _terminal(folder, "selection_observed", ok=True,
                              files=result["count"], bytes=result["size"],
                              source_unchanged=True, path_verified=False,
                              selection_only=True)
            except InterruptedError:
                return
            except (OSError, ValueError, RuntimeError, InstallError, KeyError, TypeError) as exc:
                if not stop.is_set():
                    _terminal(folder, "outcome_unknown" if prepared else "not_submitted",
                              error="Batch metadata check failed; no automatic replay",
                              error_type=type(exc).__name__)
    except (OSError, ValueError, RuntimeError, InstallError):
        return


class BatchRunner:
    """One local metadata worker; no byte copying or browser submission."""
    def __init__(self, root):
        self.root = root
        self.stop = threading.Event()
        self.thread = None

    def tick(self, config):
        if self.stop.is_set() or (self.thread and self.thread.is_alive()):
            return
        self.thread = threading.Thread(target=self._run, args=(config,),
                                       name="blazar-batch-picker", daemon=True)
        self.thread.start()

    def _run(self, config):
        from .chrome_native import permitted
        from .chrome_transfer import ID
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
                        no_links(folder)
                        if ((folder / "batch-picker.json").is_file()
                                and not (folder / "result.json").exists()):
                            process(config, folder, ident, self.stop)
            except (OSError, ValueError, RuntimeError, InstallError):
                pass
            self.stop.wait(2.0)

    def close(self):
        self.stop.set()
        if self.thread is not None:
            self.thread.join(timeout=3)
