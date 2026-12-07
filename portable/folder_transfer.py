"""Owner-requested folder copy with per-file durable resumable receipts.

Walk the selected tree, not the disk. No artificial file-count ceiling.
This is not a frozen filesystem snapshot or a cloud delivery confirmation.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
import stat
from pathlib import Path
import time

from agents.windows.workspace_paths import _absolute, _identity, _plain
from installers.safe_files import InstallError, read_regular
from .chrome_file_access import transfer_paths
from .external_lock import external_lock
from .resumable_transfer import _authorized, _directory, _key, _save, resume_copy
from .settings import read


def _paths(config, permissions, value):
    paths = transfer_paths(config, permissions, value)
    path, root = paths._candidate(value)
    return paths, path, root


def _ensure_directory(config, permissions, value, create):
    paths, path, root = _paths(config, permissions, value)
    with paths._directory(path, root, create=create) as directory:
        return list(_identity(directory.info))


@contextmanager
def _entries(config, permissions, value):
    paths, path, root = _paths(config, permissions, value)
    with paths._directory(path, root):
        with os.scandir(path) as iterator:
            yield iterator


def _batch_receipt(config, source, destination, create):
    root = config.with_name(config.name + ".folder-transfers")
    key = _key(source, destination)
    if create:
        root = _directory(config.parent, root.name)
        return _directory(root, key) / "batch.json"
    from installers.safe_files import no_links
    path = root / key / "batch.json"
    no_links(path)
    return path


def folder_status(config, source, destination):
    config = _absolute(config)
    permissions = _authorized(config)
    _paths(config, permissions, source)
    _paths(config, permissions, destination)
    receipt = _batch_receipt(config, source, destination, False)
    value = json.loads(read_regular(receipt, private=True))
    if value.get("key") != _key(source, destination):
        raise ValueError("Folder receipt identity mismatch")
    return {**value, "historical_receipt": True}


def copy_tree(config, source, destination, *, progress=None, cancelled=None):
    """Continue a batch; verify completed files, resume partial files.

    Existing unrelated destinations are conflicts, not overwrite requests.
    Link/protected/special-file failures stop the batch explicitly. A later
    call re-walks the current source, not a secretly retained old snapshot.
    Completed local copies remain. No source removal or remote action.
    """
    config = _absolute(config)
    source, destination = _absolute(source), _absolute(destination)
    if (source == destination or source in destination.parents or
            destination in source.parents):
        raise ValueError("Source and destination trees overlap")
    permissions = _authorized(config)

    def check():
        if cancelled is not None and cancelled():
            raise InterruptedError("Folder transfer paused")
        current = read(config)
        if ("chrome" not in current["enabled_modules"] or
                current["permissions"] != permissions):
            raise InterruptedError("File access changed; folder transfer paused")

    check()
    source_id = _ensure_directory(config, permissions, source, False)
    # Reject an unauthorized destination before creating any batch state.
    _paths(config, permissions, destination)
    receipt = _batch_receipt(config, source, destination, True)
    with external_lock(receipt.parent / "batch.lock"):
        check()
        destination_id = _ensure_directory(config, permissions, destination, True)
        binding = {"version": 1, "key": _key(source, destination),
                   "source": str(source), "destination": str(destination),
                   "source_identity": source_id, "destination_identity": destination_id}
        if receipt.exists():
            before = json.loads(read_regular(receipt, private=True))
            if any(before.get(k) != v for k, v in binding.items()):
                raise ValueError("Folder identity changed")
        record = {**binding, "state": "copying", "files": 0, "bytes": 0,
                  "directories": 0, "already_copied": 0, "resumed_bytes": 0,
                  "provider_completion": "not_checked", "current": None,
                  "updated_at": time.time()}
        _save(receipt, record)
        last = time.monotonic()

        def report(force=False):
            nonlocal last
            now = time.monotonic()
            if force or now - last >= .5:
                record["updated_at"] = time.time()
                _save(receipt, record)
                if progress:
                    progress(dict(record))
                last = now

        # Iterative directory walk: no Python recursion-depth limit and no
        # materialized list of all files. Per-file receipts are independent.
        pending = [(source, destination)]
        try:
            while pending:
                check()
                sp, dp = pending.pop()
                _ensure_directory(config, permissions, dp, True)
                record["directories"] += 1
                with _entries(config, permissions, sp) as entries:
                    for entry in entries:
                        check()
                        child = sp / entry.name
                        target = dp / entry.name
                        record["current"] = str(child.relative_to(source))
                        st = _plain(child.lstat())
                        # Apply ordinary-file policy to every component,
                        # including directories that happen to be empty.
                        _paths(config, permissions, child)
                        _paths(config, permissions, target)
                        if stat.S_ISDIR(st.st_mode):
                            pending.append((child, target))
                            continue
                        result = resume_copy(config, child, target,
                                             cancelled=cancelled)
                        if result["state"] != "copied":
                            raise InterruptedError("File paused")
                        record["files"] += 1
                        record["bytes"] += result["bytes"]
                        record["already_copied"] += int(result.get("idempotent", False))
                        if not result.get("idempotent"):
                            record["resumed_bytes"] += result["resumed_bytes"]
                        report()
            record.update(state="copied", current=None, ok=True)
        except (InterruptedError, KeyboardInterrupt):
            record.update(state="paused", ok=False)
        except (ValueError, OSError, RuntimeError, InstallError) as exc:
            record.update(state="blocked", ok=False, error_type=type(exc).__name__)
        report(True)
        return dict(record)
