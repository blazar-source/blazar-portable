"""Durable, size-independent owner-local copy. No network submission.

A crash may leave an uncheckpointed tail, but a recorded staging identity and
verified prefix permit safe continuation. Existing final files are never
overwritten. A receipt proves local publication, not cloud synchronization.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import time

from agents.windows.workspace_paths import _absolute, _identity, _win_replace
from installers.safe_files import (
    no_links, private_new_file, private_staging, read_regular, atomic_json,
)
from .chrome_file_access import transfer_paths
from .external_lock import external_lock
from .settings import read
from .stream_transfer import CHUNK_BYTES

CHECKPOINT_BYTES = 64 * 1024 * 1024
EMPTY_SHA = hashlib.sha256(b"").hexdigest()
HEX64 = re.compile(r"[0-9a-f]{64}")
PART = re.compile(r"\.blazar-transfer-[0-9a-f]{32}\.tmp")


def _authorized(config):
    settings = read(config)
    if "chrome" not in settings["enabled_modules"]:
        raise ValueError("Chrome file access disabled")
    return settings["permissions"]


def _fingerprint(stream, info):
    st = os.fstat(stream.fileno())
    return {"identity": list(_identity(info)), "size": st.st_size,
            "mtime_ns": st.st_mtime_ns}


def _key(source, destination):
    pair = [os.path.normcase(str(_absolute(x))) for x in (source, destination)]
    return hashlib.sha256(json.dumps(pair, ensure_ascii=True).encode()).hexdigest()


def _directory(parent, name):
    no_links(parent)
    path = parent / name
    no_links(path)
    if not path.exists():
        stage = private_staging(parent, ".new-transfer-")
        try:
            try:
                stage.rename(path)
            except OSError:
                if not path.is_dir():
                    raise
        finally:
            if stage.exists():
                stage.rmdir()
    no_links(path)
    if not path.is_dir():
        raise ValueError("Transfer journal is not a directory")
    return path


def _journal(config, source, destination, create=True):
    key = _key(source, destination)
    root = config.with_name(config.name + ".file-transfers")
    if create:
        root = _directory(config.parent, root.name)
        folder = _directory(root, key)
    else:
        folder = root / key
        no_links(folder)
        if not folder.is_dir():
            raise ValueError("Transfer receipt not found")
    return folder / "receipt.json"


def _load(path):
    raw = read_regular(path, private=True)
    obj = json.loads(raw)
    if (obj.get("version") != 1 or
            obj.get("phase") not in {"reserved", "copying", "paused", "publishing", "copied"} or
            not PART.fullmatch(obj.get("part", "")) or
            type(obj.get("offset")) is not int or obj["offset"] < 0 or
            not HEX64.fullmatch(obj.get("sha256", ""))):
        raise ValueError("Invalid transfer receipt")
    return obj


def _save(path, obj):
    if path.exists():
        raw = read_regular(path, private=True)
        atomic_json(path, obj, hashlib.sha256(raw).hexdigest())
    else:
        private_new_file(path, (json.dumps(obj, ensure_ascii=True) + "\n").encode())


def _result(record, state=None, resumed=0):
    return {"ok": True, "state": state or record["phase"],
            "path": record["destination"], "bytes": record["offset"],
            "total_bytes": record["source_info"]["size"],
            "sha256": record["sha256"], "resumed_bytes": resumed,
            "provider_completion": "not_checked"}


def status(config, source, destination):
    config = _absolute(config)
    permissions = _authorized(config)
    transfer_paths(config, permissions, source)._candidate(source)
    transfer_paths(config, permissions, destination)._candidate(destination)
    path = _journal(config, source, destination, create=False)
    record = _load(path)
    if record["key"] != _key(source, destination):
        raise ValueError("Transfer receipt identity changed")
    result = _result(record)
    result["historical_receipt"] = True
    result["worker_alive"] = None  # Checkpoint is not process-liveness evidence.
    return result


def _existing(paths, parent, name):
    try:
        with paths._file(parent, name, directory=False) as (_, info):
            return list(_identity(info))
    except FileNotFoundError:
        return None


def _verify_published(paths, parent, name, record, check):
    digest = hashlib.sha256()
    with paths._file(parent, name, read=True, directory=False) as (stream, info):
        if (list(_identity(info)) != record.get("part_identity") or
                info.st_size != record["source_info"]["size"]):
            raise FileExistsError("Destination is not the previously staged file")
        while True:
            check()
            block = stream.read(CHUNK_BYTES)
            if not block:
                break
            digest.update(block)
    if digest.hexdigest() != record["sha256"]:
        raise ValueError("Published file does not match transfer receipt")


def resume_copy(config, source, destination, *, progress=None, cancelled=None,
                checkpoint_bytes=CHECKPOINT_BYTES, _source_paths=None,
                _expected_source_info=None):
    """Continue an explicitly requested local transfer using its durable receipt.

    checkpoint_bytes is a flush interval, never a maximum file size. Cancellation
    retains verified progress. On resume, the prefix is read and verified rather
    than rewritten. The Windows staging handle excludes concurrent writers.
    """
    if type(checkpoint_bytes) is not int or checkpoint_bytes < 1:
        raise ValueError("Positive checkpoint interval required")
    config = _absolute(config)
    permissions = _authorized(config)
    # Internal browser-owned delivery may use the exact attributed download
    # source instead of ordinary workspace selection. This is not a CLI/MCP
    # argument; the caller must pin the browser receipt's source identity.
    if (_source_paths is None) != (_expected_source_info is None):
        raise ValueError("Trusted source requires its exact recorded identity")
    source_paths = (_source_paths if _source_paths is not None
                    else transfer_paths(config, permissions, source))
    destination_paths = transfer_paths(config, permissions, destination)
    sp, sr = source_paths._candidate(source)
    dp, dr = destination_paths._candidate(destination)
    if sp == dp or sp == sr.path or dp == dr.path:
        raise ValueError("Distinct file paths required")

    def check():
        if cancelled is not None and cancelled():
            raise InterruptedError("Transfer paused")
        current = read(config)
        if ("chrome" not in current["enabled_modules"] or
                current["permissions"] != permissions):
            raise InterruptedError("File access changed; transfer paused")

    receipt = _journal(config, sp, dp)
    with external_lock(receipt.parent / "transfer.lock"):
        check()
        with source_paths._directory(sp.parent, sr) as src_parent, \
                destination_paths._directory(dp.parent, dr) as dst_parent:
            with source_paths._file(src_parent, sp.name, read=True,
                                    directory=False) as (inp, info):
                source_info = _fingerprint(inp, info)
                if _expected_source_info is not None and source_info != _expected_source_info:
                    raise ValueError("Attributed download source changed")
                size = source_info["size"]
                parent_id = list(_identity(dst_parent.info))
                if receipt.exists():
                    record = _load(receipt)
                    if (record.get("key") != _key(sp, dp) or
                            record.get("source") != str(sp) or
                            record.get("destination") != str(dp) or
                            record.get("parent_identity") != parent_id or
                            record.get("source_info") != source_info or
                            record["offset"] > size):
                        raise ValueError("Original source or destination identity changed")
                else:
                    if _existing(destination_paths, dst_parent, dp.name) is not None:
                        raise FileExistsError("Destination already exists")
                    record = {"version": 1, "key": _key(sp, dp),
                              "source": str(sp), "destination": str(dp),
                              "source_info": source_info, "parent_identity": parent_id,
                              "part": ".blazar-transfer-" + secrets.token_hex(16) + ".tmp",
                              "phase": "reserved", "offset": 0, "sha256": EMPTY_SHA}
                    _save(receipt, record)

                final_id = _existing(destination_paths, dst_parent, dp.name)
                if final_id is not None:
                    if record["phase"] not in {"publishing", "copied"}:
                        raise FileExistsError("Destination already exists")
                    _verify_published(destination_paths, dst_parent, dp.name, record, check)
                    record["phase"] = "copied"
                    _save(receipt, record)
                    return {**_result(record, resumed=size), "idempotent": True}
                if record["phase"] == "copied":
                    raise ValueError("Previously published destination is missing")

                part = record["part"]
                create = record["phase"] == "reserved"
                if create and _existing(destination_paths, dst_parent, part) is not None:
                    # Crash between CREATE_NEW and recording its identity:
                    # never adopt a file without proof that we created it.
                    raise ValueError("Unverified staging file; manual reconciliation required")
                identity = None if create else record.get("part_identity")
                if not create and (not isinstance(identity, list) or len(identity) != 2):
                    raise ValueError("Missing staging identity")
                resumed = record["offset"]
                digest = hashlib.sha256()
                with destination_paths._file(dst_parent, part, create=create,
                        update=True, resume_identity=identity, directory=False) as (out, part_info):
                    if create:
                        record["part_identity"] = list(_identity(part_info))
                        record["phase"] = "copying"
                        _save(receipt, record)
                    # Verify every checkpointed byte against the original and
                    # the recorded hash before modifying the staging file.
                    left = resumed
                    while left:
                        check()
                        n = min(left, CHUNK_BYTES)
                        original = inp.read(n)
                        staged = out.read(n)
                        if len(original) != n or original != staged:
                            raise ValueError("Checkpointed prefix differs")
                        digest.update(staged)
                        left -= n
                    if digest.hexdigest() != record["sha256"]:
                        raise ValueError("Checkpoint hash mismatch")
                    out.seek(resumed)
                    # Only the owned, verified part may lose an uncommitted tail.
                    out.truncate(resumed)
                    inp.seek(resumed)
                    total = resumed
                    last = time.monotonic()

                    def checkpoint(phase="copying"):
                        out.flush()
                        os.fsync(out.fileno())
                        record.update(phase=phase, offset=total,
                                      sha256=digest.hexdigest())
                        _save(receipt, record)

                    try:
                        if progress:
                            progress(total, size)
                        while total < size:
                            check()
                            block = inp.read(min(CHUNK_BYTES, size - total))
                            if not block:
                                raise ValueError("Source truncated")
                            if out.write(block) != len(block):
                                raise OSError("Short write")
                            total += len(block)
                            digest.update(block)
                            if total - record["offset"] >= checkpoint_bytes:
                                checkpoint()
                            now = time.monotonic()
                            if progress and now - last >= .5:
                                progress(total, size)
                                last = now
                        if inp.read(1) or _fingerprint(inp, info) != source_info:
                            raise ValueError("Source changed during copy")
                        check()
                    except (InterruptedError, KeyboardInterrupt):
                        if _fingerprint(inp, info) == source_info:
                            checkpoint("paused")
                        return _result(record, "paused", resumed=resumed)
                    checkpoint("publishing")
                    check()
                    if os.name == "nt":
                        _win_replace(dst_parent.fd, out, dp.name, replace=False)
                    else:
                        os.link(part, dp.name, src_dir_fd=dst_parent.fd,
                                dst_dir_fd=dst_parent.fd, follow_symlinks=False)
                        os.unlink(part, dir_fd=dst_parent.fd)
                    record["phase"] = "copied"
                    _save(receipt, record)
                if progress:
                    try:
                        progress(size, size)
                    except Exception:
                        pass
                return _result(record, resumed=resumed)
