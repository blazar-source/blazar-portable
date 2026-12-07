"""Local streaming transfer primitive for native and cloud-sync backends.

No file-size ceiling in the byte engine. Memory is independent of file size.
The caller supplies already authorized WorkspacePaths for both endpoints.
This module is deliberately not a network uploader or a provider API.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import secrets
import time

from agents.windows.workspace_paths import _win_replace, _win_dispose

CHUNK_BYTES = 4 * 1024 * 1024


def copy_verified(source_paths, source, destination_paths, destination, *,
                  expected_size=None, progress=None, cancelled=None):
    """Stream a single file, publish atomically, never replace an existing file.

    Completion means local bytes published, not cloud upload completed.
    On an ordinary failure/cancellation, dispose of only this invocation's
    owned staging file. An abrupt process crash needs journal reconciliation;
    it is not proof of completion and must not overwrite an existing target.
    """
    sp, sr = source_paths._candidate(source)
    dp, dr = destination_paths._candidate(destination)
    if sp == dp:
        raise ValueError("Source and destination are the same")
    if sp == sr.path or dp == dr.path:
        raise ValueError("Expected file path")
    if expected_size is not None and (type(expected_size) is not int or expected_size < 0):
        raise ValueError("Invalid expected file size")
    temporary = ".blazar-transfer-" + secrets.token_hex(16) + ".tmp"
    digest = hashlib.sha256()
    total = 0
    last_progress = 0.0
    started = time.monotonic()

    def check_cancel():
        if cancelled is not None and cancelled():
            raise InterruptedError("Transfer cancelled before publication")

    with source_paths._directory(sp.parent, sr) as src_parent, \
            destination_paths._directory(dp.parent, dr) as dst_parent:
        with source_paths._file(src_parent, sp.name, read=True, directory=False) as (inp, info):
            size = info.st_size
            if expected_size is not None and size != expected_size:
                raise ValueError("Source size mismatch")
            initial = os.fstat(inp.fileno())
            check_cancel()
            # Avoid reading gigabytes just to discover an existing destination.
            try:
                with destination_paths._file(dst_parent, dp.name, directory=False):
                    pass
            except FileNotFoundError:
                pass
            else:
                raise FileExistsError("Destination already exists; original preserved")
            with destination_paths._file(dst_parent, temporary, create=True,
                                         directory=False) as (out, _):
                published = False
                try:
                    if progress:
                        progress(0, size)
                    while True:
                        check_cancel()
                        block = inp.read(CHUNK_BYTES)
                        if not block:
                            break
                        total += len(block)
                        if total > size:
                            raise ValueError("Source grew during transfer")
                        if out.write(block) != len(block):
                            raise OSError("Short destination write")
                        digest.update(block)
                        now = time.monotonic()
                        if progress and now - last_progress >= 0.5:
                            progress(total, size)
                            last_progress = now
                    final = os.fstat(inp.fileno())
                    if (total != size or initial.st_size != final.st_size or
                            initial.st_mtime_ns != final.st_mtime_ns or
                            initial.st_ino != final.st_ino or initial.st_dev != final.st_dev):
                        raise ValueError("Source changed during transfer")
                    check_cancel()
                    out.flush()
                    os.fsync(out.fileno())
                    check_cancel()
                    if os.name == "nt":
                        _win_replace(dst_parent.fd, out, dp.name, replace=False)
                        published = True
                    else:
                        os.link(temporary, dp.name, src_dir_fd=dst_parent.fd,
                                dst_dir_fd=dst_parent.fd, follow_symlinks=False)
                        published = True
                        os.unlink(temporary, dir_fd=dst_parent.fd)
                except BaseException:
                    if not published:
                        if os.name == "nt":
                            import msvcrt
                            _win_dispose(msvcrt.get_osfhandle(out.fileno()))
                        else:
                            os.unlink(temporary, dir_fd=dst_parent.fd)
                    raise

    # Final progress callback is informational: its failure must not
    # reclassify an already-published file as an unsuccessful transfer.
    if progress:
        try:
            progress(total, total)
        except Exception:
            pass
    return {"ok": True, "state": "copied", "path": str(dp), "bytes": total,
            "sha256": digest.hexdigest(),
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "provider_completion": "not_checked"}


def copy_user_file(config, source, destination, *, progress=None, cancelled=None):
    """Explicit owner-local transfer using the already selected Chrome file policy."""
    from .chrome_file_access import transfer_paths
    from .settings import read

    config = Path(config).absolute()
    initial = read(config)
    if "chrome" not in initial["enabled_modules"]:
        raise ValueError("Chrome file access is disabled")
    permissions = initial["permissions"]
    source_paths = transfer_paths(config, permissions, source)
    destination_paths = transfer_paths(config, permissions, destination)

    def revoked_or_cancelled():
        if cancelled is not None and cancelled():
            return True
        current = read(config)
        return ("chrome" not in current["enabled_modules"] or
                current["permissions"] != permissions)

    return copy_verified(source_paths, source, destination_paths, destination,
                         progress=progress, cancelled=revoked_or_cancelled)
