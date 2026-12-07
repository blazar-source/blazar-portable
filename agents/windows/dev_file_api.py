"""Portable, single-file transactional editing core for BLAZAR Sprint 4B.

This module is deliberately independent of the HTTP agent and MCP transport.
The agent supplies its *existing* path authorization policy.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import threading


MAX_FILE_BYTES = 1_000_000
MAX_DIFF_CHARS = 200_000
ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class DevFileError(ValueError):
    pass


class DevFileAPI:
    """A small compare-and-swap editor with an independent rollback journal.

    ``allowed`` must check both unresolved and resolved paths; it must reject
    sensitive paths and enforce the host's established allowlist/denylist.
    """

    def __init__(self, allowed, journal_root: str | Path, max_bytes=MAX_FILE_BYTES):
        self.allowed = allowed
        raw_journal_root = Path(journal_root).expanduser()
        if raw_journal_root.is_symlink() or any(
                parent.is_symlink() for parent in raw_journal_root.parents):
            raise DevFileError("journal root symlink denied")
        self.journal_root = raw_journal_root.resolve()
        self.max_bytes = min(int(max_bytes), MAX_FILE_BYTES)
        if self.max_bytes < 1:
            raise ValueError("invalid size limit")
        self._lock = threading.RLock()
        self.journal_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(self.journal_root, 0o700)

    def _path(self, path: str | Path) -> Path:
        p = Path(path).expanduser()
        if not p.is_absolute():
            raise DevFileError("absolute path required")
        if not self.allowed(p):
            raise DevFileError("path denied")
        # Do not follow symlink ancestors into another path/root.
        if p.is_symlink() or any(parent.is_symlink() for parent in p.parents):
            raise DevFileError("symlink denied")
        resolved = p.resolve(strict=False)
        if not self.allowed(resolved):
            raise DevFileError("resolved path denied")
        if resolved == self.journal_root or self.journal_root in resolved.parents:
            raise DevFileError("journal paths are private")
        return p

    def _existing(self, p: Path) -> tuple[bytes | None, int | None]:
        if not p.exists():
            return None, None
        if p.is_symlink() or not p.is_file():
            raise DevFileError("regular non-symlink file required")
        st = p.stat()
        if st.st_size > self.max_bytes:
            raise DevFileError("file too large")
        data = p.read_bytes()
        if len(data) > self.max_bytes:
            raise DevFileError("file too large")
        return data, stat.S_IMODE(st.st_mode)

    @staticmethod
    def _text(data: bytes) -> str:
        if b"\0" in data:
            raise DevFileError("binary file denied")
        try:
            return data.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise DevFileError("UTF-8 file required") from exc

    @staticmethod
    def _check_expected(previous: bytes | None, expected: str | None, create: bool):
        if previous is None:
            if not create:
                raise DevFileError("file not found; explicit create required")
            if expected not in (None, ""):
                raise DevFileError("sha256_conflict")
        else:
            if create:
                raise DevFileError("file already exists")
            if not expected or not re.fullmatch(r"[a-fA-F0-9]{64}", expected):
                raise DevFileError("expected_sha256 required")
            if sha256(previous) != expected.lower():
                raise DevFileError("sha256_conflict")

    def snapshot(self, path: str) -> dict:
        p = self._path(path)
        previous, mode = self._existing(p)
        if previous is None:
            raise DevFileError("file not found")
        content = self._text(previous)
        return {"ok": True, "path": str(p), "bytes": len(previous),
                "sha256": sha256(previous), "mode": oct(mode or 0),
                "content": content}

    def preview(self, path: str, content: str, expected_sha256=None,
                create=False) -> dict:
        if not isinstance(content, str):
            raise DevFileError("string content required")
        updated = content.encode("utf-8")
        if len(updated) > self.max_bytes:
            raise DevFileError("content too large")
        p = self._path(path)
        previous, _mode = self._existing(p)
        self._check_expected(previous, expected_sha256, create)
        before_text = self._text(previous or b"")
        diff = "".join(difflib.unified_diff(
            before_text.splitlines(keepends=True), content.splitlines(keepends=True),
            fromfile=f"a/{p.name}", tofile=f"b/{p.name}", n=3))
        return {"ok": True, "path": str(p), "before_sha256": sha256(previous)
                if previous is not None else None, "after_sha256": sha256(updated),
                "changed": previous != updated, "create": previous is None,
                "diff": diff[:MAX_DIFF_CHARS],
                "diff_truncated": len(diff) > MAX_DIFF_CHARS}

    @staticmethod
    def _durable_write(p: Path, data: bytes, mode: int):
        fd, tmp = tempfile.mkstemp(prefix="." + p.name + ".s4b-", dir=p.parent)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, mode)
            return tmp
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    @staticmethod
    def _write_metadata(p: Path, meta: dict):
        data = json.dumps(meta, sort_keys=True, ensure_ascii=False).encode("utf-8")
        tmp = DevFileAPI._durable_write(p, data, 0o600)
        os.replace(tmp, p)

    def apply(self, path: str, content: str, expected_sha256=None,
              create=False) -> dict:
        with self._lock:
            plan = self.preview(path, content, expected_sha256, create)
            p = self._path(path)
            before, mode = self._existing(p)
            self._check_expected(before, expected_sha256, create)
            data = content.encode("utf-8")
            if before == data:
                return {**plan, "applied": False, "transaction_id": None}
            if not p.parent.is_dir():
                raise DevFileError("parent directory must exist")
            txid = secrets.token_hex(16)
            tx = self.journal_root / txid
            tx.mkdir(mode=0o700)
            prior_sha = sha256(before) if before is not None else None
            post_sha = sha256(data)
            if before is not None:
                backup = tx / "before.bin"
                backup_tmp = self._durable_write(backup, before, 0o600)
                os.replace(backup_tmp, backup)
            meta = {"version": 1, "path": str(p), "before_sha256": prior_sha,
                    "after_sha256": post_sha, "created": before is None,
                    "mode": mode, "state": "prepared"}
            self._write_metadata(tx / "transaction.json", meta)
            temp = None
            try:
                temp = self._durable_write(p, data, mode if mode is not None else 0o644)
                # Second SHA check after staging, immediately before replacement.
                current, _current_mode = self._existing(self._path(path))
                if current != before:
                    raise DevFileError("sha256_conflict")
                os.replace(temp, p)
                temp = None
                meta["state"] = "applied"
                self._write_metadata(tx / "transaction.json", meta)
            finally:
                if temp and os.path.exists(temp):
                    os.unlink(temp)
            return {"ok": True, "path": str(p), "applied": True,
                    "transaction_id": txid, "previous_sha256": prior_sha,
                    "sha256": post_sha, "bytes": len(data)}

    def rollback(self, transaction_id: str, expected_sha256: str,
                 allow_delete_created=False) -> dict:
        with self._lock:
            if not ID_PATTERN.fullmatch(transaction_id):
                raise DevFileError("invalid transaction ID")
            tx = self.journal_root / transaction_id
            if tx.is_symlink() or not tx.is_dir():
                raise DevFileError("transaction not found")
            metadata_path = tx / "transaction.json"
            if metadata_path.is_symlink() or not metadata_path.is_file():
                raise DevFileError("transaction metadata missing")
            meta = json.loads(metadata_path.read_text(encoding="utf-8"))
            if meta.get("state") != "applied" or meta.get("version") != 1:
                raise DevFileError("transaction not applied")
            p = self._path(meta["path"])
            current, _mode = self._existing(p)
            if current is None or sha256(current) != meta["after_sha256"]:
                raise DevFileError("sha256_conflict")
            if expected_sha256 != meta["after_sha256"]:
                raise DevFileError("sha256_conflict")
            if meta["created"]:
                if not allow_delete_created:
                    raise DevFileError("explicit delete-created confirmation required")
                p.unlink()
                restored_sha = None
            else:
                backup = tx / "before.bin"
                if backup.is_symlink() or not backup.is_file():
                    raise DevFileError("backup missing")
                original = backup.read_bytes()
                if sha256(original) != meta["before_sha256"]:
                    raise DevFileError("backup checksum mismatch")
                temp = self._durable_write(p, original, int(meta["mode"]))
                try:
                    if sha256(p.read_bytes()) != meta["after_sha256"]:
                        raise DevFileError("sha256_conflict")
                    os.replace(temp, p)
                    temp = None
                finally:
                    if temp and os.path.exists(temp):
                        os.unlink(temp)
                restored_sha = sha256(original)
            meta["state"] = "rolled_back"
            self._write_metadata(metadata_path, meta)
            return {"ok": True, "rolled_back": transaction_id,
                    "path": str(p), "sha256": restored_sha}

