"""BLAZAR Artifact Peer v1 — authenticated HTTP handler integration on Windows/AM02.

Transport is handled by the existing loopback Bearer-protected agent.
Only explicit regular artifacts can be exported. All delivered files are stored
inside a managed inbox; the API never overwrites an arbitrary project file.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import threading
import time

CHUNK_BYTES = 256 * 1024
MAX_BYTES = 2 * 1024**3
MAX_PENDING = 8
PENDING_TTL_SECONDS = 24 * 3600
EXTENSIONS = {
    ".apk", ".aab", ".png", ".jpg", ".jpeg", ".webp", ".bmp",
    ".glb", ".gltf", ".bin", ".gguf", ".safetensors", ".onnx",
    ".zip", ".7z", ".tar", ".gz", ".pdf", ".csv", ".json",
    ".html", ".txt", ".md", ".log", ".pptx", ".docx", ".xlsx",
    ".mp4", ".webm", ".wav", ".ogg", ".mp3", ".gif", ".svg",
    ".kt", ".py", ".xml", ".yml", ".yaml", ".sql"
}
_ID = re.compile(r"^[a-f0-9]{32}$")
_SHA = re.compile(r"^[a-f0-9]{64}$")


def _hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _atomic_json(path: Path, value: dict) -> None:
    temp = path.with_name("." + path.name + "." + secrets.token_hex(6) + ".tmp")
    try:
        temp.write_text(json.dumps(value, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink()


def _name(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 180:
        raise ValueError("invalid filename")
    if value != Path(value).name or "/" in value or "\\" in value or "\x00" in value:
        raise ValueError("filename must be a basename")
    if value.startswith(".") or value[-1] in ". ":
        raise ValueError("hidden or special filename not allowed")
    if Path(value).suffix.lower() not in EXTENSIONS:
        raise ValueError("file extension not allowed")
    return value


class Peer:
    def __init__(self, root: str | Path, allowed_source):
        self.root = Path(root).resolve()
        self.inbox = self.root / "inbox"
        self.pending = self.root / "pending"
        self.allowed_source = allowed_source
        self._lock = threading.RLock()
        for directory in (self.root, self.inbox, self.pending):
            directory.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(directory, 0o700)
            except OSError:
                pass

    def _source(self, path: str) -> Path:
        if not isinstance(path, str) or not path or "\x00" in path:
            raise ValueError("source path required")
        candidate = Path(path).expanduser()
        if not candidate.is_absolute() or candidate.is_symlink():
            raise ValueError("absolute regular source file required")
        final = candidate.resolve(strict=True)
        if not self.allowed_source(candidate) or not self.allowed_source(final):
            raise PermissionError("source not allowed")
        if not final.is_file():
            raise ValueError("source must be a regular file")
        _name(final.name)
        st = final.stat()
        if st.st_size > MAX_BYTES:
            raise ValueError("source exceeds 2 GiB limit")
        return final

    def source_info(self, path: str) -> dict:
        try:
            p = self._source(path)
            before = p.stat()
            digest = _hash_file(p)
            after = p.stat()
            if before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns:
                raise ValueError("source changed during hashing")
            return {"ok": True, "name": p.name, "path": str(p), "size": after.st_size,
                    "sha256": digest, "mtime_ns": after.st_mtime_ns}
        except (OSError, PermissionError, ValueError) as e:
            return {"ok": False, "error": str(e)}

    def source_chunk(self, path: str, offset: int, count: int, size: int, mtime_ns: int) -> dict:
        try:
            p = self._source(path)
            st = p.stat()
            offset, count = int(offset), int(count)
            if st.st_size != int(size) or st.st_mtime_ns != int(mtime_ns):
                raise ValueError("source changed since beginning transfer")
            if not 0 <= offset <= size or not 1 <= count <= CHUNK_BYTES:
                raise ValueError("invalid chunk bounds")
            with p.open("rb") as f:
                f.seek(offset)
                chunk = f.read(min(count, size - offset))
            if not chunk and offset < size:
                raise OSError("unexpected EOF")
            return {"ok": True, "offset": offset, "bytes": len(chunk),
                    "data": base64.b64encode(chunk).decode("ascii"),
                    "sha256_chunk": hashlib.sha256(chunk).hexdigest()}
        except (OSError, PermissionError, ValueError) as e:
            return {"ok": False, "error": str(e)}

    def _paths(self, upload_id: str) -> tuple[Path, Path]:
        if not isinstance(upload_id, str) or not _ID.fullmatch(upload_id):
            raise ValueError("invalid upload_id")
        return self.pending / (upload_id + ".json"), self.pending / (upload_id + ".part")

    def receive_begin(self, upload_id: str, filename: str, size: int, sha256: str) -> dict:
        with self._lock:
            try:
                name = _name(filename)
                size, sha256 = int(size), str(sha256).lower()
                if not 0 <= size <= MAX_BYTES or not _SHA.fullmatch(sha256):
                    raise ValueError("invalid size or SHA256")
                meta_file, part_file = self._paths(upload_id)
                existing = list(self.pending.glob("*.json"))
                if not meta_file.exists() and len(existing) >= MAX_PENDING:
                    raise ValueError("too many pending transfers")
                if meta_file.exists():
                    m = json.loads(meta_file.read_text(encoding="utf-8"))
                    if any(m.get(k) != v for k, v in
                           (("name", name), ("size", size), ("sha256", sha256))):
                        raise ValueError("upload_id metadata conflict")
                    if time.time() - m.get("created", 0) > PENDING_TTL_SECONDS:
                        raise ValueError("upload expired")
                else:
                    if part_file.exists():
                        raise ValueError("orphaned part file")
                    # Exclusive creation avoids overwriting an existing transfer.
                    with part_file.open("xb"):
                        pass
                    m = {"name": name, "size": size, "sha256": sha256,
                         "created": time.time()}
                    _atomic_json(meta_file, m)
                offset = part_file.stat().st_size
                if offset > size:
                    raise ValueError("part larger than declared size")
                return {"ok": True, "upload_id": upload_id, "offset": offset,
                        "size": size, "sha256": sha256}
            except (ValueError, OSError, json.JSONDecodeError) as e:
                return {"ok": False, "error": str(e)}

    def receive_chunk(self, upload_id: str, offset: int, data: str, sha256_chunk: str) -> dict:
        with self._lock:
            try:
                meta_file, part_file = self._paths(upload_id)
                if not meta_file.is_file() or not part_file.is_file():
                    raise ValueError("upload not initialized")
                m = json.loads(meta_file.read_text(encoding="utf-8"))
                if time.time() - m["created"] > PENDING_TTL_SECONDS:
                    raise ValueError("upload expired")
                if not isinstance(data, str) or len(data) > 360_000:
                    raise ValueError("chunk too large")
                block = base64.b64decode(data, validate=True)
                if not 0 < len(block) <= CHUNK_BYTES:
                    raise ValueError("invalid chunk size")
                if hashlib.sha256(block).hexdigest() != str(sha256_chunk).lower():
                    raise ValueError("chunk checksum mismatch")
                offset = int(offset)
                size = part_file.stat().st_size
                if offset < size and offset + len(block) <= size:
                    with part_file.open("rb") as f:
                        f.seek(offset)
                        existing = f.read(len(block))
                    if existing != block:
                        raise ValueError("retry conflicts with existing bytes")
                    return {"ok": True, "offset": size, "reused": True}
                if offset != size or offset + len(block) > m["size"]:
                    raise ValueError("nonsequential chunk offset")
                with part_file.open("ab") as f:
                    f.write(block)
                    f.flush()
                    os.fsync(f.fileno())
                return {"ok": True, "offset": size + len(block), "reused": False}
            except (OSError, ValueError, binascii.Error, json.JSONDecodeError) as e:
                return {"ok": False, "error": str(e)}

    def receive_finish(self, upload_id: str) -> dict:
        with self._lock:
            try:
                meta_file, part_file = self._paths(upload_id)
                if not meta_file.is_file() or not part_file.is_file():
                    raise ValueError("upload not initialized")
                m = json.loads(meta_file.read_text(encoding="utf-8"))
                if part_file.stat().st_size != m["size"]:
                    raise ValueError("upload incomplete")
                actual = _hash_file(part_file)
                if actual != m["sha256"]:
                    raise ValueError("upload checksum mismatch")
                dest = self.inbox / (actual[:12] + "-" + m["name"])
                if dest.exists():
                    if not dest.is_file() or _hash_file(dest) != actual:
                        raise ValueError("inbox filename conflict")
                    part_file.unlink()
                else:
                    os.replace(part_file, dest)
                meta_file.unlink()
                return {"ok": True, "path": str(dest), "sha256": actual,
                        "size": m["size"], "name": m["name"]}
            except (OSError, ValueError, json.JSONDecodeError) as e:
                return {"ok": False, "error": str(e)}

    def receive_abort(self, upload_id: str) -> dict:
        with self._lock:
            try:
                meta_file, part_file = self._paths(upload_id)
                meta_file.unlink(missing_ok=True)
                part_file.unlink(missing_ok=True)
                return {"ok": True, "aborted": True}
            except (OSError, ValueError) as e:
                return {"ok": False, "error": str(e)}

    def list_inbox(self) -> dict:
        items = []
        for p in sorted(self.inbox.iterdir(), key=lambda f: f.stat().st_mtime, reverse=True)[:100]:
            if p.is_file() and not p.is_symlink():
                items.append({"name": p.name, "path": str(p), "size": p.stat().st_size})
        return {"ok": True, "items": items, "count": len(items)}

