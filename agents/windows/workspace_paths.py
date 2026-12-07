"""Path-bound file operations for the portable Agent (stdlib only).

Roots are immutable absolute names *and* directory identities, captured once.
Every operation rejects links/reparse points in the entire path and hard-linked
regular files. Windows pins directory handles without FILE_SHARE_DELETE; POSIX
uses O_NOFOLLOW and dir_fd-relative operations, including replacement and scans.
File contents are read only through validated handles; writes replace a staged
file, never truncate an unvalidated pathname or modify an aliased target inode.

This is a file-API boundary, not an OS sandbox. An operator's terminal commands
still have the account's permissions. Hostile processes with the same OS identity
can alter files/permissions and race filesystem metadata; use OS isolation for
that threat model. Legacy patch is not an external-editor compare-and-swap API.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import fnmatch
from functools import lru_cache
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import time


class WorkspacePathError(ValueError):
    pass


REPARSE_POINT = 0x400
MAX_VISITS = 5000
MAX_DEPTH = 32
MAX_SCAN_SECONDS = 5.0
_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"} | {
    prefix + number for prefix in ("COM", "LPT") for number in "123456789\u00b9\u00b2\u00b3"
}
_WINDOWS = None


def _identity(info):
    return info.st_dev, info.st_ino


def _plain(info, *, directory=None):
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & REPARSE_POINT:
        raise WorkspacePathError("links and reparse points are denied")
    is_directory = stat.S_ISDIR(info.st_mode)
    if not is_directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
        raise WorkspacePathError("a single-link regular file is required")
    if directory is not None and directory != is_directory:
        raise WorkspacePathError("not a directory" if directory else "not a file")
    return info


def _absolute(value):
    if not isinstance(value, (str, Path)):
        raise WorkspacePathError("absolute path required")
    raw = str(value)
    if (not raw or len(raw) > 32760 or any(ord(c) < 32 for c in raw)
            or raw.startswith(("\\\\", "//"))):
        raise WorkspacePathError("invalid local path")
    p = Path(raw)
    if not p.is_absolute():
        raise WorkspacePathError("absolute path required")
    # Reject traversal before Path has a chance to normalize it, plus Win32
    # alternate streams/device aliases/trailing-dot and trailing-space aliases.
    parts = raw.replace("\\", "/").split("/")
    if os.name == "nt":
        parts = parts[1:]  # The validated drive/anchor, e.g. C:, is not a name.
    elif "\\" in raw:
        raise WorkspacePathError("backslashes are not local path separators")
    for part in filter(None, parts):
        if (part in (".", "..") or ":" in part or part.endswith((".", " "))
                or part.split(".", 1)[0].upper() in _RESERVED):
            raise WorkspacePathError("ambiguous or traversing path denied")
    return p.absolute()  # Never resolve() an authorization root at request time.


def _chain(path):
    return tuple(reversed((path, *path.parents)))


def _windows():
    global _WINDOWS
    if _WINDOWS is None:
        import ctypes
        from ctypes import wintypes
        api = ctypes.WinDLL("kernel32", use_last_error=True)
        handle, dword = wintypes.HANDLE, wintypes.DWORD
        for name, args, result in (
            ("CreateFileW", [wintypes.LPCWSTR, dword, dword, ctypes.c_void_p,
                             dword, dword, handle], handle),
            ("CloseHandle", [handle], wintypes.BOOL),
            ("GetFileInformationByHandle", [handle, ctypes.c_void_p], wintypes.BOOL),
            ("GetFileInformationByHandleEx", [handle, ctypes.c_int, ctypes.c_void_p, dword], wintypes.BOOL),
            ("SetFileInformationByHandle", [handle, ctypes.c_int, ctypes.c_void_p, dword], wintypes.BOOL),
            ("GetFinalPathNameByHandleW", [handle, wintypes.LPWSTR, dword, dword], dword),
        ):
            fn = getattr(api, name)
            fn.argtypes, fn.restype = args, result
        _WINDOWS = api
    return _WINDOWS


@dataclass(frozen=True)
class _WinInfo:
    st_mode: int
    st_dev: int
    st_ino: int
    st_nlink: int
    st_size: int
    st_mtime: float
    st_file_attributes: int


@contextmanager
def _win_handle(path, *, read=False, create=False, directory=None, update=False):
    """Open the final component itself, verify the handle, then allow its use."""
    import ctypes
    from ctypes import wintypes

    class Information(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("created", wintypes.FILETIME),
                    ("accessed", wintypes.FILETIME), ("written", wintypes.FILETIME),
                    ("volume", wintypes.DWORD), ("size_hi", wintypes.DWORD),
                    ("size_lo", wintypes.DWORD), ("links", wintypes.DWORD),
                    ("index_hi", wintypes.DWORD), ("index_lo", wintypes.DWORD)]

    class FileIdInformation(ctypes.Structure):
        _fields_ = [("volume", ctypes.c_uint64), ("identifier", ctypes.c_ubyte * 16)]

    api = _windows()
    # READ_ATTRIBUTES alone is metadata-only and does NOT enforce directory
    # sharing/rename exclusion on Windows. LIST_DIRECTORY is a data-read access
    # right and makes the no-delete/no-write sharing contract effective.
    access = 0xC0010000 if update else 0x40010000 if create else 0x80000000 if read else 0x81 if directory is True else 0x80
    # Directory handles exclude both rename/delete and write/reparse mutation;
    # ordinary creation/editing of their children does not require sharing a
    # directory-write handle. Content reads also exclude concurrent writers.
    # New staging files
    # are CREATE_NEW with no sharing; no existing file is opened for truncation.
    sharing = 0 if create or update else 1 if read or directory is True else 3
    handle = api.CreateFileW(str(path), access, sharing, None, 1 if create else 3,
                             0x00200000 | 0x02000000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    ready = False
    try:
        raw = Information()
        if not api.GetFileInformationByHandle(handle, ctypes.byref(raw)):
            raise ctypes.WinError(ctypes.get_last_error())
        # Python 3.11 and 3.12+ expose different st_dev/st_ino representations
        # on Windows. Capture and compare one native format at both ends: a
        # 64-bit volume serial and 128-bit file ID (also safe for ReFS).
        file_id = FileIdInformation()
        if not api.GetFileInformationByHandleEx(handle, 18, ctypes.byref(file_id), ctypes.sizeof(file_id)):
            raise ctypes.WinError(ctypes.get_last_error())
        identifier = int.from_bytes(bytes(file_id.identifier), "little")
        if not identifier:
            raise WorkspacePathError("filesystem cannot provide a stable file identity")
        info = _WinInfo(stat.S_IFDIR if raw.attributes & 0x10 else stat.S_IFREG,
                        file_id.volume, identifier, raw.links,
                        (raw.size_hi << 32) | raw.size_lo,
                        (((raw.written.dwHighDateTime << 32) | raw.written.dwLowDateTime)
                         / 10_000_000 - 11644473600), raw.attributes)
        _plain(info, directory=directory)
        final = ctypes.create_unicode_buffer(32768)
        length = api.GetFinalPathNameByHandleW(handle, final, len(final), 0)
        if not length or length >= len(final):
            raise WorkspacePathError("cannot verify opened file path")
        actual = final.value.removeprefix("\\\\?\\")
        if os.path.normcase(actual) != os.path.normcase(str(path)):
            raise WorkspacePathError("opened path does not match authorized path")
        ready = True
        yield handle, info
    except BaseException:
        if create and not ready:
            _win_dispose(handle)
        raise
    finally:
        api.CloseHandle(handle)


def _win_dispose(handle):
    """Delete only our CREATE_NEW file object, never a re-looked-up pathname."""
    import ctypes
    delete = ctypes.c_int(1)
    if not _windows().SetFileInformationByHandle(handle, 4, ctypes.byref(delete), ctypes.sizeof(delete)):
        raise ctypes.WinError(ctypes.get_last_error())


def _win_replace(parent_handle, stream, name, *, replace=True):
    """Rename the open staging inode inside its already pinned parent."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class RenameInformation(ctypes.Structure):
        _fields_ = [("replace", wintypes.DWORD), ("root", wintypes.HANDLE),
                    ("length", wintypes.DWORD), ("name", wintypes.WCHAR * 1)]

    if not name or name in (".", "..") or any(char in name for char in ("/", "\\", ":")):
        raise WorkspacePathError("rename destination must be a simple filename")
    encoded = name.encode("utf-16-le")
    buffer = ctypes.create_string_buffer(ctypes.sizeof(RenameInformation) + len(encoded))
    info = RenameInformation.from_buffer(buffer)
    # Native FILE_RENAME_INFORMATION explicitly defines NULL RootDirectory +
    # a simple leaf as same-directory rename using the open source's parent.
    # Supplying RootDirectory would reopen that directory for write and conflict
    # with our anti-reparse sharing pin. Never pass a full destination pathname.
    info.replace, info.root, info.length = int(replace), None, len(encoded)
    ctypes.memmove(ctypes.addressof(buffer) + RenameInformation.name.offset, encoded, len(encoded))
    handle = msvcrt.get_osfhandle(stream.fileno())
    # Use the native contract; Win32 filename interpretation differs.
    class IoStatus(ctypes.Structure):
        _fields_ = [("status", ctypes.c_void_p), ("information", ctypes.c_size_t)]

    native = ctypes.WinDLL("ntdll", use_last_error=True)
    native.NtSetInformationFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
        ctypes.c_void_p, wintypes.ULONG, ctypes.c_int]
    native.NtSetInformationFile.restype = ctypes.c_long
    native.RtlNtStatusToDosError.argtypes = [ctypes.c_long]
    native.RtlNtStatusToDosError.restype = wintypes.ULONG
    status = IoStatus()
    result = native.NtSetInformationFile(handle, ctypes.byref(status), buffer, len(buffer), 10)
    if result < 0:
        raise ctypes.WinError(native.RtlNtStatusToDosError(result))


@dataclass(frozen=True)
class _Root:
    path: Path
    identity: tuple


@dataclass(frozen=True)
class _Directory:
    path: Path
    fd: int | None
    info: object


class WorkspacePaths:
    def __init__(self, roots, deny_patterns=()):
        self._denied = tuple(re.compile(pattern, re.IGNORECASE) for pattern in deny_patterns)
        captured = []
        for value in tuple(roots):
            path = _absolute(value)
            for part in _chain(path):
                _plain(part.lstat(), directory=True)
            if os.name == "nt":
                with _win_handle(path, directory=True) as (_, info):
                    identity = _identity(info)
            else:
                identity = _identity(path.lstat())
            captured.append(_Root(path, identity))
        if not captured:
            raise WorkspacePathError("at least one workspace root required")
        self._roots = tuple(sorted(captured, key=lambda root: len(root.path.parts), reverse=True))
        self._lock = threading.RLock()

    def _candidate(self, value):
        path = _absolute(value)
        if any(pattern.search(str(path)) for pattern in self._denied):
            raise WorkspacePathError("path is in deny list")
        for root in self._roots:
            if path == root.path or root.path in path.parents:
                return path, root
        raise WorkspacePathError("path outside allowed roots")

    def check(self, value):
        """Read-only policy check; file I/O must additionally use pinned handles."""
        path, root = self._candidate(value)
        for part in _chain(path):
            try:
                info = part.lstat()
            except FileNotFoundError:
                if root.path in part.parents:
                    return path  # Missing descendants can be created, never a missing root.
                raise WorkspacePathError("workspace root is unavailable") from None
            _plain(info, directory=True if part != path else None)
            if part == root.path:
                if os.name == "nt":
                    with _win_handle(part, directory=True) as (_, info):
                        identity = _identity(info)
                else:
                    identity = _identity(info)
                if identity != root.identity:
                    raise WorkspacePathError("workspace root identity changed")
        return path

    @contextmanager
    def _directory(self, path, root, *, create=False):
        """Pin the whole ancestry; POSIX child operations are fd-relative."""
        from contextlib import ExitStack
        with ExitStack() as stack:
            previous = None
            for part in _chain(path):
                descendant = root.path in part.parents
                if os.name == "nt":
                    if create and descendant:
                        try:
                            part.mkdir()
                        except FileExistsError:
                            pass
                    handle, info = stack.enter_context(_win_handle(part, directory=True))
                    current = _Directory(part, handle, info)
                else:
                    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
                    name = str(part) if previous is None else part.name
                    parent_fd = None if previous is None else previous.fd
                    if create and descendant:
                        try:
                            os.mkdir(name, mode=0o755, dir_fd=parent_fd)
                        except FileExistsError:
                            pass
                    fd = os.open(name, flags, dir_fd=parent_fd)
                    stack.callback(os.close, fd)
                    info = _plain(os.fstat(fd), directory=True)
                    current = _Directory(part, fd, info)
                if part == root.path and _identity(info) != root.identity:
                    raise WorkspacePathError("workspace root identity changed")
                previous = current
            yield previous

    @contextmanager
    def _file(self, parent, name, *, read=False, create=False, directory=None,
              update=False, resume_identity=None):
        # Internal resumable staging only. Existing files are never opened
        # for mutation without an exact previously recorded native identity.
        if update and (directory is not False or read or
                       (not create and resume_identity is None)):
            raise WorkspacePathError("Verified staging identity required")
        if resume_identity is not None and (not update or create):
            raise WorkspacePathError("Invalid staging reopen")
        path = parent.path / name
        self._candidate(path)  # Every child, not only a search/list root, is authorized.
        if os.name == "nt":
            with _win_handle(path, read=read, create=create, directory=directory,
                             update=update) as (handle, info):
                if resume_identity is not None and _identity(info) != tuple(resume_identity):
                    raise WorkspacePathError("Staging file identity changed")
                if read or create or update:
                    import ctypes
                    import msvcrt
                    # Keep the validated native handle owned by its context; the
                    # duplicate CRT descriptor can be closed independently.
                    api = _windows()
                    duplicate = ctypes.c_void_p()
                    duplicate_handle = api.DuplicateHandle
                    duplicate_handle.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong,
                        ctypes.c_int, ctypes.c_ulong]
                    duplicate_handle.restype = ctypes.c_int
                    process = ctypes.c_void_p(-1)
                    if not duplicate_handle(process, handle, process, ctypes.byref(duplicate), 0, False, 2):
                        raise ctypes.WinError(ctypes.get_last_error())
                    try:
                        fd = msvcrt.open_osfhandle(duplicate.value, os.O_BINARY | (os.O_RDWR if update else os.O_WRONLY if create else os.O_RDONLY))
                    except BaseException:
                        api.CloseHandle(duplicate)
                        raise
                    with os.fdopen(fd, "r+b" if update else "wb" if create else "rb") as stream:
                        yield stream, info
                else:
                    yield None, info
        else:
            flags = ((os.O_RDWR if update else os.O_WRONLY) | os.O_CREAT | os.O_EXCL if create else
                     os.O_RDWR if update else os.O_RDONLY if read else getattr(os, "O_PATH", os.O_RDONLY))
            flags |= os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | os.O_NONBLOCK
            fd = os.open(name, flags, 0o600, dir_fd=parent.fd)
            try:
                info = _plain(os.fstat(fd), directory=directory)
                if resume_identity is not None and _identity(info) != tuple(resume_identity):
                    raise WorkspacePathError("Staging file identity changed")
                if read or create or update:
                    with os.fdopen(fd, "r+b" if update else "wb" if create else "rb", closefd=False) as stream:
                        yield stream, info
                else:
                    yield None, info
            finally:
                os.close(fd)

    def _read_at(self, parent, name, limit):
        with self._file(parent, name, read=True, directory=False) as (stream, info):
            if info.st_size > limit:
                raise WorkspacePathError("file too large")
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise WorkspacePathError("file too large")
            return data

    def _replace_at(self, parent, name, data):
        # Inspect the current target, but never mutate its inode. If a local
        # process races in a hard link afterwards, replacement removes only that
        # directory entry and cannot truncate the linked outside file.
        mode = None
        try:
            with self._file(parent, name, directory=False) as (_, current):
                mode = stat.S_IMODE(current.st_mode)
        except FileNotFoundError:
            pass
        temporary = ".blazar-write-" + secrets.token_hex(16) + ".tmp"
        created = False
        try:
            with self._file(parent, temporary, create=True, directory=False) as (stream, _):
                created = True
                try:
                    stream.write(data)
                    stream.flush()
                    if mode is not None and os.name != "nt":
                        os.fchmod(stream.fileno(), mode)
                    os.fsync(stream.fileno())
                    if os.name == "nt":
                        # Path-based MoveFileEx/os.replace reopens the parent for
                        # write and conflicts with its anti-reparse sharing pin.
                        # Keep that protection: use the captured parent handle.
                        _win_replace(parent.fd, stream, name)
                        created = False
                except BaseException:
                    if os.name == "nt":
                        import msvcrt
                        _win_dispose(msvcrt.get_osfhandle(stream.fileno()))
                        created = False
                    raise
            if os.name == "nt":
                return
            with self._file(parent, temporary, directory=False):
                pass
            os.replace(temporary, name, src_dir_fd=parent.fd, dst_dir_fd=parent.fd)
            created = False
        finally:
            if created and os.name != "nt":
                try:
                    os.unlink(temporary, dir_fd=parent.fd)
                except FileNotFoundError:
                    pass

    def read(self, value, *, max_bytes):
        path, root = self._candidate(value)
        if path == root.path:
            raise WorkspacePathError("not a file")
        with self._directory(path.parent, root) as parent:
            data = self._read_at(parent, path.name, max_bytes)
        return {"ok": True, "path": str(path), "content": data.decode("utf-8", errors="replace")}

    def write(self, value, content, *, max_bytes):
        data = str(content).encode("utf-8")
        if len(data) > max_bytes:
            raise WorkspacePathError("content too large")
        path, root = self._candidate(value)
        if path == root.path:
            raise WorkspacePathError("not a file")
        with self._lock, self._directory(path.parent, root, create=True) as parent:
            self._replace_at(parent, path.name, data)
        return {"ok": True, "path": str(path), "bytes": len(data)}

    def patch(self, value, old, new, *, max_read_bytes, max_write_bytes):
        if not isinstance(old, str) or not isinstance(new, str):
            raise WorkspacePathError("old and new must be strings")
        path, root = self._candidate(value)
        if path == root.path:
            raise WorkspacePathError("not a file")
        with self._lock, self._directory(path.parent, root) as parent:
            text = self._read_at(parent, path.name, max_read_bytes).decode("utf-8", errors="replace")
            count = text.count(old)
            if count != 1:
                raise WorkspacePathError(f"expected exactly 1 match, found {count}")
            data = text.replace(old, new, 1).encode("utf-8")
            if len(data) > max_write_bytes:
                raise WorkspacePathError("content too large")
            self._replace_at(parent, path.name, data)
        return {"ok": True, "path": str(path), "replaced": 1}

    def info(self, value):
        path, root = self._candidate(value)
        if path == root.path:
            with self._directory(path, root) as parent:
                info = parent.info
        else:
            with self._directory(path.parent, root) as parent, self._file(parent, path.name) as (_, info):
                pass
        return {"ok": True, "path": str(path), "is_dir": stat.S_ISDIR(info.st_mode),
                "size": info.st_size,
                "modified": datetime.fromtimestamp(info.st_mtime, timezone.utc).isoformat()}

    @staticmethod
    def _pattern(value):
        if (not isinstance(value, str) or not value or len(value) > 256
                or value.startswith(("/", "\\")) or ":" in value
                or any(ord(c) < 32 for c in value)):
            raise WorkspacePathError("relative glob pattern required")
        parts = value.replace("\\", "/").split("/")
        if (len(parts) > MAX_DEPTH or any(part in ("", ".", "..") or part.endswith((".", " "))
                or ("**" in part and part != "**") for part in parts)):
            raise WorkspacePathError("traversing or invalid glob pattern denied")
        return tuple(["**", *parts])

    @staticmethod
    def _matches(parts, pattern):
        @lru_cache(maxsize=None)
        def match(i, j):
            if j == len(pattern):
                return i == len(parts)
            if pattern[j] == "**":
                return match(i, j + 1) or (i < len(parts) and match(i + 1, j))
            return (i < len(parts) and fnmatch.fnmatchcase(os.path.normcase(parts[i]),
                    os.path.normcase(pattern[j])) and match(i + 1, j + 1))
        return match(0, 0)

    def _scan(self, value, *, pattern=None, limit=500, visit_limit=MAX_VISITS,
              max_depth=MAX_DEPTH, seconds=MAX_SCAN_SECONDS):
        path, root = self._candidate(value)
        pending, result = [(path, 0)], []
        visited, skipped, truncated = 0, 0, False
        deadline = time.monotonic() + seconds
        while pending:
            if visited >= visit_limit or time.monotonic() >= deadline:
                truncated = True
                break
            directory, depth = pending.pop()
            try:
                with self._directory(directory, root) as parent:
                    with os.scandir(parent.path if os.name == "nt" else parent.fd) as entries:
                        for entry in entries:
                            if visited >= visit_limit or time.monotonic() >= deadline:
                                truncated = True
                                break
                            visited += 1
                            try:
                                with self._file(parent, entry.name) as (_, info):
                                    child = directory / entry.name
                                    is_dir = stat.S_ISDIR(info.st_mode)
                                    if pattern is None:
                                        result.append({"name": entry.name, "type": "dir" if is_dir else "file",
                                                       "size": None if is_dir else info.st_size})
                                    else:
                                        if self._matches(child.relative_to(path).parts, pattern):
                                            result.append(str(child))
                                        if is_dir:
                                            if depth >= max_depth or len(pending) >= visit_limit:
                                                truncated = True
                                            else:
                                                pending.append((child, depth + 1))
                            except (OSError, WorkspacePathError):
                                skipped += 1
                            if pattern is not None and len(result) >= limit:
                                truncated = True
                                break
            except (OSError, WorkspacePathError):
                if directory == path:
                    raise
                skipped += 1
            if pattern is None or (pattern is not None and len(result) >= limit):
                break
        if pattern is None:
            result.sort(key=lambda item: (item["type"] != "dir", item["name"].lower()))
            truncated = truncated or len(result) > limit
        return result[:limit], truncated, visited, skipped

    def list(self, value):
        path, _ = self._candidate(value)
        items, truncated, visited, skipped = self._scan(path)
        return {"ok": True, "path": str(path), "items": items, "truncated": truncated,
                "visited": visited, "skipped": skipped}

    def search(self, value, pattern):
        glob = self._pattern(pattern)  # Validate before any filesystem traversal.
        path, _ = self._candidate(value)
        hits, truncated, visited, skipped = self._scan(path, pattern=glob, limit=200)
        return {"ok": True, "root": str(path), "pattern": pattern, "hits": hits,
                "truncated": truncated, "visited": visited, "skipped": skipped}
