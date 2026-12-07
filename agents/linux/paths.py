"""Linux file API, using the reviewed POSIX handle-bound WorkspacePaths core."""
from __future__ import annotations

from contextlib import contextmanager
import ctypes
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat

from agents.windows.workspace_paths import WorkspacePaths, WorkspacePathError
from agents.linux.storage import canonical


MAX_READ = 1_000_000
MAX_WRITE = 5_000_000
DENY = (
    r"(?:^|/)(?:\.ssh|\.aws|\.azure|\.gnupg|\.kube|\.git|secrets)(?:/|$)",
    r"(?:^|/)\.config/(?:gcloud|google-chrome(?:-beta|-unstable)?|chromium|microsoft-edge)(?:/|$)",
    r"(?:^|/)\.mozilla/firefox(?:/|$)",
    r"(?:^|/)(?:\.env(?:\.[^/]*)?|token\.txt|agent\.token|am02\.token|credentials\.json|\.git-credentials)$",
    r"(?:^|/)\.codex/auth\.json$",
    r"(?:^|/)(?:\.netrc|\.npmrc|\.pypirc|id_rsa|id_ed25519|[^/]*\.token|credentials[^/]*|[^/]*\.(?:pem|key|p12|pfx|kdbx))$",
    r"(?:^|/)\.docker/config\.json$",
)


class WorkspaceConflict(WorkspacePathError):
    def __init__(self, message, *, recovery_path=None):
        super().__init__(message)
        self.recovery_path = recovery_path


def rename_noreplace(source_fd, source_name, target_fd, target_name):
    """One atomic namespace change; a new concurrent entry is never replaced."""
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    if rename is None:
        raise WorkspacePathError("atomic no-clobber rename requires renameat2")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(source_fd, os.fsencode(source_name), target_fd, os.fsencode(target_name), 1):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def same_file(left, right):
    return (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)


def validate_roots(roots, runtime):
    if not isinstance(roots, list) or not 1 <= len(roots) <= 20:
        raise ValueError("choose one to twenty explicit workspace folders")
    base = canonical(runtime)
    home = Path.home()
    protected = (Path("/etc"), Path("/proc"), Path("/sys"), Path("/dev"), Path("/usr"),
                 Path("/boot"), Path("/run"), Path("/bin"), Path("/sbin"), Path("/lib"), Path("/lib64"))
    normalized = []
    for value in roots:
        path = canonical(value)
        if (path in {Path("/"), Path("/home"), home, Path("/tmp"), Path("/var"), Path("/opt")}
                or path == base or path in base.parents or base in path.parents
                or any(path == p or p in path.parents for p in protected)
                or any(re.search(pattern, str(path), re.I) for pattern in DENY)):
            raise ValueError("workspace overlaps protected or runtime folders")
        if str(path) in normalized:
            raise ValueError("duplicate workspace root")
        # The shared core rejects all ancestor links and captures root identity.
        WorkspacePaths([str(path)], DENY)
        normalized.append(str(path))
    return normalized


class LinuxPaths(WorkspacePaths):
    def __init__(self, roots, runtime, *, identities=None):
        roots = validate_roots(roots, runtime)
        self.runtime = canonical(runtime)
        super().__init__(roots, DENY)
        if identities is not None and self.identities() != identities:
            raise WorkspacePathError("workspace identity changed since preparation")

    def identities(self):
        return {str(r.path): list(r.identity) for r in self._roots}

    @contextmanager
    def cwd(self, value=None):
        value = value or str(self._roots[0].path)
        path, root = self._candidate(value)
        with self._directory(path, root) as directory:
            yield str(path), directory.fd

    def read_bytes(self, value, limit=MAX_READ):
        path, root = self._candidate(value)
        if path == root.path:
            raise WorkspacePathError("file required")
        with self._directory(path.parent, root) as parent:
            return self._read_at(parent, path.name, limit)

    def snapshot(self, value):
        data = self.read_bytes(value)
        if b"\x00" in data:
            raise WorkspacePathError("UTF-8 text file required")
        content = data.decode("utf-8", "strict")
        return {"ok": True, "path": str(value), "content": content, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}

    def _retire(self, parent, name):
        retired = ".blazar-retired-" + secrets.token_hex(16) + ".bak"
        rename_noreplace(parent.fd, name, parent.fd, retired)
        return retired

    def _recover(self, parent, retired, name):
        """Restore only into an empty original name; preserve every contender."""
        try:
            rename_noreplace(parent.fd, retired, parent.fd, name)
        except OSError:
            return str(parent.path / retired)
        try:
            os.fsync(parent.fd)
        except OSError:
            return str(parent.path / name)
        return None

    def _verify_publication(self, parent, name, expected):
        # The stage descriptor remains open across publication. A pathname
        # identity check before rename alone cannot prevent source retargeting.
        with self._file(parent, name, directory=False) as (_, actual):
            if not same_file(actual, expected):
                raise WorkspacePathError("published entry identity changed; preserved")

    def _replace_at(self, parent, name, data):
        """Explicit /fs/write replacement without unsafe pathname cleanup."""
        mode = None
        try:
            with self._file(parent, name, directory=False) as (_, current):
                mode = stat.S_IMODE(current.st_mode)
        except FileNotFoundError:
            pass
        temporary = ".blazar-write-" + secrets.token_hex(16) + ".tmp"
        staged_info = None
        attempted = published = False
        try:
            with self._file(parent, temporary, create=True, directory=False) as (stream, staged_info):
                stream.write(data); stream.flush()
                if mode is not None:
                    os.fchmod(stream.fileno(), mode)
                os.fsync(stream.fileno())
                attempted = True
                os.replace(temporary, name, src_dir_fd=parent.fd, dst_dir_fd=parent.fd)
                published = True
                self._verify_publication(parent, name, staged_info)
                os.fsync(parent.fd)
        except (OSError, ValueError) as error:
            # Linux has no unlink-if-inode-matches primitive. An intervening
            # entry must never be removed by cleanup after a stat/fstat check.
            recovery = str(parent.path / (name if published else temporary)) if staged_info is not None else None
            conflict = WorkspaceConflict("write interrupted; inspect preserved file/stage", recovery_path=recovery)
            conflict.outcome_unknown = attempted
            raise conflict from error

    def replace(self, value, content, *, expected=None, create=False):
        if not isinstance(content, str):
            raise WorkspacePathError("content must be text")
        data = content.encode()
        if len(data) > MAX_WRITE:
            raise WorkspacePathError("content too large")
        path, root = self._candidate(value)
        if path == root.path:
            raise WorkspacePathError("file required")
        with self._lock, self._directory(path.parent, root, create=create) as parent:
            before_info = None
            try:
                with self._file(parent, path.name, read=True, directory=False) as (stream, before_info):
                    before = stream.read(MAX_READ + 1)
                    if len(before) > MAX_READ:
                        raise WorkspacePathError("file too large")
            except FileNotFoundError:
                if not create:
                    raise
                before = None
            if before is None:
                if expected not in (None, ""):
                    raise WorkspacePathError("sha256_conflict")
            elif create or not isinstance(expected, str) or hashlib.sha256(before).hexdigest() != expected:
                raise WorkspacePathError("sha256_conflict")
            if before is None:
                temporary = ".blazar-create-" + secrets.token_hex(16)
                staged_info = None
                attempted = published = False
                try:
                    with self._file(parent, temporary, create=True, directory=False) as (stream, staged_info):
                        stream.write(data); stream.flush(); os.fsync(stream.fileno())
                        # Atomic create must never overwrite an intervening file.
                        attempted = True
                        rename_noreplace(parent.fd, temporary, parent.fd, path.name)
                        published = True
                        self._verify_publication(parent, path.name, staged_info)
                        os.fsync(parent.fd)
                except (OSError, ValueError) as error:
                    recovery = str(parent.path / (path.name if published else temporary)) if staged_info is not None else None
                    conflict = WorkspaceConflict("create interrupted; concurrent file/stage preserved", recovery_path=recovery)
                    conflict.outcome_unknown = published or (attempted and not isinstance(error, FileExistsError))
                    raise conflict from error
            else:
                # Linux has no hash-conditional rename. Claim the exact old
                # entry by retirement, validate the captured entry, then publish
                # ONLY into an empty original name. A concurrent replacement
                # is restored or kept separately; never overwritten or deleted.
                temporary = ".blazar-guarded-" + secrets.token_hex(16)
                retired, staged_info = None, None
                attempted = published = False
                try:
                    with self._file(parent, temporary, create=True, directory=False) as (stream, staged_info):
                        stream.write(data); stream.flush()
                        os.fchmod(stream.fileno(), stat.S_IMODE(before_info.st_mode))
                        os.fsync(stream.fileno())
                        retired = self._retire(parent, path.name)
                        os.fsync(parent.fd)
                        with self._file(parent, retired, read=True, directory=False) as (previous, captured):
                            captured_data = previous.read(MAX_READ + 1)
                            if not same_file(captured, before_info) or hashlib.sha256(captured_data).hexdigest() != expected:
                                raise WorkspaceConflict("sha256_conflict: target changed before retirement")
                        attempted = True
                        rename_noreplace(parent.fd, temporary, parent.fd, path.name)
                        published = True
                        self._verify_publication(parent, path.name, staged_info)
                        os.fsync(parent.fd)
                except (OSError, ValueError) as error:
                    recovery = self._recover(parent, retired, path.name) if retired is not None and not published else str(parent.path / retired) if retired else None
                    if recovery is None and staged_info is not None and not published:
                        recovery = str(parent.path / temporary)
                    conflict = WorkspaceConflict("guarded update interrupted; concurrent files preserved", recovery_path=recovery)
                    conflict.outcome_unknown = published or (attempted and not isinstance(error, FileExistsError))
                    raise conflict from error
                # Keep the original inode: an already-open local editor may
                # still write to it after retirement. Owner archival is explicit.
                recovery_path = str(parent.path / retired)
        result = {"ok": True, "path": str(path), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        if before is not None:
            result["recovery_path"] = recovery_path
            result["recovery_retained"] = True
        return result, before

    def delete(self, value, *, expected=None):
        path, root = self._candidate(value)
        if path == root.path:
            raise WorkspacePathError("workspace root deletion denied")
        with self._lock, self._directory(path.parent, root) as parent:
            with self._file(parent, path.name) as (_, info):
                if expected is not None:
                    raw = self._read_at(parent, path.name, MAX_READ)
                    if hashlib.sha256(raw).hexdigest() != expected:
                        raise WorkspacePathError("sha256_conflict")
            retired = self._retire(parent, path.name)
            try:
                os.fsync(parent.fd)
                with self._file(parent, retired) as (_, captured):
                    if not same_file(captured, info):
                        raise WorkspaceConflict("delete conflict: target changed before retirement")
                    if stat.S_ISDIR(captured.st_mode):
                        with self._directory(parent.path / retired, root) as directory:
                            if os.listdir(directory.fd):
                                raise WorkspacePathError("only empty directories can be deleted")
                    elif expected is not None and hashlib.sha256(self._read_at(parent, retired, MAX_READ)).hexdigest() != expected:
                        raise WorkspaceConflict("sha256_conflict")
            except (OSError, ValueError) as error:
                recovery = self._recover(parent, retired, path.name)
                raise WorkspaceConflict("delete refused; concurrent files preserved", recovery_path=recovery) from error
        return {"ok": True, "deleted": str(path), "recovery_retained": True,
                "recovery_path": str(parent.path / retired)}

    def move(self, src, dst):
        source, sr = self._candidate(src)
        target, tr = self._candidate(dst)
        if source == sr.path or target == tr.path:
            raise WorkspacePathError("workspace roots cannot be moved")
        with self._lock, self._directory(source.parent, sr) as sp, self._directory(target.parent, tr) as tp:
            # Keep the original inode open through publication. Validating a
            # retired pathname and closing it before rename permits a different
            # entry to be moved and incorrectly acknowledged as our original.
            with self._file(sp, source.name, directory=False) as (_, before):
                retired = self._retire(sp, source.name)
                attempted = published = False
                try:
                    os.fsync(sp.fd)
                    with self._file(sp, retired, directory=False) as (_, captured):
                        if not same_file(before, captured):
                            raise WorkspaceConflict("move conflict: source changed before retirement")
                        attempted = True
                        rename_noreplace(sp.fd, retired, tp.fd, target.name)
                        published = True
                        self._verify_publication(tp, target.name, before)
                        os.fsync(sp.fd); os.fsync(tp.fd)
                except (OSError, ValueError) as error:
                    recovery = str(target) if published else self._recover(sp, retired, source.name)
                    conflict = WorkspaceConflict("move interrupted; concurrent files preserved", recovery_path=recovery)
                    conflict.outcome_unknown = published or (attempted and not isinstance(error, FileExistsError))
                    raise conflict from error
        return {"ok": True, "src": str(source), "dst": str(target)}
