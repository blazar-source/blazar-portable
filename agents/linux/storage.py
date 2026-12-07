"""Private POSIX state, directory descriptors and process identity.

No production credentials or host paths are embedded here. An operator's shell
still has the ordinary OS account's permissions; this is not an OS sandbox.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat


def canonical(value):
    if not isinstance(value, (str, Path)):
        raise ValueError("absolute local path required")
    text = str(value)
    if (not text.startswith("/") or text.startswith("//") or "\\" in text
            or any(ord(c) < 32 for c in text) or any(p in {".", ".."} for p in text.split("/"))):
        raise ValueError("absolute local path without links/traversal required")
    return Path(text)


def open_directory(value):
    path = canonical(value)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _leaf(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", name) or name in {".", ".."}:
        raise ValueError("invalid state entry name")
    return name


def _private(info, *, directory=False):
    correct_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    if not correct_type or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("state must be private, owned and free of links")
    return info


class StateDirectory:
    def __init__(self, path, *, expected=None):
        self.path = canonical(path)
        self.fd = open_directory(self.path)
        try:
            info = _private(os.fstat(self.fd), directory=True)
            self.identity = (info.st_dev, info.st_ino)
            if expected is not None and self.identity != tuple(expected):
                raise ValueError("state directory identity changed")
        except BaseException:
            os.close(self.fd)
            self.fd = -1
            raise

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def assert_current(self):
        fd = open_directory(self.path)
        try:
            info = _private(os.fstat(fd), directory=True)
            if (info.st_dev, info.st_ino) != self.identity:
                raise ValueError("state directory identity changed")
        finally:
            os.close(fd)

    def child(self, name, *, create=False, exclusive=False):
        name = _leaf(name)
        self.assert_current()
        if create:
            try:
                os.mkdir(name, mode=0o700, dir_fd=self.fd)
                os.fsync(self.fd)
            except FileExistsError:
                if exclusive:
                    raise
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.fd)
        try:
            info = _private(os.fstat(fd), directory=True)
            result = StateDirectory(self.path / name, expected=(info.st_dev, info.st_ino))
        finally:
            os.close(fd)
        return result

    def read(self, name, limit=2_000_000):
        self.assert_current()
        fd = os.open(_leaf(name), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=self.fd)
        try:
            info = _private(os.fstat(fd))
            if info.st_size > limit:
                raise ValueError("state file too large")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(limit + 1)
            if len(data) > limit:
                raise ValueError("state file too large")
            return data
        finally:
            os.close(fd)

    def json(self, name):
        value = json.loads(self.read(name))
        if not isinstance(value, dict):
            raise ValueError("state record must be an object")
        return value

    def write(self, name, data, *, exclusive=False):
        name = _leaf(name)
        if not isinstance(data, bytes) or len(data) > 2_000_000:
            raise ValueError("invalid state payload")
        self.assert_current()
        if exclusive:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=self.fd)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data); stream.flush(); os.fsync(stream.fileno())
            os.fsync(self.fd)
            return
        try:
            _private(os.stat(name, dir_fd=self.fd, follow_symlinks=False))
        except FileNotFoundError:
            pass
        temp = ".state-" + secrets.token_hex(16)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=self.fd)
        try:
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(data); stream.flush(); os.fsync(fd)
            os.replace(temp, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
            os.fsync(self.fd)
        finally:
            os.close(fd)
            try:
                os.unlink(temp, dir_fd=self.fd)
            except FileNotFoundError:
                pass

    def write_json(self, name, value, **kwargs):
        self.write(name, (json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n").encode(), **kwargs)

    def log_fd(self, name):
        self.assert_current()
        return os.open(_leaf(name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=self.fd)

    @contextmanager
    def lock(self, name="operation.lock"):
        self.assert_current()
        fd = os.open(_leaf(name), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600, dir_fd=self.fd)
        try:
            _private(os.fstat(fd))
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)

    def names(self):
        self.assert_current()
        return os.listdir(self.fd)


def _process_snapshot(pid):
    if type(pid) is not int or pid < 2:
        raise ValueError("invalid process identity")
    path = Path("/proc") / str(pid)
    info = path.stat()
    if info.st_uid != os.getuid():
        raise ValueError("process belongs to another user")
    raw = (path / "stat").read_text()
    # comm may contain spaces and parentheses: fields after the final ')' are fixed.
    fields = raw[raw.rfind(")") + 2:].split()
    return {"pid": pid, "start_ticks": fields[19],
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "uid": info.st_uid}, fields[0]


def process_identity(pid):
    return _process_snapshot(pid)[0]


def process_alive(identity, *, include_zombie=True):
    """Match identity; retained child zombies are useful only for group cleanup."""
    try:
        if not isinstance(identity, dict):
            return False
        observed, state = _process_snapshot(identity.get("pid"))
        return observed == identity and (include_zombie or state not in {"Z", "X"})
    except (OSError, ValueError, IndexError):
        return False


def signal_exact(identity, sig):
    """No PID-only fallback: keep the pidfd while checking the recorded identity."""
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise ValueError("pidfd support required for verified cancellation")
    if not isinstance(identity, dict) or type(identity.get("pid")) is not int:
        raise ValueError("process identity missing; outcome unknown")
    fd = os.pidfd_open(identity["pid"], 0)
    try:
        if not process_alive(identity):
            raise ValueError("process identity changed; cancellation refused")
        signal.pidfd_send_signal(fd, sig)
    finally:
        os.close(fd)


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
