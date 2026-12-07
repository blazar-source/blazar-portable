"""Bounded private Git snapshots and guarded publication of explicit mutations.

Original config, index, worktree and refs are never downstream command inputs.
The detached worker retains this context through process exit and publication.
Only serializable source identities enter the job request. The original index
is never written; a concurrent git add therefore remains intact.
"""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import zlib

from agents.linux.paths import rename_noreplace
from agents.linux.storage import StateDirectory


_CONFIG_KEYS = re.compile(
    r"(?:core\.(?:repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|precomposeunicode|symlinks)"
    r"|user\.(?:name|email)|remote\..+\.(?:url|pushurl|fetch|prune|tagopt)"
    r"|branch\..+\.(?:remote|merge|rebase|vscode-merge-base)|extensions\.objectformat)\Z")
_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_IDENTITY_KEYS = {"repository", "git", "objects", "config_sha256", "state_sha256"}
OUTPUT_LIMIT = 2_000_000
INDEX_LIMIT = 16_000_000
OBJECT_TOTAL_LIMIT = 512_000_000
OBJECT_FILE_LIMIT = 256_000_000
OBJECT_COUNT_LIMIT = 100_000
WORKTREE_FILE_LIMIT = 16_000_000
WORKTREE_TOTAL_LIMIT = 64_000_000
TRACKED_LIMIT = 10_000
GIT_MEMORY_KIB = 1_048_576
PUBLICATION_LIMIT = WORKTREE_TOTAL_LIMIT + 8_000_000


def limits():
    return {"object_bytes": OBJECT_TOTAL_LIMIT, "object_file_bytes": OBJECT_FILE_LIMIT,
            "object_files": OBJECT_COUNT_LIMIT, "tracked_files": TRACKED_LIMIT,
            "worktree_file_bytes": WORKTREE_FILE_LIMIT, "worktree_bytes": WORKTREE_TOTAL_LIMIT,
            "index_bytes": INDEX_LIMIT, "publication_bytes": PUBLICATION_LIMIT,
            "validation_output_bytes": OUTPUT_LIMIT, "object_copy_seconds": 30,
            "git_cpu_seconds": 30, "git_memory_kib": GIT_MEMORY_KIB,
            "untracked_contents_copied": False}


class GitSnapshotError(ValueError):
    code = "git_snapshot_refused"
    safe_message = True

    def __init__(self, message):
        super().__init__(message)
        self.git_limits = limits()


class GitPublicationError(ValueError):
    code = "git_publication_unverified"
    safe_message = True

    def __init__(self, message, *, recovery_path=None):
        super().__init__(message)
        self.recovery_path = recovery_path
        self.outcome_unknown = True
        self.retry_safe = False


class _PublicationStopped(Exception):
    """The final publication decision stopped before its first ref effect."""
    def __init__(self, reason):
        self.reason = reason


def _publication_gate(callback):
    stopped = callback() if callback is not None else None
    if stopped is not None and stopped not in {"cancelled", "timed_out"}:
        raise GitSnapshotError("invalid publication gate result")
    return stopped


def _identity(fd):
    info = os.fstat(fd)
    return [info.st_dev, info.st_ino]


def _trusted_metadata(fd, *, directory=False):
    value = os.fstat(fd)
    if (not (stat.S_ISDIR(value.st_mode) if directory else stat.S_ISREG(value.st_mode))
            or value.st_uid != os.getuid() or value.st_mode & 0o022
            or not directory and value.st_nlink != 1):
        raise GitSnapshotError("Git metadata must be owned and not writable by other accounts")
    return value


def _stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def _file(parent, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    try:
        info = _trusted_metadata(fd)
        if info.st_size > limit:
            raise GitSnapshotError("Git metadata exceeds supported size")
        chunks, size = [], 0
        while True:
            data = os.read(fd, min(65536, limit + 1 - size))
            if not data:
                break
            chunks.append(data); size += len(data)
            if size > limit:
                raise GitSnapshotError("Git metadata exceeds supported size")
        if _stamp(info) != _stamp(os.fstat(fd)):
            raise GitSnapshotError("Git metadata changed while copying")
        yield fd, b"".join(chunks)
    finally:
        os.close(fd)


def _read(parent, name, limit, *, optional=False):
    try:
        with _file(parent, name, limit) as (_, data):
            return data
    except FileNotFoundError:
        if not optional:
            raise
        return None


@contextmanager
def _directory(parent, parts, *, create=False):
    with ExitStack() as stack:
        fd = parent
        for part in parts:
            if not part or part in {".", ".."} or "/" in part or "\\" in part:
                raise GitSnapshotError("invalid Git metadata directory")
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                    os.fsync(fd)
                except FileExistsError:
                    pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            stack.callback(os.close, child)
            _trusted_metadata(child, directory=True)
            fd = child
        yield fd


def _environment():
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GIT_", "BLAZAR_")) and key not in {"BASH_ENV", "ENV", "CDPATH"}}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null",
               GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0", GIT_ATTR_NOSYSTEM="1",
               GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1")
    return env


def _operation(value):
    if not isinstance(value, dict):
        raise GitSnapshotError("Git operation required")
    action = value.get("action")
    expected = {"status": {"action", "repo"}, "diff": {"action", "repo"},
                "log": {"action", "repo", "limit"}, "branch-list": {"action", "repo"},
                "branch-create": {"action", "repo", "name"}, "commit": {"action", "repo", "message"}}
    if action not in expected or set(value) - {"identity"} != expected[action]:
        raise GitSnapshotError("invalid Git operation fields")
    result = {key: item for key, item in value.items() if key != "identity"}
    if action == "log" and (type(value["limit"]) is not int or not 1 <= value["limit"] <= 100):
        raise GitSnapshotError("invalid Git log limit")
    if action == "branch-create":
        name = value["name"]
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./-]{0,100}", name)
                or ".." in name or name.endswith(("/", ".", ".lock"))):
            raise GitSnapshotError("invalid branch name")
    if action == "commit" and (not isinstance(value["message"], str)
            or not value["message"].strip() or len(value["message"]) > 8000):
        raise GitSnapshotError("commit message required")
    return result


def _ref_name(value):
    if (not isinstance(value, str) or not value.startswith("refs/") or len(value) > 1024
            or "\\" in value or ".." in value or "@{" in value
            or any(ord(char) < 33 or char in "~^:?*[" for char in value)
            or any(not part or part.startswith(".") or part.endswith((".", ".lock")) for part in value.split("/"))):
        raise GitSnapshotError("unsupported Git reference")
    return value


def _packed(data):
    result = {}
    for line in (data or b"").decode("utf-8", "strict").splitlines():
        if line.startswith(("#", "^")):
            continue
        oid, name = line.split(" ", 1)
        if not _OID.fullmatch(oid) or _ref_name(name) in result:
            raise GitSnapshotError("invalid packed Git references")
        result[name] = oid
    return result


def _head(metadata):
    raw = metadata["HEAD"].decode("utf-8", "strict").strip()
    if raw.startswith("ref: "):
        ref = _ref_name(raw[5:])
        value = metadata.get(ref)
        oid = value.decode("ascii", "strict").strip() if value is not None else _packed(metadata.get("packed-refs")).get(ref)
        if oid is not None and not _OID.fullmatch(oid):
            raise GitSnapshotError("unsupported symbolic or invalid Git branch")
        return ref, oid
    if not _OID.fullmatch(raw):
        raise GitSnapshotError("invalid Git HEAD")
    return None, raw


def _metadata(git_fd):
    result = {name: _read(git_fd, name, limit, optional=optional) for name, limit, optional in (
        ("HEAD", 2048, False), ("config", 65536, False), ("index", INDEX_LIMIT, True),
        ("packed-refs", 2_000_000, True), ("shallow", 1_000_000, True))}
    def refs(fd, prefix):
        for name in sorted(os.listdir(fd)):
            rel = prefix + "/" + name
            _ref_name(rel)
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                with _directory(fd, [name]) as child:
                    refs(child, rel)
            elif stat.S_ISREG(info.st_mode):
                if len(result) >= TRACKED_LIMIT:
                    raise GitSnapshotError("Git reference count exceeds supported limit")
                result[rel] = _read(fd, name, 2048)
            else:
                raise GitSnapshotError("Git references must not contain links")
    try:
        with _directory(git_fd, ["refs"]) as fd:
            refs(fd, "refs")
    except FileNotFoundError:
        pass
    _head(result)
    return result


@contextmanager
def repository(paths, repo, *, expected=None):
    executable = shutil.which("git")
    if not executable:
        raise GitSnapshotError("Git executable unavailable")
    with paths.cwd(repo) as (cwd, cwd_fd), _directory(cwd_fd, [".git"]) as git_fd:
        try:
            os.stat("commondir", dir_fd=git_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise GitSnapshotError("external Git common/object directories are unsupported")
        metadata = _metadata(git_fd)
        keys = subprocess.run([executable, "config", "--file", "-", "--no-includes", "--name-only", "--list", "--null"],
                              input=metadata["config"], capture_output=True, timeout=5, cwd="/", env=_environment())
        if keys.returncode or any(not _CONFIG_KEYS.fullmatch(key.decode("utf-8", "strict").lower())
                                  for key in keys.stdout.split(b"\0") if key):
            raise GitSnapshotError("Git local config requires owner review; filters, includes and executable options are denied")
        with _directory(git_fd, ["objects"]) as objects_fd:
            try:
                with _directory(objects_fd, ["info"]) as info_fd:
                    try:
                        os.stat("alternates", dir_fd=info_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        raise GitSnapshotError("external Git common/object directories are unsupported")
            except FileNotFoundError:
                pass
            state = {name: hashlib.sha256(data).hexdigest() if data is not None else None for name, data in metadata.items()}
            identity = {"repository": _identity(cwd_fd), "git": _identity(git_fd), "objects": _identity(objects_fd),
                        "config_sha256": state["config"],
                        "state_sha256": hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()}
            if expected is not None and (not isinstance(expected, dict) or set(expected) != _IDENTITY_KEYS or expected != identity):
                raise GitSnapshotError("Git repository identity or config changed since request preparation")
            yield {"repo": cwd, "repo_fd": cwd_fd, "git_fd": git_fd, "objects_fd": objects_fd,
                   "executable": executable, "metadata": metadata, "identity": identity}


def prepare(value, paths):
    operation = _operation(value)
    with repository(paths, operation["repo"]) as opened:
        operation["repo"] = opened["repo"]
        return {**operation, "identity": opened["identity"]}


def semantic_operation(value):
    """Validate a repeated operation without reading a changed Git repository."""
    return _operation(value)


def _run(opened, args, *, limit=OUTPUT_LIMIT, timeout=20, input_bytes=None):
    # A regular unlinked stdin file avoids a pipe deadlock when cat-file emits
    # a large object before consuming the rest of a bounded batch request.
    source = tempfile.TemporaryFile() if input_bytes is not None else None
    try:
        if source is not None:
            if len(input_bytes) > OUTPUT_LIMIT:
                raise GitSnapshotError("Git validation input exceeds supported limit")
            source.write(input_bytes); source.seek(0)
        process = subprocess.Popen(opened["base"] + args, cwd=opened["cwd"], pass_fds=opened["pass_fds"], env=opened["env"],
                                   stdin=source if source is not None else subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   close_fds=True, start_new_session=True)
    finally:
        if source is not None:
            source.close()
    chunks = {"stdout": bytearray(), "stderr": bytearray()}
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            for name, stream in (("stdout", process.stdout), ("stderr", process.stderr)):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, name)
            while selector.get_map():
                if time.monotonic() >= deadline:
                    raise GitSnapshotError("Git snapshot validation timed out")
                for key, _ in selector.select(0.1):
                    data = os.read(key.fileobj.fileno(), 65536)
                    if not data:
                        selector.unregister(key.fileobj)
                        continue
                    chunks[key.data].extend(data)
                    if len(chunks[key.data]) > limit:
                        raise GitSnapshotError("Git snapshot validation exceeds supported output limit")
        if process.wait(timeout=max(0.1, deadline - time.monotonic())) != 0:
            raise GitSnapshotError("Git snapshot validation failed; unsupported or inconsistent repository")
        return bytes(chunks["stdout"])
    finally:
        if process.returncode is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
        process.stdout.close(); process.stderr.close()


def _copy_objects(original, destination):
    total = count = 0
    deadline = time.monotonic() + 30
    for directory in sorted(os.listdir(original)):
        if directory == "info":
            continue  # Alternate stores were rejected; commit graphs are optional caches.
        if directory != "pack" and not re.fullmatch(r"[0-9a-f]{2}", directory):
            raise GitSnapshotError("unsupported or busy Git object store")
        with _directory(original, [directory]) as source:
            target_dir = destination / directory
            target_dir.mkdir(mode=0o700)
            for name in sorted(os.listdir(source)):
                valid = (re.fullmatch(r"pack-[0-9a-f]{40}(?:[0-9a-f]{24})?\.(?:pack|idx|rev|bitmap|keep)", name)
                         if directory == "pack" else re.fullmatch(r"[0-9a-f]{38}(?:[0-9a-f]{24})?", name))
                if not valid:
                    raise GitSnapshotError("unsupported or busy Git object store")
                count += 1
                if count > OBJECT_COUNT_LIMIT:
                    raise GitSnapshotError("Git object count exceeds supported limit")
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=source)
                try:
                    before = _trusted_metadata(fd)
                    if before.st_size > OBJECT_FILE_LIMIT or total + before.st_size > OBJECT_TOTAL_LIMIT:
                        raise GitSnapshotError("Git object snapshot exceeds supported size limit")
                    with (target_dir / name).open("xb") as output:
                        copied_bytes = 0
                        while True:
                            if time.monotonic() > deadline:
                                raise GitSnapshotError("Git object snapshot exceeded its 30 second copy limit")
                            data = os.read(fd, 65536)
                            if not data:
                                break
                            copied_bytes += len(data); total += len(data)
                            if copied_bytes > OBJECT_FILE_LIMIT or total > OBJECT_TOTAL_LIMIT:
                                raise GitSnapshotError("Git object snapshot exceeds supported size limit")
                            output.write(data)
                    os.chmod(target_dir / name, 0o600)
                    if _stamp(before) != _stamp(os.fstat(fd)):
                        raise GitSnapshotError("Git object changed while copying")
                finally:
                    os.close(fd)


def _tracked(opened, paths):
    raw = _run(opened, ["ls-files", "--stage", "-z"])
    if raw and not raw.endswith(b"\0"):
        raise GitSnapshotError("incomplete Git index listing")
    entries = {}
    for item in raw.split(b"\0"):
        if not item:
            continue
        fields, name = item.split(b"\t", 1)
        mode, oid, stage = fields.decode("ascii").split(" ")
        name = name.decode("utf-8", "strict")
        if (mode not in {"100644", "100755"} or stage != "0" or not _OID.fullmatch(oid)
                or Path(name).is_absolute() or ".." in Path(name).parts or name in entries):
            raise GitSnapshotError("only resolved regular tracked Git files are supported")
        paths._candidate(str(Path(opened["repo"]) / name))
        entries[name] = mode
        if len(entries) > TRACKED_LIMIT:
            raise GitSnapshotError("tracked Git file count exceeds supported limit")
    return entries


def _worktree(opened, paths, entries, destination):
    total = 0
    for name in entries:
        path, root = paths._candidate(str(Path(opened["repo"]) / name))
        try:
            with paths._directory(path.parent, root) as parent:
                with paths._file(parent, path.name, read=True, directory=False) as (stream, before):
                    if before.st_size > WORKTREE_FILE_LIMIT:
                        raise GitSnapshotError("tracked Git file exceeds supported snapshot limit")
                    data = stream.read(WORKTREE_FILE_LIMIT + 1)
                    total += len(data)
                    if len(data) > WORKTREE_FILE_LIMIT or total > WORKTREE_TOTAL_LIMIT:
                        raise GitSnapshotError("tracked Git worktree snapshot exceeds supported size limit")
                    if _stamp(before) != _stamp(os.fstat(stream.fileno())):
                        raise GitSnapshotError("tracked Git file changed while copying")
                    target = destination / name
                    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    with target.open("xb") as output:
                        output.write(data)
                    target.chmod(0o700 if before.st_mode & 0o111 else 0o600)
        except FileNotFoundError:
            pass  # A missing tracked path is a real deletion in this snapshot.


def _same_repository(original):
    with _directory(original["repo_fd"], [".git"]) as git_fd:
        if _identity(git_fd) != original["identity"]["git"]:
            raise GitPublicationError("Git metadata path changed; publication refused")
        with _directory(git_fd, ["objects"]) as objects_fd:
            if _identity(objects_fd) != original["identity"]["objects"]:
                raise GitPublicationError("Git object store changed; publication refused")


def _publish_file(parent, name, expected, value, recovery, label, *, before_change=None):
    """Capture/validate the old entry, then publish only into an empty name."""
    stage_name, old_name = label + ".new", label + ".before"
    fd = os.open(stage_name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=recovery)
    try:
        with os.fdopen(fd, "wb", closefd=False) as output:
            output.write(value); output.flush(); os.fsync(fd)
        staged = _identity(fd)
        if expected is not None:
            with _file(parent, name, 2048) as (previous, actual):
                if actual != expected:
                    raise GitPublicationError("Git reference changed; publication refused")
                identity = _identity(previous)
                if before_change is not None:
                    before_change()
                rename_noreplace(parent, name, recovery, old_name)
                with _file(recovery, old_name, 2048) as (captured, data):
                    if _identity(captured) != identity or data != expected:
                        try:
                            rename_noreplace(recovery, old_name, parent, name)
                        except OSError:
                            pass
                        raise GitPublicationError("Git reference changed during capture; recovery retained")
        elif before_change is not None:
            before_change()
        try:
            rename_noreplace(recovery, stage_name, parent, name)
        except OSError:
            if expected is not None:
                try:
                    rename_noreplace(recovery, old_name, parent, name)
                except OSError:
                    pass
            raise
        with _file(parent, name, 2048) as (published, data):
            if _identity(published) != staged or data != value:
                raise GitPublicationError("Git reference publication identity unknown; recovery retained")
        os.fsync(parent); os.fsync(recovery)
    finally:
        os.close(fd)


def _object_data(compressed):
    decoder = zlib.decompressobj()
    data = decoder.decompress(compressed, WORKTREE_TOTAL_LIMIT + 1)
    if (len(data) > WORKTREE_TOTAL_LIMIT or not decoder.eof
            or decoder.unconsumed_tail or decoder.unused_data):
        raise GitPublicationError("Git object expansion exceeds supported publication limit")
    return data


def _check_tree(opened, tree_oid, paths):
    total = count = 0
    raw = _run(opened, ["ls-tree", "-rlz", tree_oid])
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        fields, path = entry.split(b"\t", 1)
        mode, kind, oid, size = fields.split()
        if mode not in {b"100644", b"100755"} or kind != b"blob" or not size.isdigit():
            raise GitSnapshotError("only regular staged Git blobs are supported")
        paths._candidate(str(Path(opened["repo"]) / path.decode("utf-8", "strict")))
        total += int(size); count += 1
        if int(size) > WORKTREE_FILE_LIMIT or total > WORKTREE_TOTAL_LIMIT or count > TRACKED_LIMIT:
            raise GitSnapshotError("staged Git tree exceeds supported content limit")


def _required_objects(opened, oid, parent_oid):
    # An approved staged blob can become unreachable in the original repo if
    # another process replaces its index. Copy all newly reachable objects,
    # including those copied into the snapshot before Git started. Relying on
    # their original paths would make a concurrent prune corrupt the commit.
    raw_ids = _run(opened, ["rev-list", "--objects", "--no-object-names", oid,
                           *(["^" + parent_oid] if parent_oid else [])])
    ids = raw_ids.decode("ascii", "strict").splitlines()
    if len(ids) > OBJECT_COUNT_LIMIT or len(ids) != len(set(ids)) or any(not _OID.fullmatch(value) for value in ids):
        raise GitSnapshotError("invalid or oversized Git object publication set")
    batch = _run(opened, ["cat-file", "--batch"], input_bytes=raw_ids, limit=PUBLICATION_LIMIT, timeout=30)
    result, offset = [], 0
    for expected in ids:
        end = batch.find(b"\n", offset)
        if end < 0:
            raise GitSnapshotError("incomplete Git publication object header")
        header = batch[offset:end].split()
        if (len(header) != 3 or header[0].decode("ascii", "strict") != expected
                or header[1] not in {b"blob", b"tree", b"commit", b"tag"} or not header[2].isdigit()):
            raise GitSnapshotError("invalid Git publication object header")
        size = int(header[2])
        if size > WORKTREE_TOTAL_LIMIT:
            raise GitSnapshotError("Git publication object exceeds supported content limit")
        offset = end + 1
        if offset + size >= len(batch) or batch[offset + size:offset + size + 1] != b"\n":
            raise GitSnapshotError("incomplete Git publication object body")
        data = header[1] + b" " + str(size).encode() + b"\0" + batch[offset:offset + size]
        offset += size + 1
        digest = hashlib.sha1(data).hexdigest() if len(expected) == 40 else hashlib.sha256(data).hexdigest()
        if digest != expected:
            raise GitSnapshotError("Git publication object digest mismatch")
        result.append((expected, zlib.compress(data)))
    if offset != len(batch):
        raise GitSnapshotError("unexpected Git publication object output")
    return result


def _promote_objects(required, original, recovery):
    for oid, compressed in required:
        with _directory(original["objects_fd"], [oid[:2]], create=True) as target:
            existing = _read(target, oid[2:], OBJECT_FILE_LIMIT, optional=True)
            if existing is not None:
                data = _object_data(existing)
                digest = hashlib.sha1(data).hexdigest() if len(oid) == 40 else hashlib.sha256(data).hexdigest()
                if digest != oid:
                    raise GitPublicationError("existing Git object differs; preserved")
                continue
            name = "object-" + oid
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=recovery)
            try:
                with os.fdopen(fd, "wb", closefd=False) as output:
                    output.write(compressed); output.flush(); os.fsync(fd)
                staged = _identity(fd)
                rename_noreplace(recovery, name, target, oid[2:])
                with _file(target, oid[2:], OBJECT_FILE_LIMIT) as (published, raw):
                    if _identity(published) != staged or raw != compressed:
                        raise GitPublicationError("new Git object publication identity unknown")
                os.fsync(target)
            finally:
                os.close(fd)


def _receipt(directory, name, value):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as output:
        output.write((json.dumps(value, sort_keys=True) + "\n").encode())
        output.flush(); os.fsync(output.fileno())
    os.fsync(directory)


def _publish(original, operation, oid, required, *, before_publish=None):
    _same_repository(original)
    git_fd = original["git_fd"]
    before_head = original["metadata"]["HEAD"]
    head_ref, parent_oid = _head(original["metadata"])
    target_ref = head_ref or "HEAD"
    if operation["action"] == "branch-create":
        target_ref = _ref_name("refs/heads/" + operation["name"])
    recovery_name = ".blazar-ref-recovery-" + os.urandom(16).hex()
    os.mkdir(recovery_name, 0o700, dir_fd=git_fd)
    recovery_path = str(Path(original["repo"]) / ".git" / recovery_name)
    with _directory(git_fd, [recovery_name]) as recovery, ExitStack() as locks:
        claims = []
        def claim(parent, name):
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
            claims.append((parent, name, fd, _identity(fd)))
            return fd
        try:
            _receipt(recovery, "intent.json", {"action": operation["action"], "reference": target_ref,
                     "before_commit": parent_oid, "candidate_commit": oid, "index_preserved": True})
            claim(git_fd, "HEAD.lock")
            claim(git_fd, "packed-refs.lock")
            parts = target_ref.split("/")
            target_parent = locks.enter_context(_directory(git_fd, parts[:-1], create=True)) if len(parts) > 1 else git_fd
            if target_ref != "HEAD":
                claim(target_parent, parts[-1] + ".lock")
            # HEAD's symbolic text alone does not bind its resolved source
            # commit. Branch creation must also claim/check that source ref.
            source_parent = None
            source_parts = head_ref.split("/") if head_ref is not None else None
            if operation["action"] == "branch-create" and source_parts is not None:
                source_parent = locks.enter_context(_directory(git_fd, source_parts[:-1], create=True))
                if head_ref != target_ref:
                    claim(source_parent, source_parts[-1] + ".lock")
            with _file(git_fd, "HEAD", 2048) as (head_fd, actual_head):
                head_identity = _identity(head_fd)
                if actual_head != before_head:
                    raise GitPublicationError("Git HEAD changed; publication refused")
                current_packed = _read(git_fd, "packed-refs", 2_000_000, optional=True)
                if current_packed != original["metadata"].get("packed-refs"):
                    raise GitPublicationError("Git packed references changed; publication refused")
                if _read(git_fd, "config", 65536) != original["metadata"]["config"]:
                    raise GitPublicationError("Git config changed; publication refused")
                current = _read(target_parent, parts[-1], 2048, optional=True)
                current_oid = current.decode("ascii", "strict").strip() if current is not None else _packed(current_packed).get(target_ref)
                wanted_old = None if operation["action"] == "branch-create" else parent_oid
                if current_oid != wanted_old:
                    raise GitPublicationError("Git reference compare-and-swap conflict")
                def check_source_ref():
                    if source_parent is not None:
                        source = _read(source_parent, source_parts[-1], 2048, optional=True)
                        source_oid = source.decode("ascii", "strict").strip() if source is not None else _packed(current_packed).get(head_ref)
                        if source_oid != parent_oid:
                            raise GitPublicationError("Git source reference compare-and-swap conflict")
                check_source_ref()
                _promote_objects(required, original, recovery)
                _same_repository(original)
                def begin_reference_update():
                    check_source_ref()
                    stopped = _publication_gate(before_publish)
                    if stopped is not None:
                        raise _PublicationStopped(stopped)
                    # This is the commit decision, after object promotion and
                    # private ref staging, immediately before its first retire
                    # or no-clobber rename. From here complete or report unknown;
                    # a late cancel cannot claim that no ref effect occurred.
                _publish_file(target_parent, parts[-1], current, (oid + "\n").encode(), recovery, "reference",
                              before_change=begin_reference_update)
                if operation["action"] == "branch-create":
                    _publish_file(git_fd, "HEAD", before_head, ("ref: " + target_ref + "\n").encode(), recovery, "head")
                    check_source_ref()
                elif target_ref != "HEAD":
                    with _file(git_fd, "HEAD", 2048) as (after_fd, after_head):
                        if _identity(after_fd) != head_identity or after_head != before_head:
                            raise GitPublicationError("Git HEAD changed during publication; inspect retained recovery")
                _same_repository(original)
                _receipt(recovery, "complete.json", {"published": True, "reference": target_ref, "commit": oid})
                return {"published": True, "reference": target_ref, "commit": oid,
                        "index_preserved": True, "recovery_path": recovery_path}
        except _PublicationStopped as stopped:
            try:
                _receipt(recovery, "not-published.json", {"publication_skipped": stopped.reason,
                         "reference": target_ref, "candidate_commit": oid, "index_preserved": True})
            except (OSError, ValueError) as error:
                raise GitPublicationError("Git cancellation receipt unavailable; inspect recovery", recovery_path=recovery_path) from error
            return {"published": False, "publication_skipped": stopped.reason,
                    "index_preserved": True, "objects_retained": True, "recovery_path": recovery_path}
        except (OSError, ValueError) as error:
            if isinstance(error, GitPublicationError):
                error.recovery_path = error.recovery_path or recovery_path
                raise
            raise GitPublicationError("Git publication incomplete; inspect retained recovery", recovery_path=recovery_path) from error
        finally:
            # Never stat-then-unlink a mutable metadata pathname. Retire each
            # claimed lock into our private recovery directory instead.
            cleanup_error = None
            for index, (parent, name, fd, identity) in enumerate(reversed(claims)):
                try:
                    saved = "lock-" + str(index)
                    rename_noreplace(parent, name, recovery, saved)
                    with _file(recovery, saved, 2048) as (captured, _):
                        if _identity(captured) != identity:
                            try:
                                rename_noreplace(recovery, saved, parent, name)
                            except OSError:
                                pass
                            raise GitPublicationError("Git lock ownership changed; inspect recovery", recovery_path=recovery_path)
                except (OSError, ValueError) as error:
                    cleanup_error = error
                finally:
                    os.close(fd)
            if cleanup_error is not None:
                raise GitPublicationError("Git lock release unverified; inspect recovery", recovery_path=recovery_path) from cleanup_error


@contextmanager
def invocation(value, paths):
    operation = _operation(value)
    if "identity" not in value:
        raise GitSnapshotError("prepared Git identity required")
    with repository(paths, operation["repo"], expected=value["identity"]) as original:
        # The runtime is deliberately outside all workspace roots. Filesystem
        # API writes cannot reach a command's private config/index/worktree.
        with StateDirectory(paths.runtime) as private:
            private.assert_current()
            snapshot = Path(tempfile.mkdtemp(prefix="git-snapshot-", dir=private.path))
        keep = False
        try:
            git_dir, work = snapshot / "git", snapshot / "work"
            git_dir.mkdir(mode=0o700); work.mkdir(mode=0o700)
            (git_dir / "objects").mkdir(mode=0o700)
            (git_dir / "refs").mkdir(mode=0o700)
            for name, data in original["metadata"].items():
                if data is None:
                    continue
                path = git_dir / name
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with path.open("xb") as output:
                    output.write(data)
                path.chmod(0o600)
            with StateDirectory(git_dir) as state, StateDirectory(work) as tree, StateDirectory(git_dir / "objects") as objects:
                env = _environment()
                env.update(GIT_DIR=f"/proc/self/fd/{state.fd}", GIT_COMMON_DIR=f"/proc/self/fd/{state.fd}",
                           GIT_OBJECT_DIRECTORY=f"/proc/self/fd/{objects.fd}", GIT_INDEX_FILE=f"/proc/self/fd/{state.fd}/index",
                           GIT_WORK_TREE=f"/proc/self/fd/{tree.fd}")
                # A constant shell program sets the memory bound, then execs
                # the literal argv. No repository/user text is evaluated.
                base = ["/bin/bash", "--noprofile", "--norc", "-c",
                        f'ulimit -v {GIT_MEMORY_KIB} && ulimit -t 30 || exit 125; exec "$@"', "blazar-git-limit",
                        original["executable"], "--no-pager", "--no-replace-objects", "--literal-pathspecs",
                        "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.bare=false",
                        "-c", "core.attributesFile=/dev/null", "-c", "commit.gpgsign=false",
                        "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "protocol.allow=never"]
                opened = {"repo": original["repo"], "cwd": f"/proc/self/fd/{tree.fd}", "base": base,
                          "env": env, "pass_fds": (state.fd, tree.fd, objects.fd), "identity": original["identity"]}
                action = operation["action"]
                # Validate the complete index namespace before copying any
                # tracked contents or object store for file-oriented actions.
                entries = _tracked(opened, paths) if action in {"status", "diff", "commit"} else {}
                if action in {"status", "diff"}:
                    _worktree(opened, paths, entries, work)
                _copy_objects(original["objects_fd"], git_dir / "objects")
                _run(opened, ["fsck", "--full", "--no-reflogs", "--no-dangling"], timeout=30)
                _, parent_oid = _head(original["metadata"])
                if action == "status":
                    args = ["status", "--porcelain=v1", "-b", "--untracked-files=no"]
                elif action == "diff":
                    args = ["diff", "--no-renames", "--no-ext-diff", "--no-textconv"]
                elif action == "log":
                    args = ["log", f"-{operation['limit']}", "--oneline", "--decorate"]
                elif action == "branch-list":
                    args = ["branch", "-vv"]
                elif action == "branch-create":
                    if parent_oid is None:
                        raise GitSnapshotError("create the first commit before creating a branch")
                    args = ["branch", operation["name"], parent_oid]
                else:
                    if not entries and parent_oid is None:
                        raise GitSnapshotError("nothing staged to commit")
                    tree_oid = _run(opened, ["write-tree"]).decode("ascii").strip()
                    if not _OID.fullmatch(tree_oid):
                        raise GitSnapshotError("invalid checked Git tree")
                    _check_tree(opened, tree_oid, paths)
                    if parent_oid is not None and _run(opened, ["rev-parse", parent_oid + "^{tree}"]).decode("ascii").strip() == tree_oid:
                        raise GitSnapshotError("nothing staged to commit")
                    args = ["commit-tree", tree_oid, *(["-p", parent_oid] if parent_oid else []), "-m", operation["message"]]
                completed = False
                def finish(code, stdout=b"", *, before_publish=None):
                    nonlocal completed, keep
                    if completed:
                        raise GitPublicationError("Git completion was already attempted; do not repeat")
                    completed = True
                    if code != 0 or action not in {"commit", "branch-create"}:
                        return {"scope": "tracked", "command_flag": "--untracked-files=no"} if action == "status" else {}
                    oid = stdout.decode("ascii", "strict").strip() if action == "commit" else parent_oid
                    if not _OID.fullmatch(oid or ""):
                        keep = True
                        raise GitPublicationError("Git candidate receipt unavailable", recovery_path=str(snapshot))
                    try:
                        required = _required_objects(opened, oid, parent_oid) if action == "commit" else []
                        # Object verification can take time. Recheck the
                        # worker's durable cancellation/deadline immediately
                        # before any original repository mutation.
                        stopped = _publication_gate(before_publish)
                        if stopped in {"cancelled", "timed_out"}:
                            return {"published": False, "publication_skipped": stopped}
                        return _publish(original, operation, oid, required, before_publish=before_publish)
                    except BaseException:
                        keep = True
                        raise
                yield {**opened, "argv": base + args, "finish": finish,
                       "scope": "tracked" if action == "status" else "checked-snapshot"}
        finally:
            if not keep:
                shutil.rmtree(snapshot)
