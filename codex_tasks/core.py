"""Stdlib-only Codex lifecycle. No direct network or credential handling.

This is a local same-user workflow, not a security boundary against the owner
of the state directory. Actual command isolation is provided by Codex's sandbox.
Unknown outcomes are never rerun and recorded PIDs are never used for killing.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import queue
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Iterator, Sequence


class TaskError(RuntimeError):
    """A fail-closed, user-actionable lifecycle error."""


ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
ACTIVE = {"starting", "running", "cancellation_requested"}
MAX_FILES = 5000
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_PROMPT_BYTES = 512 * 1024
PROTECTED_PARTS = {".git", ".ssh", ".gnupg", ".codex", ".aws", ".azure", "secrets"}
PROTECTED_NAMES = {".env", "auth.json", "credentials.json", "credentials", "id_rsa", "id_ed25519"}
RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_bytes(value: object) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _codex_argv(command: Sequence[str], sandbox: str, *,
                windows_sandbox: str | None = None, platform: str | None = None) -> tuple[list[str], str | None]:
    """Keep permissions explicit even when home config is intentionally ignored.

    Native Codex 0.155.1 downgrades workspace-write to read-only if the Windows
    sandbox implementation is disabled. --ignore-user-config also removes its
    selection, so passing --sandbox alone is not sufficient on Windows.
    """
    platform = os.name if platform is None else platform
    if sandbox not in {"read-only", "workspace-write"}:
        raise TaskError("Only read-only and workspace-write are supported")
    if windows_sandbox not in {None, "elevated", "unelevated"}:
        raise TaskError("Unsupported Windows sandbox implementation")
    if platform != "nt" and windows_sandbox is not None:
        raise TaskError("--windows-sandbox is only valid on native Windows")
    if platform == "nt" and windows_sandbox is None:
        raise TaskError("Native Windows requires explicit --windows-sandbox unelevated for user-level execution; "
                        "no sandbox mode is selected or downgraded automatically")
    if platform == "nt" and windows_sandbox == "elevated":
        raise TaskError("Elevated sandbox is owner-controlled: this runner will not trigger UAC or sandbox setup. "
                        "Use an owner-managed session, or explicitly select the supported unelevated mode "
                        "if your policy permits its weaker network isolation")
    selected = windows_sandbox if platform == "nt" else None
    argv = [*command, "exec", "--ignore-user-config", "--sandbox", sandbox,
            "-c", 'approval_policy="never"', "-c", "sandbox_workspace_write.network_access=false"]
    if selected is not None:
        argv.extend(["-c", 'windows.sandbox="' + selected + '"'])
    argv.extend(["--json", "--ephemeral", "-"])
    return argv, selected


def _no_links(path: Path, *, missing_ok: bool = False) -> None:
    """Reject POSIX symlinks and Windows reparse points, including ancestors."""
    absolute = Path(os.path.abspath(path))
    for item in reversed((absolute, *absolute.parents)):
        try:
            info = item.lstat()
        except FileNotFoundError:
            if missing_ok:
                continue
            raise TaskError(f"Path does not exist: {item}")
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise TaskError(f"Symlink/reparse point is not allowed: {item}")


def _atomic(path: Path, data: bytes) -> None:
    _no_links(path, missing_ok=True)
    fd, name = tempfile.mkstemp(prefix=".blazar-write-", dir=path.parent)
    temporary = Path(name)
    try:
        os.chmod(temporary, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        _no_links(path, missing_ok=True)
        os.replace(temporary, path)
        if os.name != "nt":
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        if temporary.exists():
            temporary.unlink()


class FileLock:
    def __init__(self, path: Path):
        self.path, self.file = path, None

    def __enter__(self) -> "FileLock":
        _no_links(self.path, missing_ok=True)
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        self.file = os.fdopen(os.open(self.path, flags, 0o600), "r+b")
        try:
            if os.name == "nt":
                import msvcrt
                if self.file.seek(0, 2) == 0:
                    self.file.write(b"\0")
                    self.file.flush()
                self.file.seek(0)
                msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, BlockingIOError) as exc:
            self.file.close()
            self.file = None
            raise TaskError("Task/repository is busy; do not retry a running operation") from exc
        return self

    def __exit__(self, *args: object) -> None:
        if self.file:
            self.file.close()  # kernel releases lock even when a process crashes


def _git(repo: Path, *args: str, input_data: bytes | None = None,
         env_extra: dict[str, str] | None = None, ok: tuple[int, ...] = (0,)) -> bytes:
    environment = dict(os.environ)
    # Do not permit a caller's unrelated GIT_DIR/index/worktree override.
    for key in list(environment):
        if key.startswith("GIT_"):
            environment.pop(key)
    environment.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                        "GIT_TERMINAL_PROMPT": "0"})
    if env_extra:
        environment.update(env_extra)
    result = subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull,
                             "-c", "core.fsmonitor=false", "-c", "core.pager=cat",
                             "-C", str(repo), *args], input=input_data,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=environment, timeout=60, shell=False)
    if result.returncode not in ok:
        raise TaskError("Git refused operation: " + result.stderr.decode("utf-8", "replace")[:1500])
    return result.stdout


def _clean(repo: Path) -> bool:
    return not _git(repo, "status", "--porcelain=v1", "--untracked-files=all")


def _head(repo: Path) -> str:
    return _git(repo, "rev-parse", "HEAD").decode("ascii").strip()


def _valid_relative(name: str) -> None:
    path = PurePosixPath(name)
    if not name or path.is_absolute() or str(path) != name or ".." in path.parts:
        raise TaskError("Unsafe relative path in task")
    if any(ord(char) < 32 for char in name) or ":" in name or "\\" in name:
        raise TaskError("Unsafe characters in task path")
    for part in path.parts:
        lower = part.lower()
        if (lower in PROTECTED_PARTS or lower in PROTECTED_NAMES or
                lower.startswith(".env.") and not lower.endswith((".example", ".sample")) or
                lower.endswith((".pem", ".key", ".pfx", ".p12")) or
                part.rstrip(". ") != part or part.split(".")[0].upper() in RESERVED):
            raise TaskError("Protected path is not eligible for automatic task transfer: " + name)


def _eligible(repo: Path) -> list[str]:
    raw = _git(repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    names = sorted(set(item.decode("utf-8") for item in raw.split(b"\0") if item))
    if len(names) > MAX_FILES:
        raise TaskError("Task file count exceeds limit")
    return names


def _snapshot(repo: Path) -> tuple[str, list[dict]]:
    records, total = [], 0
    # Ignored files are not transferred. They still must not be links that
    # could make an agent follow a path out of its isolated worktree.
    for root, dirs, files in os.walk(repo, followlinks=False):
        if Path(root) == repo and ".git" in dirs:
            dirs.remove(".git")
        for name in dirs + files:
            entry = Path(root) / name
            if entry == repo / ".git":
                continue
            _no_links(entry)
    for name in _eligible(repo):
        _valid_relative(name)
        path = repo / name
        _no_links(path, missing_ok=True)
        if not path.exists():
            records.append({"path": name, "deleted": True})
            continue
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            raise TaskError("Only ordinary files are supported: " + name)
        if info.st_size > MAX_FILE_BYTES:
            raise TaskError("Task file exceeds byte limit: " + name)
        data = path.read_bytes()
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise TaskError("Task snapshot exceeds total byte limit")
        records.append({"path": name, "sha256": _sha(data), "bytes": len(data),
                        "executable": bool(info.st_mode & stat.S_IXUSR) if os.name != "nt" else False})
    return _sha(_json_bytes(records)), records


def _repo_identity(repo: Path) -> dict[str, str]:
    _no_links(repo)
    top = Path(_git(repo, "rev-parse", "--show-toplevel").decode().strip()).resolve()
    if top != repo.resolve():
        raise TaskError("Specify the repository root, not a subdirectory")
    common = Path(_git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir").decode().strip())
    _no_links(common)
    filters = _git(repo, "config", "--get-regexp", "^filter\\.", ok=(0, 1))
    if filters:
        raise TaskError("Repositories with external Git filters are not supported by this runner")
    stage = _git(repo, "ls-files", "--stage", "-z")
    if any(entry.startswith((b"120000 ", b"160000 ")) for entry in stage.split(b"\0")):
        raise TaskError("Tracked symlinks and submodules are not supported")
    return {"repo": str(repo.resolve()), "common_git_dir": str(common.resolve()), "head": _head(repo)}


class WindowsJob:
    """Real process-tree handle; no stored PID can target another process."""
    def __init__(self):
        self.handle = None
        self.attached = False
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes
            class Basic(ctypes.Structure):
                _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                            ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                            ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                            ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]
            class IO(ctypes.Structure):
                _fields_ = [(name, ctypes.c_uint64) for name in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount", "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]
            class Extended(ctypes.Structure):
                _fields_ = [("BasicLimitInformation", Basic), ("IoInfo", IO), ("ProcessMemoryLimit", ctypes.c_size_t),
                            ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]
            self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            self.kernel.CreateJobObjectW.restype = wintypes.HANDLE
            self.kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
            self.kernel.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
            self.kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            self.kernel.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
            self.kernel.CloseHandle.argtypes = [wintypes.HANDLE]
            self.handle = self.kernel.CreateJobObjectW(None, None)
            if not self.handle:
                raise TaskError("Cannot create Windows Job Object")
            info = Extended()
            info.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE
            if not self.kernel.SetInformationJobObject(self.handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
                self.close()
                raise TaskError("Cannot configure Windows Job Object")

    def attach(self, process: subprocess.Popen) -> None:
        if self.handle and not self.kernel.AssignProcessToJobObject(self.handle, int(process._handle)):
            raise TaskError("Cannot contain launcher in Windows Job Object; Codex was not started")
        self.attached = True

    def terminate(self, process: subprocess.Popen) -> None:
        if self.handle and self.attached:
            if not self.kernel.TerminateJobObject(self.handle, 130):
                raise TaskError("Windows Job cancellation failed")
        elif os.name == "nt":
            # Assignment failed before the stdin handshake. Only the inert
            # launcher exists; Popen owns the exact kernel process handle.
            process.terminate()
        elif process.poll() is None:
            # The direct child has not been reaped; its process-group ID cannot
            # be reused by an unrelated process even if it exits just now.
            os.killpg(process.pid, signal.SIGTERM)

    def close(self) -> None:
        if self.handle:
            self.kernel.CloseHandle(self.handle)
            self.handle = None


def _child_environment() -> dict[str, str]:
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith("GIT_") and key not in {"PYTHONPATH", "PYTHONSTARTUP"}}
    environment["PYTHONIOENCODING"] = "utf-8"
    return environment


def _assert_windows_policy(config: dict, requirements: dict | None, sandbox: str) -> dict:
    """Inspect only nonsecret policy fields; never log the full configuration."""
    windows = config.get("windows")
    if not isinstance(windows, dict) or windows.get("sandbox") != "unelevated":
        raise TaskError("Effective Windows sandbox is not unelevated; owner-controlled policy/setup gate")
    if requirements is not None and not isinstance(requirements, dict):
        raise TaskError("Unrecognized managed requirements response; no Codex task was started")
    requirements = requirements or {}
    for name, expected in (("allowedWindowsSandboxImplementations", "unelevated"),
                           ("allowedSandboxModes", sandbox), ("allowedApprovalPolicies", "never")):
        values = requirements.get(name)
        if values is not None and (not isinstance(values, list) or expected not in values):
            raise TaskError("Managed policy forbids requested " + name + "; no automatic fallback is allowed")
    if requirements.get("allowedPermissionProfiles") is not None:
        raise TaskError("Managed permission profiles require owner configuration; this launcher will not override them")
    return {"windows_sandbox": "unelevated", "sandbox": sandbox, "approval_policy": "never",
            "network_access": False, "managed_requirements_checked": True}


def _windows_preflight(command: Sequence[str], worktree: Path, sandbox: str) -> dict:
    """Read-only official RPCs, no model/thread/turn/setup and no credential export.

    The preflight prevents managed requirements from silently selecting elevated
    setup despite the requested user-level implementation. The complete config
    exists only in memory long enough to select the sandbox field.
    """
    argv = [*command, "app-server", "--stdio", "-c", 'windows.sandbox="unelevated"',
            "-c", 'sandbox_mode="' + sandbox + '"', "-c", 'approval_policy="never"',
            "-c", "sandbox_workspace_write.network_access=false"]
    containment, process, reader_thread = WindowsJob(), None, None
    messages: queue.Queue = queue.Queue(maxsize=32)
    try:
        process = subprocess.Popen(argv, cwd=worktree, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, shell=False, env=_child_environment(),
                                   start_new_session=os.name != "nt")
        containment.attach(process)

        def reader() -> None:
            try:
                while True:
                    line = process.stdout.readline(4 * 1024 * 1024 + 1)
                    if not line or len(line) > 4 * 1024 * 1024:
                        messages.put(None, timeout=1)
                        return
                    messages.put(json.loads(line), timeout=1)
            except (OSError, ValueError, queue.Full):
                with contextlib.suppress(queue.Full):
                    messages.put(None, timeout=1)

        reader_thread = threading.Thread(target=reader, daemon=True)
        reader_thread.start()
        deadline = time.monotonic() + 15

        def request(payload: dict, expected_id: int | None) -> dict:
            process.stdin.write(json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n")
            process.stdin.flush()
            if expected_id is None:
                return {}
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TaskError("Windows policy preflight timed out; no Codex task was started")
                try:
                    message = messages.get(timeout=remaining)
                except queue.Empty as exc:
                    raise TaskError("Windows policy preflight timed out; no Codex task was started") from exc
                if not isinstance(message, dict):
                    raise TaskError("Windows policy preflight ended without a usable response")
                if message.get("id") == expected_id:
                    if "error" in message or not isinstance(message.get("result"), dict):
                        raise TaskError("Installed Codex cannot provide the required read-only policy RPC; owner action needed")
                    return message["result"]

        request({"id": 1, "method": "initialize", "params": {
            "clientInfo": {"name": "blazar-policy-preflight", "version": "1.0.0"},
            "capabilities": {"experimentalApi": True}}}, 1)
        request({"method": "initialized"}, None)
        config = request({"id": 2, "method": "config/read", "params": {
            "includeLayers": False, "cwd": str(worktree)}}, 2).get("config")
        requirements = request({"id": 3, "method": "configRequirements/read"}, 3)
        if not isinstance(config, dict) or "requirements" not in requirements:
            raise TaskError("Unrecognized effective policy response; no Codex task was started")
        return _assert_windows_policy(config, requirements["requirements"], sandbox)
    finally:
        try:
            if process:
                if process.stdin and not process.stdin.closed:
                    with contextlib.suppress(OSError):
                        process.stdin.close()
                if process.poll() is None:
                    containment.terminate(process)
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        if os.name != "nt" and process.poll() is None:
                            os.killpg(process.pid, signal.SIGKILL)
                            process.wait(timeout=3)
        finally:
            containment.close()
            if reader_thread:
                reader_thread.join(timeout=2)
            if process and process.stdout:
                process.stdout.close()


class TaskStore:
    def __init__(self, directory: str | Path):
        self.root = Path(os.path.abspath(directory))
        _no_links(self.root, missing_ok=True)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.root == Path(self.root.anchor) or self.root == Path.home():
            raise TaskError("Use a dedicated task state directory")

    def _dir(self, task_id: str) -> Path:
        if not ID_RE.fullmatch(task_id):
            raise TaskError("task_id: use 1–80 letters, digits, underscores or hyphens")
        directory = self.root / task_id
        _no_links(directory, missing_ok=True)
        return directory

    def _load(self, task_id: str) -> dict:
        path = self._dir(task_id) / "state.json"
        _no_links(path)
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise TaskError("Task journal is unreadable; ID remains reserved, never rerun it") from exc
        if not isinstance(value, dict) or value.get("schema_version") != 1 or value.get("id") != task_id:
            raise TaskError("Invalid task journal; manual inspection required")
        return value

    def _save(self, state: dict) -> None:
        state["updated_at"] = _now()
        _atomic(self._dir(state["id"]) / "state.json", _json_bytes(state))

    def _assert_identity(self, state: dict) -> tuple[Path, Path]:
        repo, worktree = Path(state["repo"]), self._dir(state["id"]) / "worktree"
        original = _repo_identity(repo)
        task = _repo_identity(worktree)
        if original["common_git_dir"] != state["common_git_dir"] or task["common_git_dir"] != state["common_git_dir"]:
            raise TaskError("Repository identity changed")
        if task["head"] != state["base_commit"]:
            raise TaskError("Task HEAD changed; automatic transfer is blocked")
        gitfile = worktree / ".git"
        _no_links(gitfile)
        if state.get("worktree_gitfile_sha256") and _sha(gitfile.read_bytes()) != state["worktree_gitfile_sha256"]:
            raise TaskError("Worktree Git link changed")
        return repo, worktree

    def prepare(self, repo: str | Path, task_id: str, prompt: str, *, write: bool = False) -> dict:
        directory = self._dir(task_id)
        repo = Path(os.path.abspath(repo))
        identity = _repo_identity(repo)
        if self.root.is_relative_to(repo) or repo.is_relative_to(self.root):
            raise TaskError("State directory and source repository must be separate trees")
        if not _clean(repo):
            raise TaskError("Source repository must be clean, including untracked files")
        if not prompt.strip() or len(prompt.encode("utf-8")) > MAX_PROMPT_BYTES:
            raise TaskError("Prompt is empty or exceeds 512 KiB")
        _snapshot(repo)
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError as exc:
            raise TaskError("Task ID already exists, including failed/interrupted tasks") from exc
        state = {"schema_version": 1, "id": task_id, "status": "preparing", "created_at": _now(),
                 "repo": identity["repo"], "common_git_dir": identity["common_git_dir"],
                 "base_commit": identity["head"], "sandbox": "workspace-write" if write else "read-only",
                 "prompt_sha256": _sha(prompt.encode("utf-8"))}
        self._save(state)
        try:
            _atomic(directory / "prompt.txt", prompt.encode("utf-8"))
            _git(repo, "worktree", "add", "--detach", "--", str(directory / "worktree"), identity["head"])
            state["worktree_gitfile_sha256"] = _sha((directory / "worktree" / ".git").read_bytes())
            if not _clean(repo) or _head(repo) != identity["head"]:
                raise TaskError("Source changed during preparation")
            self._assert_identity(state)
            state["status"] = "prepared"
        except Exception as exc:
            state.update(status="prepare_failed", error=str(exc))
            self._save(state)
            raise
        self._save(state)
        return state

    def status(self, task_id: str, *, recover: bool = False) -> dict:
        directory = self._dir(task_id)
        state = self._load(task_id)
        lease = FileLock(directory / "runner.lock")
        try:
            lease.__enter__()
        except TaskError:
            return {**state, "supervisor_present": True}
        try:
            if recover and state["status"] in ACTIVE | {"applying"}:
                with FileLock(directory / "state.lock"):
                    state = self._load(task_id)
                    if state["status"] in ACTIVE | {"applying"}:
                        state.update(status="unknown_apply" if state["status"] == "applying" else "unknown_result",
                                     error="Supervisor ended without a durable result; do not repeat the operation")
                        self._save(state)
        finally:
            lease.__exit__()
        return {**state, "supervisor_present": False}

    def cancel(self, task_id: str) -> dict:
        directory = self._dir(task_id)
        state = self.status(task_id, recover=True)
        if state["status"] not in ACTIVE or not state["supervisor_present"]:
            raise TaskError("No owned running supervisor; cancellation by stored PID is forbidden")
        _atomic(directory / "cancel.request", _json_bytes({"requested_at": _now()}))
        return {"id": task_id, "status": "cancellation_requested", "confirmed": False}

    def run(self, task_id: str, *, codex_command: Sequence[str] = ("codex",),
            windows_sandbox: str | None = None) -> dict:
        directory = self._dir(task_id)
        with FileLock(directory / "runner.lock"):
            with FileLock(directory / "state.lock"):
                state = self._load(task_id)
                if state["status"] != "prepared":
                    raise TaskError("Only a prepared task may run once; create a new task ID for a new attempt")
                _, worktree = self._assert_identity(state)
                _no_links(directory / "prompt.txt")
                prompt = (directory / "prompt.txt").read_text(encoding="utf-8")
                if _sha(prompt.encode("utf-8")) != state["prompt_sha256"]:
                    raise TaskError("Prompt changed after preparation")
                if not codex_command or not all(isinstance(s, str) and s for s in codex_command):
                    raise TaskError("Invalid Codex executable")
                executable = shutil.which(codex_command[0]) or codex_command[0]
                if os.name == "nt" and Path(executable).suffix.lower() in {".cmd", ".bat"}:
                    raise TaskError("Use the installed native codex.exe (not a shell .cmd shim)")
                command, selected_windows_sandbox = _codex_argv(
                    [executable, *codex_command[1:]], state["sandbox"], windows_sandbox=windows_sandbox)
                if selected_windows_sandbox is not None:
                    state["policy_preflight"] = _windows_preflight(
                        [executable, *codex_command[1:]], worktree, state["sandbox"])
                state.update(status="starting", started_at=_now(),
                             windows_sandbox=selected_windows_sandbox,
                             approval_policy="never", network_access=False)
                self._save(state)
            containment, process = None, None
            cancelled = False
            try:
                containment = WindowsJob()
                # x mode never truncates previous evidence, including corrupt state.
                with open(directory / "events.jsonl", "xb") as stdout, open(directory / "stderr.log", "xb") as stderr:
                    process = subprocess.Popen([sys.executable, str(Path(__file__).with_name("_child.py"))],
                                               cwd=worktree, stdin=subprocess.PIPE, stdout=stdout, stderr=stderr,
                                               start_new_session=os.name != "nt", shell=False, env=_child_environment())
                    containment.attach(process)
                    with FileLock(directory / "state.lock"):
                        state.update(status="running", supervisor_pid=os.getpid())
                        self._save(state)
                    process.stdin.write(_json_bytes({"command": command, "prompt": prompt}).replace(b"\n", b" ") + b"\n")
                    process.stdin.close()
                    while process.poll() is None:
                        if any((directory / name).stat().st_size > MAX_TOTAL_BYTES for name in ("events.jsonl", "stderr.log")):
                            raise TaskError("Codex output exceeded the local log limit")
                        if (directory / "cancel.request").exists():
                            _no_links(directory / "cancel.request")
                            containment.terminate(process)
                            try:
                                process.wait(timeout=5)
                            except subprocess.TimeoutExpired:
                                # POSIX direct child still holds its PID. SIGKILL
                                # only targets that owned process group.
                                if os.name != "nt" and process.poll() is None:
                                    os.killpg(process.pid, signal.SIGKILL)
                                    process.wait(timeout=5)
                                else:
                                    raise TaskError("Cancellation not confirmed")
                            cancelled = True
                            break
                        time.sleep(0.1)
                    code = process.wait()
                    stdout.flush()
                    stderr.flush()
                    os.fsync(stdout.fileno())
                    os.fsync(stderr.fileno())
                outcome = self._event_outcome(directory / "events.jsonl")
                state.update(exit_code=code, ended_at=_now(), event_outcome=outcome)
                if cancelled:
                    state["status"] = "cancelled"
                elif code != 0 or outcome["failed"]:
                    state["status"] = "failed"
                elif not outcome["completed"]:
                    state.update(status="unknown_result", error="CLI exited without turn.completed event")
                else:
                    state["status"] = "needs_review"
                # Always revalidate; success text alone does not authorize edits.
                self._assert_identity(state)
            except BaseException as exc:
                if process and process.stdin and not process.stdin.closed:
                    with contextlib.suppress(OSError):
                        process.stdin.close()
                if process and process.poll() is None:
                    with contextlib.suppress(Exception):
                        containment.terminate(process)
                        process.wait(timeout=5)
                state.update(status="unknown_result" if process else "failed", error=str(exc), ended_at=_now())
                self._save(state)
                raise
            finally:
                if containment:
                    containment.close()
            with FileLock(directory / "state.lock"):
                self._save(state)
            return state

    @staticmethod
    def _event_outcome(path: Path) -> dict:
        completed, failed, final = False, False, ""
        with path.open("rb") as stream:
            while True:
                raw = stream.readline(4 * 1024 * 1024 + 1)
                if not raw:
                    break
                if len(raw) > 4 * 1024 * 1024:
                    failed = True
                    continue
                try:
                    item = json.loads(raw)
                except ValueError:
                    failed = True
                    continue
                if not isinstance(item, dict):
                    failed = True
                    continue
                if item.get("type") == "turn.completed":
                    completed = True
                elif item.get("type") == "turn.failed":
                    failed = True
                if item.get("type") == "item.completed" and isinstance(item.get("item"), dict):
                    message = item["item"]
                    if message.get("type") == "agent_message":
                        final = str(message.get("text", ""))[-32000:]
        return {"completed": completed, "failed": failed, "final_message": final}

    def review(self, task_id: str) -> dict:
        directory = self._dir(task_id)
        with FileLock(directory / "runner.lock"), FileLock(directory / "state.lock"):
            state = self._load(task_id)
            if state["status"] not in {"needs_review", "reviewed"}:
                raise TaskError("Only a completed task may be reviewed for apply")
            repo, worktree = self._assert_identity(state)
            if _head(repo) != state["base_commit"] or not _clean(repo):
                raise TaskError("Source changed since preparation; prepare a new task")
            snapshot_hash, records = _snapshot(worktree)
            index = directory / "review-index"
            if index.exists():
                _no_links(index)
                index.unlink()
            env = {"GIT_INDEX_FILE": str(index)}
            try:
                _git(worktree, "read-tree", state["base_commit"], env_extra=env)
                _git(worktree, "add", "-A", "--", ".", env_extra=env)
                tree = _git(worktree, "write-tree", env_extra=env).decode().strip()
                patch = _git(worktree, "diff", "--binary", "--no-ext-diff", "--no-textconv", state["base_commit"], tree, "--")
                changed = _git(worktree, "diff", "--name-status", "-z", "--no-renames", state["base_commit"], tree, "--").decode().split("\0")
                if _snapshot(worktree)[0] != snapshot_hash:
                    raise TaskError("Worktree changed while review was produced; retry review")
                if state["sandbox"] == "read-only" and patch:
                    raise TaskError("Read-only task unexpectedly changed files; apply is blocked")
                review = {"schema_version": 1, "task_id": task_id, "base_commit": state["base_commit"],
                          "tree": tree, "snapshot_sha256": snapshot_hash, "patch_sha256": _sha(patch),
                          "files": records, "changes": changed[:-1], "patch_bytes": len(patch)}
                review_hash = _sha(_json_bytes(review))
                review["review_hash"] = review_hash
                _atomic(directory / "review.patch", patch)
                _atomic(directory / "review.json", _json_bytes(review))
                state.update(status="reviewed", review_hash=review_hash)
                self._save(state)
                return review
            finally:
                if index.exists():
                    index.unlink()

    def diff(self, task_id: str) -> bytes:
        path = self._dir(task_id) / "review.patch"
        _no_links(path)
        return path.read_bytes()

    def apply(self, task_id: str, review_hash: str, *, confirm: bool = False) -> dict:
        if not confirm:
            raise TaskError("Apply requires explicit --confirm after reading the diff")
        directory = self._dir(task_id)
        with FileLock(directory / "runner.lock"), FileLock(directory / "state.lock"):
            state = self._load(task_id)
            if state["status"] != "reviewed" or state.get("review_hash") != review_hash:
                raise TaskError("No matching approved review; task has not been applied")
            repo, worktree = self._assert_identity(state)
            with FileLock(Path(state["common_git_dir"]) / "blazar-apply.lock"):
                _no_links(directory / "review.json")
                review = json.loads((directory / "review.json").read_text(encoding="utf-8"))
                claimed = review.pop("review_hash", None)
                if claimed != review_hash or _sha(_json_bytes(review)) != review_hash:
                    raise TaskError("Review record changed")
                patch = self.diff(task_id)
                if _sha(patch) != review["patch_sha256"]:
                    raise TaskError("Reviewed patch changed")
                if _head(repo) != state["base_commit"] or not _clean(repo):
                    raise TaskError("Source is dirty or HEAD changed; refusing to overwrite user work")
                if _snapshot(worktree)[0] != review["snapshot_sha256"]:
                    raise TaskError("Task changed after review; produce and approve a new review")
                if not patch:
                    state.update(status="applied", applied_at=_now(), result="no_changes")
                    self._save(state)
                    return state
                _git(repo, "apply", "--check", "--index", "--binary", "-", input_data=patch)
                # Durable intent precedes mutation; a crash here never retries apply.
                state.update(status="applying", approved_review_hash=review_hash)
                self._save(state)
                try:
                    if _head(repo) != state["base_commit"] or not _clean(repo):
                        raise TaskError("Source changed immediately before apply")
                    _git(repo, "apply", "--index", "--binary", "-", input_data=patch)
                    actual_tree = _git(repo, "write-tree").decode().strip()
                    if actual_tree != review["tree"] or _git(repo, "diff", "--no-ext-diff", "--no-textconv"):
                        raise TaskError("Post-apply verification failed; inspect source manually, no automatic rollback")
                    state.update(status="applied", applied_at=_now(), result="changes_staged_not_committed")
                except Exception as exc:
                    state.update(status="unknown_apply", error=str(exc))
                    self._save(state)
                    raise
                self._save(state)
                return state
