#!/usr/bin/env python3
"""BLAZAR Windows Executor Agent — portable bundle + interactive ConPTY.

Возможности:
  * обычное исполнение команд (exec) и длительные задания (jobs);
  * интерактивные терминальные сессии через Windows ConPTY (pywinpty);
  * файлы, Git, инвентаризация;
  * allowlist рабочих каталогов, HMAC-канал, аудит без содержимого ввода.

Запускается под обычным пользователем Windows (не elevated).
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import queue
import re
import secrets
import stat
import subprocess
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from ctypes import wintypes
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs
from agent_channel import AgentChannel, ChannelError, PROTOCOL, read_request_body, send_json

try:
    from winpty import PTY
except Exception:  # noqa: BLE001
    PTY = None

BASE = Path(__file__).resolve().parent
JOBS_DIR = BASE / "jobs"
SESSIONS_STATE = BASE / "sessions.json"
TOKEN_FILE = BASE / "token.txt"
LOG_FILE = BASE / "agent.log"

HOST = "127.0.0.1"
VERSION = "0.4.15+bundle.5"
from agent_settings import load_settings, read_pairing, list_projects
_SETTINGS = load_settings(BASE)
PORT = _SETTINGS["port"]
ALLOWED_ROOTS = _SETTINGS["allowed_roots"]

DENY_PATTERNS = [
    r"\.ssh", r"\.aws", r"\.git-credentials", r"credentials\.yaml",
    r"\.dsh\\.credentials", r"secrets", r"token\.txt", r"\.env$",
    # Known browser credential/cookie/payment stores, not all of AppData.
    # Both separator styles matter for policy checks and synthetic fixtures.
    r"(?:^|[\\/])(?:Google[\\/]Chrome(?: Beta| Dev| SxS| for Testing)?|"
    r"Microsoft[\\/]Edge(?: Beta| Dev| SxS)?|Yandex[\\/]YandexBrowser|Chromium)"
    r"[\\/]User Data[\\/](?:[^\\/]+[\\/])*"
    r"(?:Login Data(?: For Account)?|Web Data|Account Web Data|Cookies|Local State|"
    r"Ya (?:Login Data|Passman Data|Credit Cards|Autofill Data))"
    r"(?:-(?:journal|wal|shm))?$",
    r"(?:^|[\\/])(?:Mozilla[\\/]Firefox[\\/]Profiles|\.mozilla[\\/]firefox)"
    r"[\\/][^\\/]+[\\/](?:logins(?:-backup)?\.json|"
    r"(?:key[34]\.db|cookies\.sqlite|signons\.sqlite)(?:-(?:journal|wal|shm))?)$",
    r"(?:^|[\\/])\.codex[\\/]auth\.json$",
]

MAX_READ_BYTES = 1_000_000
MAX_WRITE_BYTES = 5_000_000
DEFAULT_TIMEOUT = 120
MAX_TIMEOUT = 1800

MAX_SESSIONS = 4
SESSION_BUFFER_MAX = 1_000_000
SESSION_IDLE_TIMEOUT = 1800
SESSION_MAX_LIFETIME = 7200
SESSION_READ_MAX = 65536
SESSION_COLS, SESSION_ROWS = 120, 35

_jobs_lock = threading.Lock()
_job_journal_lock = threading.RLock()
_job_controls: dict[str, object] = {}
# A failed worker must not disappear behind an unchanged queued/running receipt.
# When a result cannot be persisted, this fail-closed overlay reserves the ID
# until restart. The original durable intent remains untouched and reconciliation
# then reports interrupted/unknown; it never reruns the command.
_job_result_failures = {}
_sessions_lock = threading.Lock()
_sessions: dict[str, "PtySession"] = {}

# --------------------------------------------------------------------------- #
# Codex session intelligence (read-only, отдельная политика)
# --------------------------------------------------------------------------- #
CODEX_POLICY_FILE = BASE / "codex_policy.json"
_CODEX_DEFAULT_POLICY = {
    "allowed_projects": [],
    "denied_projects": [],
    "max_messages": 200,
    "max_bytes_per_response": 200_000,
    "max_tail_messages": 40,
}
_codex_meta_cache: dict[str, dict] = {}
_codex_index_cache: dict[str, object] = {"mtime": 0, "map": {}}
_SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9\-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----|Bearer\s+[A-Za-z0-9._\-]{20,})"
)


def codex_policy() -> dict:
    try:
        from agent_settings import no_links
        no_links(CODEX_POLICY_FILE)
        if CODEX_POLICY_FILE.stat().st_size > 16384:
            raise ValueError("policy too large")
        data = json.loads(CODEX_POLICY_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or set(data) != set(_CODEX_DEFAULT_POLICY):
            raise ValueError("invalid policy")
        for key in ("allowed_projects", "denied_projects"):
            if not isinstance(data[key], list) or not all(isinstance(p, str) and is_allowed(p)[0] for p in data[key]):
                raise ValueError("policy outside configured workspaces")
        for key in ("max_messages", "max_bytes_per_response", "max_tail_messages"):
            if type(data[key]) is not int or not 1 <= data[key] <= _CODEX_DEFAULT_POLICY[key]:
                raise ValueError("invalid policy limit")
    except (OSError, ValueError):
        return dict(_CODEX_DEFAULT_POLICY)
    merged = dict(_CODEX_DEFAULT_POLICY)
    merged.update(data)
    return merged


def codex_homes() -> list[str]:
    homes = []
    env = os.environ.get("CODEX_HOME")
    if env:
        homes.append(env)
    homes.append(os.path.join(os.environ.get("USERPROFILE", ""), ".codex"))
    out, seen = [], set()
    for h in homes:
        try:
            rp = str(Path(h).resolve())
        except OSError:
            continue
        if rp not in seen and Path(rp).is_dir():
            seen.add(rp)
            out.append(rp)
    return out


def codex_project_allowed(cwd: str | None, policy: dict) -> bool:
    if not cwd:
        return False
    try:
        c = str(Path(cwd).resolve()).lower()
    except OSError:
        return False
    for d in policy.get("denied_projects", []):
        try:
            dd = str(Path(d).resolve()).lower()
        except OSError:
            continue
        if c == dd or c.startswith(dd + os.sep):
            return False
    for a in policy.get("allowed_projects", []):
        try:
            aa = str(Path(a).resolve()).lower()
        except OSError:
            continue
        if c == aa or c.startswith(aa + os.sep):
            return True
    return False


def _iter_rollout(path: str):
    if path.endswith(".zst"):
        try:
            import io
            import zstandard as zstd
        except ImportError:
            return
        with open(path, "rb") as raw:
            reader = zstd.ZstdDecompressor().stream_reader(raw)
            with io.TextIOWrapper(reader, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    yield line
    else:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                yield line


def _rollout_files(home: str, include_archived: bool = True) -> list[str]:
    files = []
    for sub in (["sessions"] + (["archived_sessions"] if include_archived else [])):
        root = os.path.join(home, sub)
        if not os.path.isdir(root):
            continue
        for dirpath, _dirs, names in os.walk(root):
            for n in names:
                if n.startswith("rollout-") and (n.endswith(".jsonl") or n.endswith(".jsonl.zst")):
                    files.append(os.path.join(dirpath, n))
    return files


def _session_meta(path: str) -> dict:
    try:
        st = os.stat(path)
    except OSError:
        return {}
    cached = _codex_meta_cache.get(path)
    if cached and cached.get("mtime") == st.st_mtime and cached.get("size") == st.st_size:
        return cached["meta"]
    meta = {"session_id": None, "thread_id": None, "parent_thread_id": None,
            "cwd": None, "timestamp": None, "is_subagent": False,
            "agent_nickname": None, "agent_path": None, "originator": None}
    try:
        for i, line in enumerate(_iter_rollout(path)):
            if i > 40:
                break
            try:
                obj = json.loads(line)
            except (ValueError, TypeError):
                continue
            if obj.get("type") == "session_meta":
                p = obj.get("payload") or {}
                source = p.get("source") if isinstance(p.get("source"), dict) else {}
                subagent = source.get("subagent") if isinstance(source.get("subagent"), dict) else {}
                spawn = subagent.get("thread_spawn") if isinstance(subagent.get("thread_spawn"), dict) else {}
                thread_id = p.get("session_id") or p.get("id")
                parent_thread_id = p.get("parent_thread_id") or spawn.get("parent_thread_id")
                meta = {
                    "session_id": p.get("id") or p.get("session_id"),
                    "thread_id": thread_id,
                    "parent_thread_id": parent_thread_id,
                    "cwd": p.get("cwd"),
                    "timestamp": p.get("timestamp") or obj.get("timestamp"),
                    "is_subagent": bool(parent_thread_id or subagent),
                    "agent_nickname": p.get("agent_nickname") or spawn.get("agent_nickname") or subagent.get("other"),
                    "agent_path": p.get("agent_path") or spawn.get("agent_path"),
                    "originator": p.get("originator"),
                }
                break
    except (OSError, ValueError):
        pass
    _codex_meta_cache[path] = {"mtime": st.st_mtime, "size": st.st_size, "meta": meta}
    return meta


def _session_names(home: str) -> dict:
    idx = os.path.join(home, "session_index.jsonl")
    try:
        st = os.stat(idx)
    except OSError:
        return {}
    if _codex_index_cache.get("mtime") == st.st_mtime:
        return _codex_index_cache["map"]  # type: ignore[return-value]
    names = {}
    try:
        with open(idx, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    o = json.loads(line)
                except (ValueError, TypeError):
                    continue
                if o.get("id"):
                    names[o["id"]] = {"thread_name": o.get("thread_name"),
                                      "updated_at": o.get("updated_at")}
    except OSError:
        pass
    _codex_index_cache["mtime"] = st.st_mtime
    _codex_index_cache["map"] = names
    return names


def _redact(text: str) -> tuple[str, int]:
    count = 0

    def repl(_m):
        nonlocal count
        count += 1
        return "[REDACTED]"

    return _SECRET_RE.sub(repl, text), count


def _extract_message(obj: dict) -> dict | None:
    if obj.get("type") != "response_item":
        return None
    p = obj.get("payload") or {}
    role = p.get("role")
    if role not in ("user", "assistant"):
        return None
    content = p.get("content")
    parts = []
    if isinstance(content, str):
        parts.append(content)
    elif isinstance(content, list):
        for c in content:
            if isinstance(c, str):
                parts.append(c)
            elif isinstance(c, dict):
                t = c.get("text") or c.get("input_text") or c.get("output_text")
                if isinstance(t, str):
                    parts.append(t)
    text = "\n".join(x for x in parts if x)
    if not text:
        return None
    return {"ordinal": obj.get("ordinal"), "timestamp": obj.get("timestamp"),
            "role": role, "text": text}


def codex_list_sessions(policy: dict, project: str | None, limit: int,
                        include_archived: bool) -> dict:
    items = []
    for home in codex_homes():
        names = _session_names(home)
        for path in _rollout_files(home, include_archived):
            meta = _session_meta(path)
            if not codex_project_allowed(meta.get("cwd"), policy):
                continue
            if project:
                try:
                    pj = str(Path(project).resolve()).lower()
                    cw = str(Path(meta["cwd"]).resolve()).lower() if meta.get("cwd") else ""
                except OSError:
                    continue
                if cw != pj and not cw.startswith(pj + os.sep):
                    continue
            sid = meta.get("session_id") or ""
            thread_id = meta.get("thread_id") or sid
            parent_thread_id = meta.get("parent_thread_id")
            index_meta = names.get(thread_id) or {}
            agent_name = meta.get("agent_nickname")
            is_subagent = bool(meta.get("is_subagent"))
            try:
                st = os.stat(path)
            except OSError:
                continue
            items.append({
                "session_id": sid, "short_id": (sid[:8] if sid else os.path.basename(path)[:20]),
                "thread_id": thread_id, "parent_thread_id": parent_thread_id,
                "is_subagent": is_subagent, "agent_nickname": agent_name,
                "agent_path": meta.get("agent_path"), "originator": meta.get("originator"),
                "cwd": meta.get("cwd"), "updated_at":
                datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
                "size_bytes": st.st_size, "compressed": path.endswith(".zst"),
                "thread_name": (agent_name or "Subagent") if is_subagent else index_meta.get("thread_name"),
                "parent_thread_name": index_meta.get("thread_name") if is_subagent else None,
                "source_home": os.path.basename(home),
            })
    items.sort(key=lambda x: x["updated_at"], reverse=True)
    return {"ok": True, "total": len(items), "returned": min(limit, len(items)),
            "sessions": items[:limit]}


def _find_session(policy: dict, session_id: str):
    for home in codex_homes():
        for path in _rollout_files(home, True):
            meta = _session_meta(path)
            sid = meta.get("session_id") or ""
            if sid == session_id or (sid and sid.startswith(session_id)) or \
                    os.path.basename(path).find(session_id) >= 0:
                if not codex_project_allowed(meta.get("cwd"), policy):
                    return None
                return path, meta
    return None


def codex_session_messages(policy: dict, session_id: str, after_ordinal: int,
                           limit: int, max_bytes: int) -> dict:
    found = _find_session(policy, session_id)
    if not found:
        return {"ok": False, "error": "session not found or project not allowed"}
    path, meta = found
    max_bytes = min(int(max_bytes or 100_000), int(policy.get("max_bytes_per_response", 200_000)))
    limit = min(int(limit or 50), int(policy.get("max_messages", 200)))
    out, used, redacted, last = [], 0, 0, after_ordinal
    for line in _iter_rollout(path):
        if used >= max_bytes or len(out) >= limit:
            break
        try:
            obj = json.loads(line)
        except (ValueError, TypeError):
            continue
        if obj.get("ordinal") is not None and obj["ordinal"] <= after_ordinal:
            continue
        msg = _extract_message(obj)
        if not msg:
            continue
        text, rc = _redact(msg["text"])
        redacted += rc
        if used + len(text) > max_bytes:
            break
        used += len(text)
        last = msg["ordinal"] if msg["ordinal"] is not None else last
        out.append({**msg, "text": text})
    return {"ok": True, "session_id": meta.get("session_id"),
            "thread_id": meta.get("thread_id"), "parent_thread_id": meta.get("parent_thread_id"),
            "is_subagent": bool(meta.get("is_subagent")), "agent_nickname": meta.get("agent_nickname"),
            "cwd": meta.get("cwd"), "messages": out, "count": len(out), "next_ordinal": last,
            "redacted": redacted, "truncated": len(out) >= limit}


def codex_session_tail(policy: dict, session_id: str, count: int) -> dict:
    found = _find_session(policy, session_id)
    if not found:
        return {"ok": False, "error": "session not found or project not allowed"}
    path, meta = found
    count = min(int(count or 20), int(policy.get("max_tail_messages", 40)))
    from collections import deque
    dq: deque = deque(maxlen=count)
    for line in _iter_rollout(path):
        try:
            obj = json.loads(line)
        except (ValueError, TypeError):
            continue
        msg = _extract_message(obj)
        if msg:
            dq.append(msg)
    out, redacted = [], 0
    for m in dq:
        text, rc = _redact(m["text"])
        redacted += rc
        out.append({**m, "text": text})
    return {"ok": True, "session_id": meta.get("session_id"),
            "thread_id": meta.get("thread_id"), "parent_thread_id": meta.get("parent_thread_id"),
            "is_subagent": bool(meta.get("is_subagent")), "agent_nickname": meta.get("agent_nickname"),
            "cwd": meta.get("cwd"), "messages": out, "count": len(out), "redacted": redacted,
            "note": "для .zst файл распаковывается потоково"}


def codex_handoff_status(policy: dict, project: str) -> dict:
    if not codex_project_allowed(project, policy):
        return {"ok": False, "error": "project not allowed"}
    try:
        root = Path(project).resolve()
        if not root.is_dir():
            return {"ok": False, "error": "project directory not found"}
    except (OSError, ValueError):
        return {"ok": False, "error": "invalid project path"}

    for name in (".codex-handoff.json", "codex-handoff.json", ".codex/handoff.json"):
        p = root / name
        if not p.exists():
            continue
        try:
            resolved = p.resolve()
            if p.is_symlink() or not resolved.is_relative_to(root):
                return {"ok": False, "error": "handoff symlink outside project not allowed"}
            if not p.is_file():
                return {"ok": False, "error": "handoff is not a regular file"}
            if p.stat().st_size > 65536:
                return {"ok": False, "error": "handoff file exceeds 64 KiB limit"}
            data = json.loads(p.read_text(encoding="utf-8", errors="strict"))
            if not isinstance(data, dict):
                return {"ok": False, "error": "handoff must be a JSON object"}
        except (OSError, UnicodeError, ValueError, json.JSONDecodeError) as exc:
            return {"ok": False, "error": f"bad handoff: {type(exc).__name__}"}

        git_head = None
        try:
            result = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(root),
                                    capture_output=True, text=True, timeout=10,
                                    stdin=subprocess.DEVNULL)
            if result.returncode == 0:
                git_head = result.stdout.strip() or None
        except (OSError, subprocess.TimeoutExpired):
            pass
        git_data = data.get("git") if isinstance(data.get("git"), dict) else {}
        reported_head = str(git_data.get("head") or "") or None
        sha_verified = bool(git_head and reported_head and reported_head.lower() == git_head.lower())
        stale = (not sha_verified) if git_head and reported_head else None

        validation_errors = []
        if data.get("schema_version") == "1.0":
            for field in ("project", "generated_at", "producer", "task", "git", "completed",
                          "verification", "risks", "next_actions", "data_classification"):
                if field not in data:
                    validation_errors.append("missing:" + field)
            task = data.get("task")
            if not isinstance(task, dict) or task.get("status") not in (
                    "done", "in_progress", "blocked", "needs_review"):
                validation_errors.append("invalid:task.status")
            if not reported_head:
                validation_errors.append("missing:git.head")
        red, redactions = _redact(json.dumps(data, ensure_ascii=False))
        return {"ok": True, "found": True, "path": str(p),
                "handoff": json.loads(red), "schema_version": data.get("schema_version"),
                "git_head_current": git_head, "git_head_reported": reported_head,
                "head_verified": sha_verified, "stale": stale,
                "contract_valid": not validation_errors if data.get("schema_version") == "1.0" else None,
                "validation_errors": validation_errors, "redactions": redactions}
    return {"ok": True, "found": False,
            "hint": "Codex should write .codex-handoff.json in the project root"}


def now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def log(msg: str) -> None:
    try:
        with LOG_FILE.open("a", encoding="utf-8") as fh:
            fh.write(f"{now()} {msg}\n")
    except OSError:
        pass


def load_token() -> str:
    return read_pairing(BASE)


TOKEN = load_token()
AGENT_CHANNEL = AgentChannel(TOKEN)


from workspace_paths import WorkspacePaths, WorkspacePathError

# Bind once to configured directory identities. File API operations below use
# pinned directories and validated handles, not a check-then-open pathname.
FILE_PATHS = WorkspacePaths(ALLOWED_ROOTS, DENY_PATTERNS)
# Journal authority is the installed Agent directory, not user workspace scope.
# Capture its identity and use the same native-tested directory pin for Jobs.
_JOB_PATHS = WorkspacePaths([BASE])


def is_allowed(path: str) -> tuple[bool, str]:
    try:
        FILE_PATHS.check(path)
    except (OSError, ValueError, TypeError) as exc:
        return False, f"bad path: {exc}"
    return True, ""


from artifact_peer import Peer
from dev_file_api import DevFileAPI, DevFileError
from safe_git_worktree import SafeGitWorktree, GitWorktreeError
from browser_proxy import BrowserProxy
from gui_executor import GUIError
from gui_remote import GUIExecutorRemote
from image_transport import PreviewError, preview_gui, preview_browser

ARTIFACT_PEER = Peer(BASE / "artifacts", lambda p: is_allowed(str(p))[0])
DEV_API = DevFileAPI(lambda p: is_allowed(str(p))[0], BASE / "dev-file-journal")
GIT_WORKTREE = SafeGitWorktree(lambda p: is_allowed(str(p))[0])
BROWSER = BrowserProxy(BASE / "playwright-worker")
GUI = GUIExecutorRemote(BASE / "gui-captures")


def normalize_terminal(text: str) -> str:
    """Убирает ANSI/OSC, backspace и промежуточные перерисовки строк (CR).

    Содержимое не теряется: для каждой строки остаётся её последнее состояние,
    которым терминал и закончил отрисовку.
    """
    text = re.sub(r"\x1b\][^\x07\x1b]*(\x07|\x1b\\)?", "", text)
    text = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", text)
    text = re.sub(r"\x1b[@-_]", "", text)
    buf: list[str] = []
    for ch in text:
        if ch == "\b":
            if buf:
                buf.pop()
        elif ch in ("\x00", "\x07"):
            continue
        else:
            buf.append(ch)
    text = "".join(buf)
    text = text.replace("\r\n", "\n")
    lines = []
    for line in text.split("\n"):
        if "\r" in line:
            # Эмуляция каретки: каждый сегмент перезаписывает начало строки,
            # хвост предыдущего содержимого сохраняется (как в терминале).
            current = ""
            for seg in line.split("\r"):
                if not seg:
                    continue
                current = seg + current[len(seg):] if len(current) > len(seg) else seg
            line = current
        lines.append(line)
    return "\n".join(lines)



JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$")
JOB_KEEPER_PROTOCOL = "blazar-windows-job-keeper-v1"
JOB_KEEPER_SHA256 = "d297829dc417e5dc27282fe6fa27f6d0a0007f86ba52aff507f839eff7dbb470"


JOB_STATES = frozenset(("queued", "starting", "running", "cancel_requested",
                        "cancelled", "finished", "failed", "error", "interrupted",
                        "orphaned_running", "possibly_running", "unknown_result",
                        "journal_error"))
JOB_TERMINAL = frozenset(("cancelled", "finished", "failed", "error", "interrupted"))
_WINDOWS_RESERVED = frozenset(("CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
                               *(f"COM{i}" for i in range(1, 10)),
                               *(f"LPT{i}" for i in range(1, 10))))
_WIN32 = None


class JobStorageError(OSError):
    """Fail closed: an occupied/unsafe journal is never a new job."""


def job_terminal_verified(record: dict) -> bool:
    state, code = record.get("state"), record.get("exit_code")
    if state in ("finished", "failed"):
        return type(code) is int and ((state == "finished") == (code == 0))
    if state in ("cancelled", "error", "interrupted"):
        return (record.get("process_exit_confirmed") is True
                or not record.get("pid") and record.get("spawn_attempted") is False)
    return False


def _win32():
    global _WIN32
    if os.name != "nt":
        raise OSError("Windows process handles are required for jobs")
    if _WIN32 is None:
        api = ctypes.WinDLL("kernel32", use_last_error=True)
        H, D, B, P = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, ctypes.c_void_p
        signatures = {
            "CreateFileW": ([wintypes.LPCWSTR, D, D, P, D, D, H], H),
            "CloseHandle": ([H], B),
            "GetFileInformationByHandle": ([H, P], B),
            "GetFinalPathNameByHandleW": ([H, wintypes.LPWSTR, D, D], D),
            "OpenProcess": ([D, B, D], H),
            "GetProcessTimes": ([H, P, P, P, P], B),
            "WaitForSingleObject": ([H, D], D),
            "DuplicateHandle": ([H, H, H, ctypes.POINTER(H), D, B, D], B),
            "CreateJobObjectW": ([P, wintypes.LPCWSTR], H),
            "OpenJobObjectW": ([D, B, wintypes.LPCWSTR], H),
            "AssignProcessToJobObject": ([H, H], B),
            "IsProcessInJob": ([H, H, P], B),
            "TerminateJobObject": ([H, wintypes.UINT], B),
            "QueryInformationJobObject": ([H, ctypes.c_int, P, D, P], B),
            "CreateToolhelp32Snapshot": ([D, D], H),
            "Thread32First": ([H, P], B), "Thread32Next": ([H, P], B),
            "OpenThread": ([D, B, D], H),
            "GetProcessIdOfThread": ([H], D), "ResumeThread": ([H], D),
        }
        for name, (args, result) in signatures.items():
            function = getattr(api, name)
            function.argtypes, function.restype = args, result
        _WIN32 = api
    return _WIN32


def _win_error() -> OSError:
    return ctypes.WinError(ctypes.get_last_error())


def _plain_path(path: Path, *, missing: bool = False, directory: bool = False) -> None:
    """Reject reparse points, symlinks and multi-linked files in every component."""
    for current in reversed((path, *path.parents)):
        try:
            info = current.lstat()
        except FileNotFoundError:
            if missing and current == path:
                return
            raise JobStorageError(f"missing job path: {current}")
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise JobStorageError(f"reparse point refused: {current}")
        is_directory = current != path or directory
        if is_directory and not stat.S_ISDIR(info.st_mode):
            raise JobStorageError(f"job path is not a directory: {current}")
        if not is_directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
            raise JobStorageError(f"job file must be a single regular file: {current}")


def _ensure_jobs_root() -> None:
    try:
        path, root = _JOB_PATHS._candidate(JOBS_DIR)
        with _JOB_PATHS._directory(path, root, create=True):
            pass
    except WorkspacePathError as exc:
        raise JobStorageError(str(exc)) from exc


@contextmanager
def _job_storage(job_id: str, *, create: bool = False, exclusive: bool = False):
    """Pin full ancestry against rename and reparse mutation during file access."""
    d = job_dir(job_id)
    try:
        path, root = _JOB_PATHS._candidate(JOBS_DIR)
        # READ_ATTRIBUTES-only handles do not enforce Windows share exclusion.
        # Reuse the native-tested LIST_DIRECTORY/share-READ pin, including BASE
        # and all its ancestors; mkdir happens only under this retained lease.
        with _JOB_PATHS._directory(path, root, create=True):
            if create:
                d.mkdir(exist_ok=not exclusive)
            with _JOB_PATHS._directory(d, root):
                yield d
    except WorkspacePathError as exc:
        raise JobStorageError(str(exc)) from exc


def _job_file(d: Path, name: str, mode: str):
    """Open without following a file link; truncate only after handle validation."""
    path = d / name
    _plain_path(path, missing=mode != "rb")
    if os.name != "nt":
        flags = os.O_RDONLY if mode == "rb" else os.O_WRONLY | os.O_CREAT
        flags |= getattr(os, "O_NOFOLLOW", 0)
        if mode == "xb":
            flags |= os.O_EXCL
        fd = os.open(path, flags, 0o600)
        f = os.fdopen(fd, "rb" if mode == "rb" else "wb")
    else:
        import msvcrt

        class FileInformation(ctypes.Structure):
            _fields_ = [("attributes", wintypes.DWORD), ("created", wintypes.FILETIME),
                        ("accessed", wintypes.FILETIME), ("written", wintypes.FILETIME),
                        ("volume", wintypes.DWORD), ("size_hi", wintypes.DWORD),
                        ("size_lo", wintypes.DWORD), ("links", wintypes.DWORD),
                        ("index_hi", wintypes.DWORD), ("index_lo", wintypes.DWORD)]

        api = _win32()
        access = 0x80000000 if mode == "rb" else 0x40000000
        disposition = 3 if mode == "rb" else 1 if mode == "xb" else 4
        handle = api.CreateFileW(str(path), access, 7, None, disposition, 0x00200000, None)
        if handle == ctypes.c_void_p(-1).value:
            raise _win_error()
        try:
            info = FileInformation()
            if not api.GetFileInformationByHandle(handle, ctypes.byref(info)):
                raise _win_error()
            if info.attributes & (0x400 | 0x10) or info.links != 1:
                raise JobStorageError("unsafe job file handle")
            final_path = ctypes.create_unicode_buffer(32768)
            length = api.GetFinalPathNameByHandleW(handle, final_path, len(final_path), 0)
            if not length or length >= len(final_path):
                raise JobStorageError("cannot verify job file path")
            actual = final_path.value.removeprefix("\\\\?\\")
            if os.path.normcase(os.path.abspath(actual)) != os.path.normcase(str(path.absolute())):
                raise JobStorageError("job file resolved outside its directory")
            fd = msvcrt.open_osfhandle(int(handle), os.O_BINARY | (os.O_RDONLY if mode == "rb" else os.O_WRONLY))
            handle = None  # fd owns the handle now.
            f = os.fdopen(fd, "rb" if mode == "rb" else "wb")
        finally:
            if handle is not None:
                api.CloseHandle(handle)
    if mode == "wb":
        try:
            f.truncate(0)
        except OSError:
            f.close()
            raise
    return f


def valid_job_id(job_id: str) -> bool:
    """A job identifier is a safe single directory name, never a path."""
    return (isinstance(job_id, str) and JOB_ID_RE.fullmatch(job_id) is not None
            and job_id.upper() not in _WINDOWS_RESERVED)


def job_dir(job_id: str) -> Path:
    if not valid_job_id(job_id):
        raise ValueError("invalid job_id")
    return JOBS_DIR / job_id


def read_status(job_id: str) -> dict:
    with _job_journal_lock:
        failure = _job_result_failures.get(job_id) if isinstance(job_id, str) else None
        if failure is not None:
            return dict(failure)
        status = _read_status_unlocked(job_id)
        if not status and isinstance(job_id, str) and job_id in _job_controls:
            # A retained process is an occupied identity even if its directory
            # vanished. Never let job_start interpret it as a fresh command.
            return {"job_id": job_id, "state": "journal_error", "journal_error": True,
                    "may_be_running": True, "spawn_attempted": True,
                    "process_exit_confirmed": False,
                    "error": "known process controller has no durable job receipt"}
        return status


def remember_job_result_failure(job_id: str, error: str, *, spawned: bool, confirmed: bool) -> None:
    """Block an occupied identity without overwriting an unreadable journal."""
    with _job_journal_lock:
        _job_result_failures[job_id] = {
            "job_id": job_id, "state": "journal_error", "journal_error": True,
            "may_be_running": spawned and not confirmed, "spawn_attempted": spawned,
            "process_exit_confirmed": confirmed, "error": str(error)[:2000],
        }


def _read_status_unlocked(job_id: str) -> dict:
    try:
        _ensure_jobs_root()
        d = job_dir(job_id)
        try:
            d.lstat()
        except FileNotFoundError:
            return {}  # Only a never-reserved directory is a new identity.
        with _job_storage(job_id) as d:
            with _job_file(d, "status.json", "rb") as source:
                raw = source.read(MAX_READ_BYTES + 1)
            if len(raw) > MAX_READ_BYTES:
                raise JobStorageError("journal too large")
            data = json.loads(raw.decode("utf-8"))
            if (not isinstance(data, dict) or data.get("state") not in JOB_STATES
                    or data.get("job_id", job_id) != job_id):
                raise JobStorageError("invalid journal schema")
            return data
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        return {"job_id": job_id, "state": "journal_error", "journal_error": True,
                "may_be_running": True, "error": str(exc)}


def write_status(job_id: str, data: dict) -> None:
    """Atomic replacement protects the journal against concurrent reads/crashes."""
    with _job_journal_lock:
        _write_status_unlocked(job_id, data)


def _write_status_unlocked(job_id: str, data: dict) -> None:
    with _job_storage(job_id, create=True) as d:
        try:
            # On Windows full-path os.replace conflicts with the anti-reparse
            # directory pin. The helper keeps CREATE_NEW source ownership,
            # flushes/fsyncs, then renames by source handle in the same parent.
            _JOB_PATHS.write(d / "status.json", json.dumps(data, ensure_ascii=False, indent=1),
                             max_bytes=MAX_WRITE_BYTES)
        except WorkspacePathError as exc:
            raise JobStorageError(str(exc)) from exc


def _process_created(handle) -> str:
    times = [wintypes.FILETIME() for _ in range(4)]
    if not _win32().GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
        raise _win_error()
    return str((times[0].dwHighDateTime << 32) | times[0].dwLowDateTime)


def _verified_process(record: dict):
    identity = record.get("process_identity")
    if (not isinstance(identity, dict) or type(record.get("pid")) is not int
            or record["pid"] <= 0 or identity.get("pid") != record["pid"]
            or not re.fullmatch(r"[0-9]{1,30}", str(identity.get("created", "")))):
        raise OSError("process identity unavailable; PID-only termination is forbidden")
    api = _win32()
    handle = api.OpenProcess(0x100000 | 0x1000, False, record["pid"])
    if not handle:
        if ctypes.get_last_error() in (87, 1168):
            return None
        raise _win_error()
    try:
        if _process_created(handle) != identity["created"]:
            api.CloseHandle(handle)
            return None
        return handle
    except Exception:
        api.CloseHandle(handle)
        raise


def inspect_job_process(record: dict) -> tuple[str, str]:
    """Liveness has three outcomes; an access/query failure is never 'dead'."""
    handle = None
    try:
        handle = _verified_process(record)
        if handle is None:
            return "gone", "original process absent or PID identity changed"
        state = _win32().WaitForSingleObject(handle, 0)
        if state == 258:
            return "alive", "creation-time identity verified"
        if state == 0:
            return "gone", "original process exited; tree result is unknown"
        raise _win_error()
    except OSError as exc:
        return "unknown", str(exc)
    finally:
        if handle is not None:
            _win32().CloseHandle(handle)


class WindowsJobProcess:
    """One retained process handle and Job Object; never terminate by bare PID.

    Launch suspended, bind/persist identity, and prove a separate keeper READY
    before resume. No kill-on-close: Agent crash must not silently kill user work.
    If both owners are lost, the outcome remains unknown without automatic retry.
    """

    def __init__(self, argv, cwd, out, err, execution_id):
        self.argv, self.cwd, self.out, self.err = argv, cwd, out, err
        self.execution_id = execution_id
        self.job_name = "Local\\BlazarJob-" + execution_id
        self.proc = None
        self.job_handle = None
        self.assigned = self.cancelled = self.resumed = False
        self.identity = None
        self.keeper = self.keeper_identity = self._keeper_messages = None
        self._keeper_ready = self._keeper_finished = False
        self._keeper_reader = None

    def spawn(self):
        api = _win32()
        ctypes.set_last_error(0)
        self.job_handle = api.CreateJobObjectW(None, self.job_name)
        if not self.job_handle:
            raise _win_error()
        if ctypes.get_last_error() == 183:
            raise OSError("job object identity already exists")
        self.proc = subprocess.Popen(self.argv, cwd=self.cwd or None,
                                     stdout=self.out, stderr=self.err,
                                     stdin=subprocess.DEVNULL,
                                     creationflags=0x08000000 | 0x00000004)
        process_handle = int(self.proc._handle)
        self.identity = {"pid": self.proc.pid, "created": _process_created(process_handle)}
        if not api.AssignProcessToJobObject(self.job_handle, process_handle):
            raise _win_error()
        self.assigned = True

    @staticmethod
    def _read_keeper_output(stream, messages):
        # One bounded reader per owned process; no concurrent readline or an
        # unbounded communicate waiting for a deliberately long-lived keeper.
        try:
            for _ in range(5):
                raw = stream.readline(4097)
                if not raw:
                    messages.put_nowait(OSError("keeper output ended"))
                    return
                if len(raw) > 4096 or not raw.endswith(b"\n"):
                    raise OSError("oversized or incomplete keeper response")
                try:
                    value = json.loads(raw.decode("ascii"))
                except (UnicodeError, ValueError) as exc:
                    raise OSError("invalid keeper response") from exc
                if not isinstance(value, dict):
                    raise OSError("keeper response is not an object")
                messages.put_nowait(value)
            raise OSError("keeper emitted too many frames")
        except (OSError, ValueError, queue.Full) as exc:
            try:
                messages.put_nowait(OSError(str(exc)))
            except queue.Full:
                pass
        finally:
            stream.close()

    def _keeper_message(self, timeout):
        try:
            value = self._keeper_messages.get(timeout=timeout)
        except queue.Empty as exc:
            raise OSError("keeper response timeout; command must not be resumed or replayed") from exc
        if isinstance(value, BaseException):
            raise value
        return value

    def _keeper_common(self):
        return {"protocol": JOB_KEEPER_PROTOCOL, "execution_id": self.execution_id,
                "keeper_pid": self.keeper_identity["pid"], "keeper_created": self.keeper_identity["created"],
                "root_pid": self.identity["pid"], "root_created": self.identity["created"]}

    def start_keeper(self):
        if self.keeper is not None or not self.assigned or self.resumed:
            raise OSError("keeper requires one original assigned suspended process")
        path, root = _JOB_PATHS._candidate(BASE / "windows_job_keeper.py")
        # The helper and every ancestor stay pinned against writes, rename and
        # reparse replacement until the verified script proves READY.
        with _JOB_PATHS._directory(path.parent, root) as parent, \
                _JOB_PATHS._file(parent, path.name, read=True, directory=False) as (stream, info):
            raw = stream.read(131073)
            if info.st_size > 131072 or len(raw) > 131072 or hashlib.sha256(raw).hexdigest() != JOB_KEEPER_SHA256:
                raise OSError("keeper source does not match reviewed bytes")
            python = Path(getattr(sys, "_base_executable", sys.executable)).absolute()
            _plain_path(python)
            env = {key: value for key, value in os.environ.items()
                   if key.upper() in {"SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "TEMP", "TMP"}}
            # Unbuffered stdio also prevents CPython's final stdout flush from
            # turning a successful drain into exit 120 after the Agent is gone.
            self.keeper = subprocess.Popen([str(python), "-I", "-B", "-u", str(path)], cwd=BASE,
                env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                close_fds=True, bufsize=0, creationflags=0x08000000)
            # A Windows venv launcher can be an extra wrapper. Direct base Python
            # plus HELLO must prove that this Popen handle is the executing helper.
            self.keeper_identity = {"pid": self.keeper.pid,
                                    "created": _process_created(int(self.keeper._handle))}
            self._keeper_messages = queue.Queue(maxsize=6)
            self._keeper_reader = threading.Thread(target=self._read_keeper_output,
                args=(self.keeper.stdout, self._keeper_messages), daemon=True)
            self._keeper_reader.start()
            hello = {"protocol": JOB_KEEPER_PROTOCOL, "state": "hello",
                     "keeper_pid": self.keeper_identity["pid"], "keeper_created": self.keeper_identity["created"]}
            if self._keeper_message(8) != hello or self.keeper.poll() is not None:
                raise OSError("keeper HELLO does not match retained owned process")
            handles = {}
            for name, handle, rights in (("job_handle", self.job_handle, 4),
                                         ("process_handle", int(self.proc._handle), 0x101000)):
                target = wintypes.HANDLE()
                if not _win32().DuplicateHandle(ctypes.c_void_p(-1), handle, int(self.keeper._handle),
                        ctypes.byref(target), rights, False, 0):
                    raise _win_error()
                handles[name] = str(target.value)
            request = {**self._keeper_common(), **handles}
            data = (json.dumps(request, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
            if len(data) > 2048:
                raise OSError("keeper setup exceeded bound")
            if self.keeper.stdin.write(data) != len(data):
                raise OSError("keeper setup delivery incomplete")
            self.keeper.stdin.close()
            if self._keeper_message(8) != {**self._keeper_common(), "state": "ready"} or self.keeper.poll() is not None:
                raise OSError("keeper did not prove original job/process ownership")
            self._keeper_ready = True

    def _finish_keeper(self, *, require_ack):
        if self.keeper is None or self._keeper_finished:
            return
        # Never discard the remaining management handle while tree state is
        # uncertain. Only an empty original job authorizes owned helper cleanup.
        if self.job_handle is None or self.active_count() != 0:
            raise OSError("keeper must retain management while the job is active or unknown")
        try:
            if self.keeper.stdin and not self.keeper.stdin.closed:
                self.keeper.stdin.close()
            if require_ack:
                deadline = time.monotonic() + 5
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise OSError("keeper completion acknowledgement timeout")
                    message = self._keeper_message(remaining)
                    if message == {**self._keeper_common(), "state": "query_unavailable"}:
                        continue
                    if message != {**self._keeper_common(), "state": "complete", "active_count": 0}:
                        raise OSError("keeper completion acknowledgement mismatch")
                    break
            code = self.keeper.wait(timeout=5)
            if require_ack and code != 0:
                raise OSError("keeper exited without a clean completion")
        finally:
            # This branch already proved the exact original tree is empty. A
            # retained Popen handle, never a PID, can close its stuck own helper.
            if self.keeper.poll() is None:
                self.keeper.terminate()
                self.keeper.wait(timeout=5)
            if self._keeper_reader:
                self._keeper_reader.join(timeout=1)
            self._keeper_finished = self.keeper.poll() is not None

    def resume(self):
        if not self._keeper_ready or self.keeper is None or self.keeper.poll() is not None:
            raise OSError("live verified keeper required before command resume")
        class ThreadEntry(ctypes.Structure):
            _fields_ = [("size", wintypes.DWORD), ("usage", wintypes.DWORD),
                        ("tid", wintypes.DWORD), ("pid", wintypes.DWORD),
                        ("base_priority", wintypes.LONG), ("delta_priority", wintypes.LONG),
                        ("flags", wintypes.DWORD)]

        api = _win32()
        snapshot = api.CreateToolhelp32Snapshot(4, 0)
        if snapshot == ctypes.c_void_p(-1).value:
            raise _win_error()
        thread = None
        try:
            entry = ThreadEntry()
            entry.size = ctypes.sizeof(entry)
            found = []
            more = api.Thread32First(snapshot, ctypes.byref(entry))
            while more:
                if entry.pid == self.proc.pid:
                    found.append(entry.tid)
                more = api.Thread32Next(snapshot, ctypes.byref(entry))
            if len(found) != 1:
                raise OSError("suspended process primary thread is not unambiguous")
            thread = api.OpenThread(2 | 0x0800, False, found[0])
            if not thread or api.GetProcessIdOfThread(thread) != self.proc.pid:
                raise OSError("cannot verify suspended process thread")
            if api.ResumeThread(thread) != 1:
                raise OSError("cannot resume exactly one suspended primary thread")
            self.resumed = True
        finally:
            if thread:
                api.CloseHandle(thread)
            api.CloseHandle(snapshot)

    def active_count(self):
        class Accounting(ctypes.Structure):
            _fields_ = [("times", ctypes.c_longlong * 4), ("faults", wintypes.DWORD),
                        ("total", wintypes.DWORD), ("active", wintypes.DWORD),
                        ("terminated", wintypes.DWORD)]

        info = Accounting()
        if not _win32().QueryInformationJobObject(self.job_handle, 1, ctypes.byref(info),
                                                 ctypes.sizeof(info), None):
            raise _win_error()
        return info.active

    def wait(self):
        result = self.proc.wait()
        while self.active_count():
            time.sleep(0.1)
        self._finish_keeper(require_ack=True)
        return result

    def finished_result(self):
        result = self.proc.poll()
        return result if result is not None and self.active_count() == 0 else None

    def terminate(self):
        if self.proc is None:
            return True
        requested = False
        root_was_done = self.proc.poll() is not None
        if self.assigned:
            if self.active_count():
                if not _win32().TerminateJobObject(self.job_handle, 0xB1A2):
                    raise _win_error()
                requested = True
            deadline = time.monotonic() + 10
            while self.active_count():
                if time.monotonic() >= deadline:
                    return False
                time.sleep(0.05)
        else:
            self.proc.terminate()  # Popen retains the original Windows handle.
            requested = True
        self.proc.wait(timeout=10)
        self.cancelled = requested and (self.proc.returncode == 0xB1A2 or root_was_done or not self.assigned)
        return True

    def close(self):
        # On uncertain termination retain the independent keeper. It owns no
        # authority to execute/retry/kill; it exits only after proven active0.
        if self.keeper is not None and not self._keeper_finished:
            try:
                self._finish_keeper(require_ack=False)
            except (OSError, subprocess.SubprocessError):
                pass
        if self.job_handle:
            _win32().CloseHandle(self.job_handle)
            self.job_handle = None


class RecoveredJobProcess(WindowsJobProcess):
    """Reopen only a verified original process that is still in its named job."""

    def __init__(self, record):
        self.proc = None
        self.job_handle = None
        self.process_handle = None
        self.keeper = None  # Reopened authority uses membership, not a stored keeper PID.
        self.assigned = True
        self.cancelled = False
        self.identity = record.get("process_identity")
        self.execution_id = record.get("execution_id")
        if not re.fullmatch(r"[0-9a-f]{32}", str(self.execution_id or "")):
            raise OSError("job execution identity unavailable")
        expected = "Local\\BlazarJob-" + self.execution_id
        if record.get("job_object") != expected:
            raise OSError("job object identity unavailable")
        try:
            self.process_handle = _verified_process(record)
            if self.process_handle is None:
                raise OSError("original process absent or PID identity changed")
            self.job_handle = _win32().OpenJobObjectW(4 | 8, False, expected)
            if not self.job_handle:
                raise OSError("original job handle unavailable; manual verification required")
            member = wintypes.BOOL()
            if (not _win32().IsProcessInJob(self.process_handle, self.job_handle, ctypes.byref(member))
                    or not member.value):
                raise OSError("original process is not a member of the recorded job")
        except Exception:
            self.close()
            raise

    def finished_result(self):
        return None  # Root exit code alone does not establish the historical tree result.

    def terminate(self):
        if self.active_count() == 0:
            return False  # Do not claim an already finished orphan was cancelled.
        if not _win32().TerminateJobObject(self.job_handle, 1):
            raise _win_error()
        deadline = time.monotonic() + 10
        while self.active_count():
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.05)
        self.cancelled = True
        return True

    def close(self):
        super().close()
        if self.process_handle:
            _win32().CloseHandle(self.process_handle)
            self.process_handle = None


def run_job(job_id: str, command: str, cwd: str | None, shell: str) -> None:
    out = err = control = None
    started = time.time()
    try:
        if shell == "bash":
            argv = ["bash", "-lc", command]
        else:
            argv = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                    "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new(); " + command]
        with _jobs_lock:
            queued = read_status(job_id)
            if not queued or queued.get("journal_error"):
                raise JobStorageError("reserved job journal unavailable before process creation: "
                                      + str(queued.get("error", "missing receipt")))
            if queued.get("state") != "queued":
                return  # The request was cancelled before the worker spawned.
            with _job_storage(job_id) as d:
                out = _job_file(d, "stdout.log", "wb")
                err = _job_file(d, "stderr.log", "wb")
            execution_id = uuid.uuid4().hex
            control = WindowsJobProcess(argv, cwd, out, err, execution_id)
            queued.update({"state": "starting", "spawn_attempted": True,
                           "execution_id": execution_id, "job_object": control.job_name})
            write_status(job_id, queued)  # Persist uncertainty BEFORE creating a process.
            control.spawn()
            queued.update({"state": "running", "pid": control.proc.pid,
                           "process_identity": control.identity, "started_at": now()})
            write_status(job_id, queued)  # The process is still suspended here.
            control.start_keeper()
            queued["keeper_identity"] = dict(control.keeper_identity)
            queued["keeper_protocol"] = JOB_KEEPER_PROTOCOL
            write_status(job_id, queued)  # READY proof is durable before command resume.
            # read_status can inspect controls under the journal lock without
            # reversing the established jobs -> journal lock order.
            with _job_journal_lock:
                _job_controls[job_id] = control
            control.resume()
        code = control.wait()
        with _jobs_lock:
            current = read_status(job_id)
            if not current or current.get("journal_error"):
                remember_job_result_failure(job_id, "result journal unavailable after process exit: "
                                            + str(current.get("error", "missing receipt")),
                                            spawned=True, confirmed=True)
                log(f"job {job_id} result journal unavailable after process exit")
                return  # Never overwrite evidence of a damaged/unsafe journal.
            result_state = ("cancelled" if control.cancelled or current.get("state") == "cancelled"
                            else "finished" if code == 0 else "failed")
            current.update({
                "state": result_state, "exit_code": code,
                "finished_at": now(), "duration_s": round(time.time() - started, 2),
                "process_exit_confirmed": True, "may_be_running": False,
            })
            write_status(job_id, current)
    except Exception as exc:  # noqa: BLE001
        with _jobs_lock:
            current = read_status(job_id)
            spawned = control is not None and control.proc is not None
            confirmed = not spawned
            if spawned:
                try:
                    confirmed = control.terminate()
                except Exception:
                    confirmed = False
            if not current or current.get("journal_error"):
                remember_job_result_failure(job_id, str(exc), spawned=spawned, confirmed=confirmed)
                log(f"job {job_id} journal unavailable; process_exit_confirmed={confirmed}")
            else:
                # This branch reports controller/journal failure, not a command
                # exit failure. Preserve an observed exit code without inventing
                # the contradictory terminal state "failed" with exit_code 0.
                current.update({"state": "error" if confirmed else "possibly_running",
                                "error": str(exc), "spawn_attempted": spawned,
                                "process_exit_confirmed": confirmed, "may_be_running": not confirmed})
                if spawned:
                    current["pid"] = control.proc.pid
                    current["process_identity"] = control.identity
                if confirmed:
                    current["finished_at"] = now()
                    if spawned:
                        current["exit_code"] = control.proc.returncode
                try:
                    write_status(job_id, current)
                except OSError as journal_error:
                    remember_job_result_failure(job_id, str(exc) + "; result persistence failed: "
                                                + str(journal_error), spawned=spawned, confirmed=confirmed)
                    log(f"job {job_id} status write failed; process_exit_confirmed={confirmed}")
    finally:
        with _jobs_lock, _job_journal_lock:
            _job_controls.pop(job_id, None)
        if control:
            control.close()
        for output in (out, err):
            if output:
                output.close()

def ps_json(script: str) -> dict:
    try:
        p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                            "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new(); " + script],
                           capture_output=True, timeout=30,
                           creationflags=0x08000000 if os.name == "nt" else 0)
        text = p.stdout.decode("utf-8", "replace").strip()
        return json.loads(text) if text else {}
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError) as exc:
        return {"error": str(exc)}


def shell_spec(shell: str, command: str | None) -> tuple[str, str | None]:
    if command:
        return ("cmd.exe", '/c "' + command + '"')
    s = (shell or "powershell").lower()
    if s in ("powershell", "ps", "pwsh"):
        return ("powershell.exe",
                '-NoLogo -NoProfile -NoExit -Command "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new(); chcp 65001 > $null"')
    if s == "python":
        return (sys.executable, "-i")
    if s == "node":
        return ("node.exe", None)
    if s == "cmd":
        return ("cmd.exe", None)
    if s == "codex":
        return ("powershell.exe", '-NoLogo -NoProfile -NoExit -Command "codex"')
    return ("powershell.exe",
            '-NoLogo -NoProfile -NoExit -Command "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new(); chcp 65001 > $null"')


class PtySession:
    def __init__(self, sid: str, pty, command: str, shell: str, cwd: str, key: str = ""):
        self.sid = sid
        self.pty = pty
        self.command = command
        self.shell = shell
        self.cwd = cwd
        self.key = key
        self.buffer = bytearray()
        self.base = 0
        self.lock = threading.Lock()
        self.alive = True
        self.created = time.time()
        self.last_activity = time.time()
        self.pid = getattr(pty, "pid", None)
        self.reader = threading.Thread(target=self._read_loop, daemon=True)
        self.reader.start()

    def _read_loop(self) -> None:
        while True:
            with self.lock:
                if not self.alive:
                    return
            try:
                chunk = self.pty.read(blocking=False)
            except Exception:  # noqa: BLE001
                chunk = ""
            if chunk:
                data = chunk.encode("utf-8", "replace") if isinstance(chunk, str) else chunk
                with self.lock:
                    self.buffer.extend(data)
                    self.last_activity = time.time()
                    overflow = len(self.buffer) - SESSION_BUFFER_MAX
                    if overflow > 0:
                        del self.buffer[:overflow]
                        self.base += overflow
            else:
                try:
                    alive = self.pty.isalive()
                except Exception:  # noqa: BLE001
                    alive = False
                if not alive:
                    with self.lock:
                        self.alive = False
                    return
                time.sleep(0.03)

    def write(self, text: str) -> None:
        self.pty.write(text)
        self.last_activity = time.time()

    def output(self, offset: int, max_bytes: int) -> dict:
        with self.lock:
            start = max(offset - self.base, 0)
            data = bytes(self.buffer[start:start + max_bytes])
            next_offset = self.base + min(start + len(data), len(self.buffer))
            return {"data": data.decode("utf-8", "replace"), "offset": offset,
                    "next_offset": next_offset, "alive": self.alive,
                    "buffered_bytes": len(self.buffer),
                    "total_bytes": self.base + len(self.buffer)}

    def stop(self) -> None:
        with self.lock:
            self.alive = False
        try:
            if self.pid:
                subprocess.run(["taskkill.exe", "/PID", str(self.pid), "/T", "/F"],
                               capture_output=True, timeout=15)
        except (subprocess.SubprocessError, OSError):
            pass
        try:
            self.pty.cancel_io()
        except Exception:  # noqa: BLE001
            pass

    def info(self) -> dict:
        with self.lock:
            return {"session_id": self.sid, "key": self.key, "shell": self.shell,
                    "command": self.command, "cwd": self.cwd, "pid": self.pid,
                    "alive": self.alive,
                    "created_at": datetime.fromtimestamp(self.created, timezone.utc).isoformat(),
                    "last_activity": datetime.fromtimestamp(self.last_activity, timezone.utc).isoformat(),
                    "buffered_bytes": len(self.buffer),
                    "total_bytes": self.base + len(self.buffer)}


def sessions_snapshot() -> None:
    try:
        data = [s.info() for s in _sessions.values()]
        SESSIONS_STATE.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    except OSError:
        pass


def reap_sessions() -> None:
    dead = []
    nowt = time.time()
    with _sessions_lock:
        for sid, s in list(_sessions.items()):
            if not s.alive:
                dead.append(sid)
                continue
            if nowt - s.last_activity > SESSION_IDLE_TIMEOUT or nowt - s.created > SESSION_MAX_LIFETIME:
                log(f"session {sid[:8]}... closed by timeout")
                s.stop()
                dead.append(sid)
        for sid in dead:
            _sessions.pop(sid, None)
        if dead:
            sessions_snapshot()


def watchdog() -> None:
    while True:
        time.sleep(30)
        try:
            reap_sessions()
            refresh_orphaned_jobs()
        except Exception:  # noqa: BLE001
            pass


def safe_start_session(body: dict) -> dict:
    if PTY is None:
        return {"ok": False, "error": "pywinpty not installed"}
    shell = str(body.get("shell") or "powershell")
    command = body.get("command")
    cwd = body.get("cwd") or ALLOWED_ROOTS[0]
    client_key = str(body.get("client_key") or "")
    session_id = str(body.get("session_id") or "")
    ok, why = is_allowed(cwd)
    if not ok:
        return {"ok": False, "error": f"cwd rejected: {why}"}
    with _sessions_lock:
        # 1) Явный реальный session_id: возвращаем именно эту живую сессию.
        if session_id:
            existing = _sessions.get(session_id)
            if existing and existing.alive:
                return {"ok": True, "session_id": existing.sid, "reused": True,
                        "reused_by": "session_id", "shell": existing.shell,
                        "cwd": existing.cwd, "pid": existing.pid}
            if existing and not existing.alive:
                return {"ok": False, "error": "session is not alive",
                        "session_id": session_id, "hint": "start a new session with client_key"}
        # 2) Клиентский ключ: одна живая сессия на ключ.
        if client_key:
            for existing in _sessions.values():
                if existing.key == client_key and existing.alive:
                    return {"ok": True, "session_id": existing.sid, "reused": True,
                            "reused_by": "client_key", "shell": existing.shell,
                            "cwd": existing.cwd, "pid": existing.pid}
        if len(_sessions) >= MAX_SESSIONS:
            return {"ok": False, "error": f"session limit reached ({MAX_SESSIONS})"}
    app, cmdline = shell_spec(shell, command)
    try:
        pty = PTY(SESSION_COLS, SESSION_ROWS)
        pty.spawn(app, cmdline, cwd=cwd)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"spawn failed: {exc}"}
    sid = secrets.token_hex(24)
    sess = PtySession(sid, pty, command or app, shell, cwd, client_key)
    with _sessions_lock:
        _sessions[sid] = sess
    sessions_snapshot()
    log(f"session {sid[:8]}... started shell={shell} pid={sess.pid} key={bool(client_key)}")
    return {"ok": True, "session_id": sid, "client_key": client_key,
            "shell": shell, "cwd": cwd, "pid": sess.pid, "reused": False}



def reconcile_jobs() -> None:
    """On Agent restart, preserve records without inventing a result or rerunning."""
    _ensure_jobs_root()
    for d in JOBS_DIR.iterdir():
        if not valid_job_id(d.name):
            continue
        with _jobs_lock:
            st = read_status(d.name)
            if st.get("state") not in ("running", "queued", "starting", "cancel_requested",
                                        "orphaned_running", "possibly_running"):
                continue
            if st.get("state") == "queued" and st.get("spawn_attempted") is False:
                st.update({"state": "interrupted", "process_exit_confirmed": True, "may_be_running": False,
                           "note": "agent restarted before process creation", "finished_at": now()})
            else:
                observed, detail = inspect_job_process(st)
                st.update({"state": "orphaned_running" if observed == "alive" else "unknown_result",
                           "may_be_running": True, "process_exit_confirmed": False,
                           "note": "agent restarted; " + detail + "; no automatic retry or PID-only kill"})
            st["reconciled_at"] = now()
            try:
                write_status(d.name, st)
            except OSError:
                log(f"job {d.name} reconciliation journal write failed")


def refresh_orphaned_jobs() -> None:
    """An orphan can finish without Agent knowing its exit code."""
    _ensure_jobs_root()
    for d in JOBS_DIR.iterdir():
        if not valid_job_id(d.name):
            continue
        with _jobs_lock:
            st = read_status(d.name)
            if st.get("state") != "orphaned_running" or d.name in _job_controls:
                continue
            observed, detail = inspect_job_process(st)
            if observed != "alive":
                st.update({"state": "unknown_result", "observed_at": now(),
                           "may_be_running": True, "process_exit_confirmed": False,
                           "note": detail + "; historical process-tree result is unknown"})
                try:
                    write_status(d.name, st)
                except OSError:
                    log(f"job {d.name} orphan journal write failed")

def mark_stale_sessions() -> None:
    if not SESSIONS_STATE.exists():
        return
    try:
        data = json.loads(SESSIONS_STATE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    for item in data:
        item["alive"] = False
        item["state"] = "lost"
        item["note"] = "agent restarted; PTY handle is gone"
    try:
        SESSIONS_STATE.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    except OSError:
        pass


class Handler(BaseHTTPRequestHandler):
    server_version = "BlazarAgent/" + VERSION
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: A003
        log("HTTP " + fmt % args)

    def _send(self, code: int, payload) -> None:
        if isinstance(payload, dict) and payload.get("ok") is False:
            payload = {**payload, "channel_protocol": PROTOCOL}
        send_json(self, AGENT_CHANNEL, code, payload)

    def _auth(self) -> bool:
        # Handler instances may service several HTTP/1.1 requests. Never reuse
        # the previous request's nonce or body for an unauthenticated next one.
        self._channel_context = None
        self._channel_body = b""
        try:
            self._channel_context = AGENT_CHANNEL.authorize(self.command, self.path, self.headers)
            self._channel_body = read_request_body(self)
            AGENT_CHANNEL.verify_body(self._channel_context, self._channel_body)
            return True
        except ChannelError as exc:
            self.close_connection = True
            self._send(exc.status, {"ok": False, "error": exc.code})
            return False

    def _body(self) -> dict:
        if not self._channel_body:
            return {}
        body = json.loads(self._channel_body.decode("utf-8"))
        if not isinstance(body, dict):
            raise ValueError("JSON object required")
        return body

    def _query(self) -> dict:
        q = parse_qs(urlparse(self.path).query)
        return {k: v[0] for k, v in q.items()}

    def _path(self) -> str:
        return urlparse(self.path).path

    def do_GET(self):  # noqa: N802
        path = self._path()
        if not self._auth():
            return
        if path == "/health":
            self._send(200, {"ok": True, "agent": "blazar-windows-executor",
                             "version": VERSION, "time": now(), "pid": os.getpid(),
                             "conpty": PTY is not None, "sessions": len(_sessions),
                             "channel": {"protocol": PROTOCOL, "epoch": AGENT_CHANNEL.epoch}})
            return
        try:
            q = self._query()
            if path == "/host/status":
                self._send(200, self.host_status())
            elif path == "/toolchain":
                self._send(200, self.toolchain())
            elif path == "/projects":
                self._send(200, list_projects(ALLOWED_ROOTS, lambda p: is_allowed(p)[0]))
            elif path == "/jobs":
                self._send(200, self.jobs(active_only=q.get("active_only", "").lower() == "true"))
            elif path == "/sessions":
                self._send(200, self.sessions())
            elif path == "/session/output":
                self._send(200, self.session_output(q))
            elif path.startswith("/job/") and path.endswith("/logs"):
                self._send(200, self.job_logs(path.split("/")[2]))
            elif path.startswith("/job/"):
                jid = path.split("/")[2]
                self._send(200, {"ok": True, "job": read_status(jid)}
                           if valid_job_id(jid) else {"ok": False, "error": "invalid job_id"})
            elif path == "/artifact/info":
                self._send(200, ARTIFACT_PEER.source_info(q.get("path", "")))
            elif path == "/artifact/chunk":
                self._send(200, ARTIFACT_PEER.source_chunk(
                    q.get("path", ""), int(q.get("offset", 0)),
                    int(q.get("count", 262144)), int(q.get("size", 0)),
                    int(q.get("mtime_ns", 0))))
            elif path == "/artifact/inbox":
                self._send(200, ARTIFACT_PEER.list_inbox())
            elif path == "/fs/list":
                self._send(200, self.fs_list(q.get("path", "")))
            elif path == "/fs/read":
                self._send(200, self.fs_read(q.get("path", "")))
            elif path == "/fs/search":
                self._send(200, self.fs_search(q))
            elif path == "/fs/info":
                self._send(200, self.fs_info(q.get("path", "")))
            elif path == "/dev/snapshot":
                self._send(200, self.dev_call("snapshot", q))
            elif path == "/browser/status":
                self._send(200, BROWSER.status())
            elif path == "/browser/sessions":
                self._send(200, BROWSER.run("sessions"))
            elif path == "/gui/status":
                self._send(200, GUI.status())
            elif path == "/gui/remote/status":
                self._send(200, GUI.remote_status())
            elif path == "/gui/windows":
                self._send(200, self.gui_call("windows", q))
            elif path == "/git/status":
                self._send(200, self.git("status", q))
            elif path == "/git/diff":
                self._send(200, self.git("diff", q))
            elif path == "/git/log":
                self._send(200, self.git("log", q))
            elif path == "/codex/homes":
                self._send(200, {"ok": True, "homes": codex_homes(),
                                 "policy": {"allowed_projects": codex_policy().get("allowed_projects"),
                                            "denied_projects": codex_policy().get("denied_projects")}})
            elif path == "/codex/sessions":
                self._send(200, codex_list_sessions(codex_policy(), q.get("project"),
                                                    int(q.get("limit", 50)),
                                                    q.get("archived", "1") == "1"))
            elif path == "/codex/session":
                self._send(200, codex_session_messages(codex_policy(), q.get("session_id", ""),
                                                       int(q.get("after_ordinal", 0)),
                                                       int(q.get("limit", 50)),
                                                       int(q.get("max_bytes", 100000))))
            elif path == "/codex/session/tail":
                self._send(200, codex_session_tail(codex_policy(), q.get("session_id", ""),
                                                   int(q.get("count", 20))))
            elif path == "/codex/handoff":
                self._send(200, codex_handoff_status(codex_policy(), q.get("project", "")))
            elif path == "/codex/project-activity":
                self._send(200, self.codex_project_activity(q))
            else:
                self._send(404, {"ok": False, "error": "unknown route"})
        except Exception as exc:  # noqa: BLE001
            self._send(500, {"ok": False, "error": str(exc)})

    def do_POST(self):  # noqa: N802
        path = self._path()
        if not self._auth():
            return
        if path.startswith(("/browser/", "/gui/", "/view/")):
            if len(self._channel_body) > 20_000:
                self._send(413, {"ok": False, "error": "browser request too large"})
                return
        try:
            body = self._body()
        except (ValueError, UnicodeError):
            self._send(400, {"ok": False, "error": "invalid JSON object"})
            return
        try:
            if path == "/exec":
                self._send(200, self.exec_cmd(body))
            elif path == "/job/start":
                self._send(200, self.job_start(body))
            elif path.startswith("/job/") and path.endswith("/cancel"):
                self._send(200, self.job_cancel(path.split("/")[2]))
            elif path == "/session/start":
                self._send(200, safe_start_session(body))
            elif path == "/session/input":
                self._send(200, self.session_input(body))
            elif path == "/session/stop":
                self._send(200, self.session_stop(body))
            elif path == "/artifact/begin":
                self._send(200, ARTIFACT_PEER.receive_begin(
                    body.get("upload_id", ""), body.get("filename", ""),
                    body.get("size", -1), body.get("sha256", "")))
            elif path == "/artifact/chunk":
                self._send(200, ARTIFACT_PEER.receive_chunk(
                    body.get("upload_id", ""), body.get("offset", -1),
                    body.get("data", ""), body.get("sha256_chunk", "")))
            elif path == "/artifact/finish":
                self._send(200, ARTIFACT_PEER.receive_finish(body.get("upload_id", "")))
            elif path == "/artifact/abort":
                self._send(200, ARTIFACT_PEER.receive_abort(body.get("upload_id", "")))
            elif path == "/fs/write":
                self._send(200, self.fs_write(body))
            elif path == "/fs/patch":
                self._send(200, self.fs_patch(body))
            elif path == "/dev/preview":
                self._send(200, self.dev_call("preview", body))
            elif path == "/dev/apply":
                self._send(200, self.dev_call("apply", body))
            elif path == "/dev/rollback":
                self._send(200, self.dev_call("rollback", body))
            elif path == "/git/worktree":
                self._send(200, self.safe_git_worktree(body))
            elif path == "/browser/start":
                self._send(200, BROWSER.run("start", body))
            elif path == "/browser/navigate":
                self._send(200, BROWSER.run("navigate", body))
            elif path == "/browser/snapshot":
                self._send(200, BROWSER.run("snapshot", body))
            elif path == "/browser/action":
                self._send(200, BROWSER.run("action", body))
            elif path == "/browser/screenshot":
                self._send(200, BROWSER.run("screenshot", body))
            elif path == "/view/browser":
                self._send(200, self.inline_view("browser", body))
            elif path == "/browser/close":
                self._send(200, BROWSER.run("close", body))
            elif path == "/gui/capture":
                self._send(200, self.gui_call("capture", body))
            elif path == "/view/gui":
                self._send(200, self.inline_view("gui", body))
            elif path == "/gui/prepare":
                self._send(200, self.gui_call("prepare", body))
            elif path == "/gui/cancel":
                self._send(200, self.gui_call("cancel", body))
            elif path == "/gui/commit":
                self._send(200, self.gui_call("commit", body))
            elif path == "/gui/remote/begin":
                self._send(200, self.gui_call("remote_begin", body))
            elif path == "/gui/remote/action":
                self._send(200, self.gui_call("remote_action", body))
            elif path == "/gui/remote/focus":
                self._send(200, self.gui_call("remote_focus", body))
            elif path == "/gui/remote/end":
                self._send(200, self.gui_call("remote_end", body))
            elif path == "/git/commit":
                self._send(200, self.git_commit(body))
            elif path == "/git/branch":
                self._send(200, self.git_branch(body))
            else:
                self._send(404, {"ok": False, "error": "unknown route"})
        except Exception as exc:  # noqa: BLE001
            self._send(500, {"ok": False, "error": str(exc)})

    def inline_view(self, kind: str, body: dict) -> dict:
        """Typed on-demand screenshot transfer, never arbitrary filesystem read."""
        try:
            if not isinstance(body, dict):
                raise PreviewError("JSON object required")
            width = body.get("max_width", 1280)
            if kind == "gui":
                return preview_gui(
                    GUI, body.get("hwnd"), capture_root=BASE / "gui-captures",
                    max_width=width)
            if kind == "browser":
                return preview_browser(
                    BROWSER, session_id=body.get("session_id"),
                    capture_root=BASE / "browser-captures", max_width=width)
            raise PreviewError("unsupported inline screenshot source")
        except (PreviewError, GUIError, OSError, ValueError, TypeError, KeyError) as exc:
            return {"ok": False, "error": str(exc)}

    def gui_call(self, action: str, body: dict) -> dict:
        """Read-only GUI API and dry-run planning. Input commit disabled."""
        try:
            if action == "windows":
                return GUI.windows(include_titles=False, limit=int(body.get("limit", 30)))
            if action == "capture":
                return GUI.capture(body.get("hwnd"))
            if action == "prepare":
                return GUI.prepare(
                    body.get("hwnd"), body.get("kind"),
                    x=body.get("x", 0), y=body.get("y", 0),
                    text=body.get("text", ""), key=body.get("key", ""),
                    end_x=body.get("end_x"), end_y=body.get("end_y"),
                    duration_ms=body.get("duration_ms", 350))
            if action == "cancel":
                return GUI.cancel(body.get("approval_id", ""))
            if action == "commit":
                return GUI.commit(body.get("approval_id", ""))
            if action == "remote_begin":
                return GUI.remote_begin(body.get("minutes", 60))
            if action == "remote_action":
                return GUI.remote_action(
                    body.get("session_id", ""), body.get("hwnd"),
                    body.get("kind", ""), x=body.get("x", 0),
                    y=body.get("y", 0), text=body.get("text", ""), key=body.get("key", ""),
                    end_x=body.get("end_x"), end_y=body.get("end_y"),
                    duration_ms=body.get("duration_ms", 350))
            if action == "remote_focus":
                return GUI.remote_focus(body.get("session_id", ""), body.get("hwnd"))
            if action == "remote_end":
                return GUI.remote_end(body.get("session_id", ""))
            raise GUIError("unsupported GUI action")
        except (GUIError, OSError, ValueError, TypeError) as exc:
            return {"ok": False, "error": str(exc)}

    def dev_call(self, action: str, body: dict) -> dict:
        """Transactional UTF-8 source edits, constrained by existing is_allowed."""
        try:
            if action == "snapshot":
                return DEV_API.snapshot(str(body.get("path") or ""))
            if action == "rollback":
                if not isinstance(body.get("allow_delete_created", False), bool):
                    raise DevFileError("allow_delete_created must be boolean")
                return DEV_API.rollback(
                    str(body.get("transaction_id") or ""),
                    str(body.get("expected_sha256") or ""),
                    allow_delete_created=body.get("allow_delete_created", False))
            if not isinstance(body.get("create", False), bool):
                raise DevFileError("create must be boolean")
            args = (str(body.get("path") or ""), body.get("content"),
                    body.get("expected_sha256"), body.get("create", False))
            if action == "preview":
                return DEV_API.preview(*args)
            if action == "apply":
                return DEV_API.apply(*args)
            raise DevFileError("unknown dev action")
        except (DevFileError, OSError, ValueError, TypeError) as exc:
            return {"ok": False, "error": str(exc)}

    def sessions(self) -> dict:
        reap_sessions()
        with _sessions_lock:
            return {"ok": True, "count": len(_sessions), "limit": MAX_SESSIONS,
                    "sessions": [s.info() for s in _sessions.values()]}

    def session_output(self, q: dict) -> dict:
        sid = q.get("session_id", "")
        with _sessions_lock:
            s = _sessions.get(sid)
        if not s:
            return {"ok": False, "error": "session not found"}
        try:
            offset = int(q.get("offset", "0"))
            max_bytes = min(int(q.get("max_bytes", "65536")), SESSION_READ_MAX)
        except ValueError:
            return {"ok": False, "error": "bad offset/max_bytes"}
        result = s.output(offset, max_bytes)
        flag = q.get("normalize", q.get("strip_ansi", ""))
        if str(flag).lower() in ("1", "true", "yes"):
            result["data"] = normalize_terminal(result["data"])
            result["normalized"] = True
        return {"ok": True, "session_id": sid, **result}

    def session_input(self, body: dict) -> dict:
        sid = str(body.get("session_id") or "")
        with _sessions_lock:
            s = _sessions.get(sid)
        if not s:
            return {"ok": False, "error": "session not found"}
        if not s.alive:
            return {"ok": False, "error": "session is not alive"}
        keys = body.get("keys") or []
        mapping = {"ctrl+c": "\x03", "ctrl+d": "\x04", "ctrl+z": "\x1a",
                   "tab": "\t", "esc": "\x1b", "up": "\x1b[A", "down": "\x1b[B",
                   "left": "\x1b[D", "right": "\x1b[C", "enter": "\r"}
        payload = ""
        for k in keys:
            payload += mapping.get(str(k).lower(), "")
        text = body.get("text")
        if text is not None:
            payload += str(text)
        if body.get("enter", text is not None):
            payload += "\r"
        if not payload:
            return {"ok": False, "error": "nothing to send"}
        try:
            s.write(payload)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"write failed: {exc}"}
        log(f"session {sid[:8]}... input {len(payload)} bytes keys={len(keys)}")
        return {"ok": True, "session_id": sid, "bytes": len(payload)}

    def session_stop(self, body: dict) -> dict:
        sid = str(body.get("session_id") or "")
        with _sessions_lock:
            s = _sessions.pop(sid, None)
        if not s:
            return {"ok": False, "error": "session not found"}
        s.stop()
        sessions_snapshot()
        log(f"session {sid[:8]}... stopped")
        return {"ok": True, "session_id": sid, "stopped": True}

    def exec_cmd(self, body: dict) -> dict:
        cmd = str(body.get("command") or "").strip()
        if not cmd:
            return {"ok": False, "error": "command required"}
        cwd = body.get("cwd") or None
        if cwd:
            ok, why = is_allowed(cwd)
            if not ok:
                return {"ok": False, "error": f"cwd rejected: {why}"}
        shell = body.get("shell") or "powershell"
        timeout = min(int(body.get("timeout_s") or DEFAULT_TIMEOUT), MAX_TIMEOUT)
        started = time.time()
        try:
            if shell == "bash":
                argv = ["bash", "-lc", cmd]
            else:
                argv = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                        "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new(); " + cmd]
            p = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=timeout,
                               creationflags=0x08000000)
            return {"ok": True, "exit_code": p.returncode,
                    "stdout": p.stdout.decode("utf-8", "replace")[-200_000:],
                    "stderr": p.stderr.decode("utf-8", "replace")[-50_000:],
                    "duration_s": round(time.time() - started, 2), "shell": shell, "cwd": cwd}
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": f"timeout after {timeout}s", "timeout": True}
        except OSError as exc:
            return {"ok": False, "error": str(exc)}


    def job_start(self, body: dict) -> dict:
        cmd = str(body.get("command") or "").strip()
        if not cmd:
            return {"ok": False, "error": "command required"}
        cwd = body.get("cwd") or None
        if cwd:
            ok, why = is_allowed(cwd)
            if not ok:
                return {"ok": False, "error": f"cwd rejected: {why}"}
        job_id = str(body.get("job_id") or uuid.uuid4().hex[:12])
        if not valid_job_id(job_id):
            return {"ok": False, "error": "invalid job_id"}
        shell = body.get("shell") or "powershell"
        if shell not in ("powershell", "bash"):
            return {"ok": False, "error": "unsupported job shell"}
        with _jobs_lock:
            prior = read_status(job_id)
            if prior:
                if prior.get("journal_error"):
                    return {"ok": False, "job_id": job_id, "state": "journal_error",
                            "error": "job identity is occupied by an unreadable or unsafe journal; no retry executed"}
                if any(prior.get(k) != v for k, v in (
                    ("command", cmd), ("cwd", cwd), ("shell", shell),
                )):
                    return {"ok": False, "job_id": job_id,
                            "error": "job_id already used for another command"}
                return {"ok": True, "job_id": job_id,
                        "state": prior.get("state"), "idempotent": True}
            try:
                _ensure_jobs_root()
                with _job_storage(job_id, create=True, exclusive=True):
                    write_status(job_id, {
                        "job_id": job_id, "state": "queued", "command": cmd,
                        "cwd": cwd, "shell": shell, "created_at": now(), "spawn_attempted": False,
                    })
            except OSError as exc:
                return {"ok": False, "job_id": job_id, "error": str(exc), "state": "journal_error"}
        try:
            threading.Thread(target=run_job, args=(job_id, cmd, cwd, shell), daemon=True).start()
        except RuntimeError as exc:
            with _jobs_lock:
                status = read_status(job_id)
                if not status.get("journal_error"):
                    status.update({"state": "error", "error": str(exc), "spawn_attempted": False,
                                   "process_exit_confirmed": True, "may_be_running": False, "finished_at": now()})
                    write_status(job_id, status)
            return {"ok": False, "job_id": job_id, "error": str(exc)}
        return {"ok": True, "job_id": job_id, "state": "queued"}

    def job_cancel(self, job_id: str) -> dict:
        if not valid_job_id(job_id):
            return {"ok": False, "error": "invalid job_id"}
        with _jobs_lock:
            st = read_status(job_id)
            if not st:
                return {"ok": False, "error": "job not found"}
            if st.get("journal_error"):
                return {"ok": False, "job_id": job_id, "state": "journal_error",
                        "error": "unsafe journal; cancellation refused"}
            if st.get("state") == "queued":
                st.update({"state": "cancelled", "finished_at": now(),
                           "spawn_attempted": False, "process_exit_confirmed": True, "may_be_running": False})
                write_status(job_id, st)
                return {"ok": True, "job_id": job_id, "state": "cancelled"}
            if st.get("state") in JOB_TERMINAL and job_terminal_verified(st):
                return {"ok": True, "job_id": job_id, "state": st.get("state"),
                        "note": "not running"}
            control = _job_controls.get(job_id)
            recovered = control is None
            try:
                if recovered:
                    control = RecoveredJobProcess(st)
                elif (control.identity != st.get("process_identity")
                      or control.execution_id != st.get("execution_id")):
                    raise OSError("retained process identity does not match journal")
                code = control.finished_result()
                if code is not None:
                    st.update({"state": "finished" if code == 0 else "failed", "exit_code": code,
                               "finished_at": now(), "process_exit_confirmed": True, "may_be_running": False,
                               "note": "already completed before cancellation"})
                    write_status(job_id, st)
                    return {"ok": True, "job_id": job_id, "state": st["state"], "cancelled": False}
                if control.active_count() == 0:
                    raise OSError("process tree already exited; cancellation was not performed")
                st.update({"state": "cancel_requested", "cancel_requested_at": now()})
                write_status(job_id, st)
                confirmed = control.terminate()
                if confirmed and not control.cancelled:
                    code = control.finished_result()
                    if code is not None:
                        st.update({"state": "finished" if code == 0 else "failed", "exit_code": code,
                                   "finished_at": now(), "process_exit_confirmed": True, "may_be_running": False,
                                   "note": "completed before termination took effect"})
                        write_status(job_id, st)
                        return {"ok": True, "job_id": job_id, "state": st["state"], "cancelled": False}
                    confirmed = False
                st.update({"state": "cancelled" if confirmed else "possibly_running",
                           "process_exit_confirmed": confirmed, "may_be_running": not confirmed,
                           "note": "cancelled by operator; original job tree exited" if confirmed
                                   else "termination requested but process-tree exit is not confirmed"})
                if confirmed:
                    st["finished_at"] = now()
                write_status(job_id, st)
                return {"ok": confirmed, "job_id": job_id, "state": st["state"]}
            except (OSError, subprocess.SubprocessError) as exc:
                st.update({"state": "unknown_result" if recovered else "possibly_running",
                           "process_exit_confirmed": False, "may_be_running": True, "note": str(exc)})
                try:
                    write_status(job_id, st)
                except OSError:
                    pass
                return {"ok": False, "job_id": job_id, "state": st["state"], "error": str(exc)}
            finally:
                if recovered and control is not None:
                    control.close()

    def job_logs(self, job_id: str) -> dict:
        if not valid_job_id(job_id):
            return {"ok": False, "error": "invalid job_id"}
        status = read_status(job_id)
        if not status:
            return {"ok": False, "error": "job not found"}
        if status.get("journal_error"):
            return {"ok": False, "job_id": job_id, "status": status,
                    "error": "unsafe journal; log read refused"}
        try:
            with _job_storage(job_id) as d:
                def tail(name: str) -> str:
                    try:
                        (d / name).lstat()
                    except FileNotFoundError:
                        return ""
                    with _job_file(d, name, "rb") as source:
                        source.seek(0, os.SEEK_END)
                        source.seek(max(0, source.tell() - 200_000))
                        return source.read(200_000).decode("utf-8", "replace")
                return {"ok": True, "job_id": job_id, "status": status,
                        "stdout": tail("stdout.log"), "stderr": tail("stderr.log")}
        except OSError as exc:
            return {"ok": False, "job_id": job_id, "error": str(exc)}

    def jobs(self, active_only: bool = False) -> dict:
        items = []
        try:
            with _jobs_lock:
                _ensure_jobs_root()
                disk = {d.name: d.lstat().st_mtime for d in JOBS_DIR.iterdir() if valid_job_id(d.name)}
                with _job_journal_lock:
                    known = set(_job_result_failures) | set(_job_controls)
                ids = set(disk) | {job_id for job_id in known if valid_job_id(job_id)}
                # Missing in-memory identities come first; a lost directory
                # must not make an unknown/running job disappear from a drain.
                for job_id in sorted(ids, key=lambda item: (disk.get(item, float("inf")), item), reverse=True):
                    st = read_status(job_id)
                    if not st:
                        st = {"job_id": job_id, "state": "journal_error", "journal_error": True,
                              "may_be_running": True, "process_exit_confirmed": False,
                              "error": "job receipt disappeared during inventory"}
                    if active_only and job_terminal_verified(st):
                        continue
                    items.append({"job_id": job_id, "state": st.get("state"),
                                  "command": st.get("command"), "started_at": st.get("started_at"),
                                  "finished_at": st.get("finished_at"),
                                  "process_exit_confirmed": st.get("process_exit_confirmed"),
                                  "journal_error": st.get("journal_error", False),
                                  "may_be_running": st.get("may_be_running"),
                                  "spawn_attempted": st.get("spawn_attempted"),
                                  "note": st.get("note"), "error": st.get("error")})
                    if not active_only and len(items) >= 100:
                        break
            return {"ok": True, "jobs": items, "active_only": active_only,
                    "complete": active_only or len(ids) <= 100}
        except OSError as exc:
            return {"ok": False, "jobs": [], "complete": False, "error": str(exc)}

    def fs_list(self, path: str) -> dict:
        try:
            return FILE_PATHS.list(path)
        except (OSError, ValueError, TypeError) as exc:
            return {"ok": False, "error": str(exc)}

    def fs_read(self, path: str) -> dict:
        try:
            return FILE_PATHS.read(path, max_bytes=MAX_READ_BYTES)
        except (OSError, ValueError, TypeError) as exc:
            return {"ok": False, "error": str(exc)}

    def fs_write(self, body: dict) -> dict:
        path = str(body.get("path") or "")
        content = body.get("content")
        if not path or content is None:
            return {"ok": False, "error": "path and content required"}
        try:
            return FILE_PATHS.write(path, content, max_bytes=MAX_WRITE_BYTES)
        except (OSError, ValueError, TypeError) as exc:
            return {"ok": False, "error": str(exc)}

    def fs_patch(self, body: dict) -> dict:
        path = str(body.get("path") or "")
        old, new = body.get("old"), body.get("new")
        if not path or old is None or new is None:
            return {"ok": False, "error": "path, old, new required"}
        try:
            return FILE_PATHS.patch(path, old, new, max_read_bytes=MAX_READ_BYTES,
                                    max_write_bytes=MAX_WRITE_BYTES)
        except (OSError, ValueError, TypeError) as exc:
            return {"ok": False, "error": str(exc)}

    def fs_search(self, q: dict) -> dict:
        root, pattern = q.get("path", ""), q.get("pattern", "")
        try:
            return FILE_PATHS.search(root, pattern)
        except (OSError, ValueError, TypeError) as exc:
            return {"ok": False, "error": str(exc)}

    def fs_info(self, path: str) -> dict:
        try:
            return FILE_PATHS.info(path)
        except (OSError, ValueError, TypeError) as exc:
            return {"ok": False, "error": str(exc)}

    def git(self, action: str, q: dict) -> dict:
        repo = q.get("repo", "")
        ok, why = is_allowed(repo)
        if not ok:
            return {"ok": False, "error": why}
        if not (Path(repo) / ".git").exists():
            return {"ok": False, "error": "not a git repository"}
        if action == "status":
            args = ["git", "status", "--porcelain=v1", "-b"]
        elif action == "diff":
            args = ["git", "diff", "--stat"] if q.get("stat") else ["git", "diff"]
        elif action == "log":
            args = ["git", "log", f"-{q.get('limit', '20')}", "--oneline", "--decorate"]
        else:
            return {"ok": False, "error": "unknown git action"}
        p = subprocess.run(args, cwd=repo, capture_output=True, timeout=60)
        return {"ok": p.returncode == 0, "repo": repo, "exit_code": p.returncode,
                "stdout": p.stdout.decode("utf-8", "replace")[-100_000:],
                "stderr": p.stderr.decode("utf-8", "replace")[-20_000:]}

    def safe_git_worktree(self, body: dict) -> dict:
        """Create a clean isolated Git worktree using fixed subprocess argv."""
        try:
            return GIT_WORKTREE.create(
                body.get("repo"), body.get("path"), body.get("branch"))
        except (GitWorktreeError, OSError, ValueError, TypeError) as exc:
            return {"ok": False, "error": str(exc)}

    def git_commit(self, body: dict) -> dict:
        repo, message = str(body.get("repo") or ""), str(body.get("message") or "")
        ok, why = is_allowed(repo)
        if not ok:
            return {"ok": False, "error": why}
        if not message:
            return {"ok": False, "error": "message required"}
        p = subprocess.run(["git", "add", "-A"], cwd=repo, capture_output=True, timeout=60)
        if p.returncode != 0:
            return {"ok": False, "error": p.stderr.decode("utf-8", "replace")}
        p = subprocess.run(["git", "commit", "-m", message], cwd=repo, capture_output=True, timeout=60)
        return {"ok": p.returncode == 0, "exit_code": p.returncode,
                "stdout": p.stdout.decode("utf-8", "replace"),
                "stderr": p.stderr.decode("utf-8", "replace")}

    def git_branch(self, body: dict) -> dict:
        repo = str(body.get("repo") or "")
        action = str(body.get("action") or "list")
        name = body.get("name")
        ok, why = is_allowed(repo)
        if not ok:
            return {"ok": False, "error": why}
        if action == "create":
            if not name:
                return {"ok": False, "error": "name required"}
            args = ["git", "checkout", "-b", str(name)]
        elif action == "list":
            args = ["git", "branch", "-vv"]
        else:
            return {"ok": False, "error": "unsupported action"}
        p = subprocess.run(args, cwd=repo, capture_output=True, timeout=60)
        return {"ok": p.returncode == 0, "exit_code": p.returncode,
                "stdout": p.stdout.decode("utf-8", "replace"),
                "stderr": p.stderr.decode("utf-8", "replace")}

    def codex_project_activity(self, q: dict) -> dict:
        policy = codex_policy()
        project = q.get("project", "")
        if not codex_project_allowed(project, policy):
            return {"ok": False, "error": "project not allowed"}
        listed = codex_list_sessions(policy, project, int(q.get("limit", 20)), True)
        return {"ok": True, "project": project,
                "sessions": listed.get("sessions", []), "count": listed.get("total", 0),
                "git_status": self.git("status", {"repo": project}),
                "git_log": self.git("log", {"repo": project, "limit": "10"}),
                "handoff": codex_handoff_status(policy, project)}

    def host_status(self) -> dict:
        data = ps_json(
            "$os=Get-CimInstance Win32_OperatingSystem;"
            "$cpu=Get-CimInstance Win32_Processor|Measure-Object -Property LoadPercentage -Average;"
            "[pscustomobject]@{hostname=$env:COMPUTERNAME;user=$env:USERNAME;"
            "os=$os.Caption;ram_total_mb=[math]::Round($os.TotalVisibleMemorySize/1024);"
            "ram_free_mb=[math]::Round($os.FreePhysicalMemory/1024);"
            "cpu_percent=[math]::Round($cpu.Average);"
            "uptime_s=[math]::Round(((Get-Date)-$os.LastBootUpTime).TotalSeconds)}|ConvertTo-Json -Compress")
        return {"ok": True, "host": data, "time": now()}

    def toolchain(self) -> dict:
        def probe(cmd: str) -> str | None:
            try:
                p = subprocess.run(cmd, shell=True, capture_output=True, timeout=20,
                                   creationflags=0x08000000 if os.name == "nt" else 0)
                out = (p.stdout or p.stderr).decode("utf-8", "replace").strip().splitlines()
                return out[0] if out else None
            except (subprocess.SubprocessError, OSError):
                return None

        tools = {
            "git": probe("git --version"), "node": probe("node --version"),
            "npm": probe("npm --version"), "python": probe(f'"{sys.executable}" --version'),
            "powershell": probe("powershell -NoProfile -Command $PSVersionTable.PSVersion.ToString()"),
            "adb": probe("adb version"), "java": probe("java -version"),
            "gradle": probe("gradle --version"), "dotnet": probe("dotnet --version"),
            "codex": probe("codex --version"), "conpty": VERSION if PTY else None,
        }
        return {"ok": True, "tools": tools, "time": now()}


def main() -> int:
    threading.Thread(target=watchdog, daemon=True).start()
    mark_stale_sessions()
    try:
        reconcile_jobs()
    except OSError as exc:
        log(f"job storage unavailable; jobs fail closed: {exc}")
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    log(f"agent started pid={os.getpid()} listen={HOST}:{PORT} version={VERSION} conpty={PTY is not None}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())


