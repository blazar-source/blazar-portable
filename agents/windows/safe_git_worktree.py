"""BLAZAR Sprint 4B: safe typed Git worktree creation for Windows Agent.

Runs Git with a fixed argv (never a shell) and checks both source and destination
against the agent's existing path policy. It never modifies the source branch.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import threading


class GitWorktreeError(ValueError):
    pass


class SafeGitWorktree:
    def __init__(self, allowed, timeout_seconds: int = 90):
        self.allowed = allowed
        self.timeout_seconds = max(5, min(int(timeout_seconds), 180))
        self._lock = threading.RLock()

    def _path(self, value: str, must_exist: bool) -> Path:
        if not isinstance(value, str) or not value.strip() or len(value) > 4096:
            raise GitWorktreeError("absolute path required")
        p = Path(value)
        if not p.is_absolute():
            raise GitWorktreeError("absolute path required")
        if not self.allowed(p):
            raise GitWorktreeError("path denied")
        if p.is_symlink() or any(part.is_symlink() for part in p.parents):
            raise GitWorktreeError("symlink path denied")
        if any(getattr(part, "is_junction", lambda: False)() for part in (p, *p.parents)):
            raise GitWorktreeError("junction path denied")
        resolved = p.resolve(strict=False)
        if not self.allowed(resolved):
            raise GitWorktreeError("resolved path denied")
        if must_exist and not p.is_dir():
            raise GitWorktreeError("directory not found")
        return p

    def _git(self, repo: Path, args: list[str], timeout_seconds=None):
        try:
            result = subprocess.run(
                ["git", "-C", str(repo), *args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds or self.timeout_seconds,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise GitWorktreeError("git timeout") from exc
        except OSError as exc:
            raise GitWorktreeError("git unavailable") from exc
        return result

    @staticmethod
    def _same_path(a: Path, b: Path) -> bool:
        return os.path.normcase(str(a.resolve())) == os.path.normcase(str(b.resolve()))

    def inspect(self, repo: str, destination: str, branch: str) -> dict:
        source = self._path(repo, must_exist=True)
        target = self._path(destination, must_exist=False)
        if self._same_path(source, target) or source in target.parents or target in source.parents:
            raise GitWorktreeError("worktree may not overlap source repository")
        if target.exists():
            raise GitWorktreeError("destination already exists")
        if not target.parent.is_dir():
            raise GitWorktreeError("destination parent must exist")
        self._path(str(target.parent), must_exist=True)

        if not isinstance(branch, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}", branch):
            raise GitWorktreeError("invalid branch name")
        valid = self._git(source, ["check-ref-format", "--branch", branch])
        if valid.returncode != 0:
            raise GitWorktreeError("invalid branch name")

        check = self._git(source, ["rev-parse", "--show-toplevel"])
        if check.returncode != 0:
            raise GitWorktreeError("not a git repository")
        top = Path(check.stdout.strip())
        if not self._same_path(source, top):
            raise GitWorktreeError("repo must be its exact Git root")

        head = self._git(source, ["rev-parse", "--verify", "HEAD"])
        if head.returncode != 0:
            raise GitWorktreeError("repository has no HEAD commit")
        current_head = head.stdout.strip()
        if not re.fullmatch(r"[a-fA-F0-9]{40,64}", current_head):
            raise GitWorktreeError("invalid HEAD")

        dirty = self._git(source, ["status", "--porcelain=v1", "--untracked-files=all"])
        if dirty.returncode != 0:
            raise GitWorktreeError("git status failed")
        if dirty.stdout.strip():
            raise GitWorktreeError("source repository is dirty")

        exists = self._git(source, ["show-ref", "--verify", "--quiet", "refs/heads/" + branch])
        if exists.returncode == 0:
            raise GitWorktreeError("branch already exists")
        if exists.returncode not in (1,):
            raise GitWorktreeError("unable to verify branch availability")
        return {"ok": True, "repo": str(source), "path": str(target),
                "branch": branch, "head": current_head, "source_clean": True}

    def create(self, repo: str, destination: str, branch: str) -> dict:
        with self._lock:
            plan = self.inspect(repo, destination, branch)
            source = Path(plan["repo"])
            target = Path(plan["path"])
            # Recheck immediately before any worktree creation.
            self.inspect(repo, destination, branch)
            result = self._git(source, ["worktree", "add", "-b", branch, str(target), "HEAD"])
            if result.returncode != 0:
                return {"ok": False, "error": "git worktree add failed",
                        "exit_code": result.returncode, "stderr": result.stderr[-3000:],
                        "path": str(target)}
            verify = self._git(source, ["-C", str(target), "rev-parse", "--verify", "HEAD"])
            # Nested -C arguments are legal and resolve to the requested target.
            if verify.returncode != 0 or verify.stdout.strip() != plan["head"]:
                raise GitWorktreeError("new worktree HEAD verification failed")
            return {**plan, "created": True, "exit_code": result.returncode,
                    "stdout": result.stdout[-3000:]}

