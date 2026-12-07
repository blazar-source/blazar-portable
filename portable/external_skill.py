"""Lossless, read-only snapshot of an explicitly enrolled external skill package.

Instructions and reference files remain together. This does not execute scripts,
install third-party code or grant permissions. Upstream redistribution rights
must be checked separately.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
from types import MappingProxyType
from typing import Mapping

from installers.safe_files import absolute_path, no_links, read_regular


@dataclass(frozen=True)
class SkillBundle:
    files: Mapping[str, bytes]

    @classmethod
    def load(cls, root: Path, *, max_file_bytes: int = 8 * 1024 * 1024,
             max_total_bytes: int = 64 * 1024 * 1024) -> SkillBundle:
        root = absolute_path(root)
        if not root.is_dir():
            raise ValueError("Skill directory missing")
        files: dict[str, bytes] = {}
        total = 0

        def walk_error(exc):
            raise exc

        for directory, dirs, names in os.walk(root, followlinks=False, onerror=walk_error):
            dirs.sort()
            for item in dirs:
                no_links(Path(directory) / item)
            for item in sorted(names):
                path = Path(directory) / item
                name = path.relative_to(root).as_posix()
                data = read_regular(path, limit=max_file_bytes)
                total += len(data)
                if total > max_total_bytes:
                    raise ValueError("Skill package exceeds configured byte budget")
                files[name] = data
        if not files.get("SKILL.md"):
            raise ValueError("SKILL.md missing or empty")
        files["SKILL.md"].decode("utf-8")
        return cls(MappingProxyType(files))

    def manifest(self) -> dict[str, dict[str, int | str]]:
        return {name: {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                for name, data in self.files.items()}

    def read(self, name: str) -> bytes:
        # Exact inventory lookup only; no path expansion or traversal.
        if name not in self.files:
            raise ValueError("File not present in the enrolled skill")
        return self.files[name]

    def read_text(self, name: str) -> str:
        return self.read(name).decode("utf-8")
