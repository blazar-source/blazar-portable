"""One client launch contract for source checkouts and frozen distributions.

MCP clients run an executable directly. A PyInstaller bundle must never
advertise ``python -m portable``: the user's machine may have no Python.
"""

from __future__ import annotations

from pathlib import Path
import sys


def client_launch() -> dict:
    frozen = bool(getattr(sys, "frozen", False))
    # Resolving a venv Python symlink changes its interpreter context.
    executable = str(Path(sys.executable).resolve() if frozen else Path(sys.executable).absolute())
    return {
        "kind": "bundled" if frozen else "source",
        "command": executable,
        "args_prefix": [] if frozen else ["-m", "portable"],
        "cwd": str(Path(sys.executable).resolve().parent if frozen else Path(__file__).resolve().parents[1]),
    }
