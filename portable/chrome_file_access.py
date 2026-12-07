"""Owner-selected Chrome file access; distinct from Files & Terminal grants.

The user-files mode resolves the requested local path at operation time.
It does not scan disks, change Windows ACLs, grant arbitrary terminal
commands, or grant access to protected configuration/credential locations.
The existing WorkspacePaths handle and identity checks remain in force.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import sys

from agents.windows.workspace_paths import WorkspacePaths, WorkspacePathError, _absolute
from .files_terminal import DENY, policy

MODES = ("workspaces", "user_files")
DEFAULT_MODE = "workspaces"

# Keep existing file-API deny rules; add system and private locations that
# must not become selectable merely because the owner chose broad file access.
USER_DENY = DENY + (
    r"^[A-Za-z]:[\\/](?:Windows|Program Files(?: \(x86\))?|ProgramData|System Volume Information|\$Recycle\.Bin|Recovery)(?:[\\/]|$)",
    r"(?:^|[\\/])(?:\.config|\.cache|\.local|\.docker|\.password-store|\.terraform|\.git-credentials|AndroidSigning)(?:[\\/]|$)",
    r"(?:^|[\\/])(?:Login Data|Cookies|Local State|Web Data|wallet\.dat|[^\\/]*\.(?:jks|keystore|kdb|ppk|ovpn|rdp))$",
    r"(?:^|[\\/])(?:settings\.archive-before-[^\\/]+\.json|external-mcp-link\.json|native-host\.json|owner\.json)$",
)


def mode(permissions):
    result = permissions.get("chrome_file_access", DEFAULT_MODE)
    if not isinstance(result, str) or result not in MODES:
        raise ValueError("Invalid Chrome file access mode")
    return result


def _prefix(path):
    # WorkspacePaths compares case-insensitively and only absolute paths
    # are used here; match a complete directory component.
    return "^" + re.escape(str(path.absolute())) + r"(?:[\\/]|$)"


def user_file_paths(config, value):
    if os.name != "nt":
        raise ValueError("Broad ordinary Chrome file access is Windows-only")
    path = _absolute(value)
    if path == Path(path.anchor):
        raise WorkspacePathError("Select a file, not a drive")
    application = (Path(sys.executable).absolute().parent if getattr(sys, "frozen", False)
                   else Path(__file__).resolve().parent.parent)
    protected = [Path(config).absolute().parent, application]
    for key in ("WINDIR", "SystemRoot", "ProgramFiles", "ProgramFiles(x86)",
                "ProgramW6432", "ProgramData", "LOCALAPPDATA", "APPDATA"):
        if os.environ.get(key):
            protected.append(Path(os.environ[key]))
    patterns = USER_DENY + tuple(_prefix(p) for p in protected)
    if any(re.search(pattern, str(path), re.I) for pattern in patterns):
        raise WorkspacePathError("Protected file location")
    home = Path.home().absolute()
    if home.parent.name.casefold() == "users":
        users = home.parent
        if users in path.parents and home not in path.parents:
            raise WorkspacePathError("Another Windows user profile is not included")
    # Capture only the explicitly requested file's existing parent. All
    # ancestors are checked for links/reparse points by WorkspacePaths.
    # No permanent grant is added, and no unrelated directory is enumerated.
    paths = WorkspacePaths([str(path.parent)], patterns)
    paths._candidate(path)
    return paths


def transfer_paths(config, permissions, value):
    if mode(permissions) == "user_files":
        return user_file_paths(config, value)
    return policy(config, permissions["allowed_roots"])
