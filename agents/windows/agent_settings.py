"""Portable Agent settings: explicit workspace roots and existing pairing only."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import subprocess


def drive_root(entry):
    """Only an explicit local drive root. No wildcard, UNC, ADS or subfolder."""
    if not isinstance(entry, str) or not re.fullmatch(r"[A-Za-z]:[\\/]", entry):
        raise ValueError("Drive scope requires explicit roots such as C:\\, one per entry")
    return entry[0].upper() + ":\\"


DRIVE_PROBE = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
try {
    $root = $env:BLAZAR_DRIVE_ROOT
    if ($root -cnotmatch '^[A-Z]:\\$') { exit 21 }
    $letter = $root.Substring(0,1)
    $item = Get-Item -LiteralPath $root -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -or (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) { exit 22 }
    $parts = @(Get-Partition -DriveLetter $letter -ErrorAction Stop)
    if ($parts.Count -ne 1) { exit 23 }
    $part = $parts[0]
    $volumes = @($part | Get-Volume -ErrorAction Stop)
    $disks = @(Get-Disk -Number $part.DiskNumber -ErrorAction Stop)
    $logical = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID = '" + $letter + ":'") -ErrorAction Stop)
    $physical = @(Get-CimInstance -ClassName Win32_DiskDrive -Filter ("Index = " + [int]$part.DiskNumber) -ErrorAction Stop)
    if ($volumes.Count -ne 1 -or $disks.Count -ne 1 -or $logical.Count -ne 1 -or $physical.Count -ne 1) { exit 24 }
    $volume = $volumes[0]; $disk = $disks[0]; $device = $physical[0]
    if ([string]$part.DriveLetter -ne $letter -or [string]$volume.DriveLetter -ne $letter) { exit 25 }
    # Storage CDXML may expose enum names rather than numeric enum instances.
    # Map known names explicitly; unknown names remain unsupported (zero).
    $styles = @{ MBR=1; GPT=2; '1'=1; '2'=2 }
    $buses = @{ SCSI=1; ATA=3; RAID=8; SAS=10; SATA=11; NVMe=17; '1'=1; '3'=3; '8'=8; '10'=10; '11'=11; '17'=17 }
    $styleCode = 0; $busCode = 0; $mbrCode = 0
    if ($styles.ContainsKey([string]$disk.PartitionStyle)) { $styleCode = $styles[[string]$disk.PartitionStyle] }
    if ($buses.ContainsKey([string]$disk.BusType)) { $busCode = $buses[[string]$disk.BusType] }
    if ([string]$part.MbrType -in @('IFS','7')) { $mbrCode = 7 }
    $facts = @{
        root = $root
        drive_type = [int]$logical[0].DriveType
        filesystem = [string]$volume.FileSystem
        partition_style = $styleCode
        mbr_type = $mbrCode
        gpt_type = [string]$part.GptType
        bus_type = $busCode
        offline = [bool]($disk.IsOffline -or $part.IsOffline)
        fixed_media = ([string]$device.MediaType -eq 'Fixed hard disk media')
        has_location = (-not [string]::IsNullOrWhiteSpace([string]$disk.Location))
        virtual_device = ([string]::IsNullOrWhiteSpace([string]$device.Model) -or [string]$device.Model -match 'virtual|vmware|vbox|qemu|file.backed|storage.space|google|cloud')
    }
    $facts | ConvertTo-Json -Compress
} catch { exit 26 }
"""


def _drive_facts(root):
    if os.name != "nt":
        raise ValueError("Physical drive verification requires Windows; no permission was applied")
    powershell = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    try:
        result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", DRIVE_PROBE],
                                capture_output=True, timeout=20, check=False,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                                env={**os.environ, "BLAZAR_DRIVE_ROOT": root})
        if result.returncode != 0 or len(result.stdout) > 8192:
            raise ValueError("Drive metadata unavailable")
        return json.loads(result.stdout.decode("utf-8-sig"))
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ValueError("Cannot verify a physical Basic fixed NTFS drive. Check Windows Storage/CIM access locally; no elevation or ACL changes were attempted") from None


def verify_drive_root(entry):
    root = drive_root(entry)
    facts = _drive_facts(root)
    expected = {"root", "drive_type", "filesystem", "partition_style", "mbr_type", "gpt_type", "bus_type", "offline", "fixed_media", "has_location", "virtual_device"}
    if not isinstance(facts, dict) or set(facts) != expected:
        raise ValueError("Incomplete drive metadata; drive access is not enabled")
    ints = ("drive_type", "partition_style", "mbr_type", "bus_type")
    flags = ("offline", "fixed_media", "has_location", "virtual_device")
    if (any(type(facts[key]) is not int for key in ints) or any(type(facts[key]) is not bool for key in flags)
            or not isinstance(facts["gpt_type"], str) or not isinstance(facts["filesystem"], str)):
        raise ValueError("Invalid drive metadata")
    basic = ((facts["partition_style"] == 1 and facts["mbr_type"] == 7)
             or (facts["partition_style"] == 2 and facts["gpt_type"].strip("{}").lower() == "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"))
    if (facts["root"] != root or facts["drive_type"] != 3 or facts["filesystem"].upper() != "NTFS"
            or not basic or facts["bus_type"] not in {1, 3, 8, 10, 11, 17}
            or facts["offline"] or not facts["fixed_media"] or not facts["has_location"] or facts["virtual_device"]):
        raise ValueError("Drive scope supports only explicitly selected physical Basic fixed NTFS drives; network, virtual, removable and unsupported storage are not enabled")
    return root


def no_links(path: Path):
    for part in (path, *path.parents):
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Agent settings/workspace must not contain links or junctions")


def _read(path: Path, limit: int):
    no_links(path)
    with path.open("rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Agent configuration must be a regular file")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Agent configuration too large")
    return raw


def _inside(child: Path, parent: Path):
    return child == parent or parent in child.parents


def load_settings(base: Path, profile: Path | None = None):
    base = base.absolute()
    no_links(base)
    if base == Path(base.anchor):
        raise ValueError("Agent runtime must be a dedicated directory, never a drive root")
    value = json.loads(_read(base / "agent_config.json", 16384))
    if (not isinstance(value, dict) or not {"allowed_roots", "port"}.issubset(value)
            or set(value) - {"allowed_roots", "port", "scope"}
            or type(value["port"]) is not int or not 1024 <= value["port"] <= 65535
            or not isinstance(value["allowed_roots"], list)
            or not 1 <= len(value["allowed_roots"]) <= 20):
        raise ValueError("Invalid agent_config.json; use the setup wizard and installer")
    scope = value.get("scope", "folders")
    if not isinstance(scope, str) or scope not in {"folders", "drives"}:
        raise ValueError("Invalid agent scope; choose folders or explicitly selected drives")
    if scope == "drives":
        roots = [drive_root(entry) for entry in value["allowed_roots"]]
        if len(set(roots)) != len(roots):
            raise ValueError("Duplicate drive root")
        # Recheck native metadata on every Agent load; no automatic discovery.
        roots = [verify_drive_root(root) for root in roots]
        return {"allowed_roots": roots, "port": value["port"], "scope": scope}
    profile = (profile or Path.home()).absolute()
    roots = []
    blocked = {".ssh", ".aws", ".azure", ".gnupg", ".codex", "appdata"}
    system_roots = {"windows", "program files", "program files (x86)", "programdata"}
    for entry in value["allowed_roots"]:
        if (not isinstance(entry, str) or not entry or len(entry) > 1024
                or any(ord(c) < 32 for c in entry)
                or entry.startswith(("~", "\\\\", "//"))):
            raise ValueError("Workspace must be an explicit local directory")
        path = Path(entry)
        if not path.is_absolute() or ".." in path.parts:
            raise ValueError("Workspace must be an absolute directory without traversal")
        no_links(path)
        path = path.resolve(strict=True)
        parts = [part.casefold() for part in path.parts[1:]]
        if (not path.is_dir() or path == Path(path.anchor) or path == profile
                or _inside(base, path) or _inside(path, base)
                or any(part in blocked for part in parts)
                or (os.name == "nt" and (not parts or parts[0] in system_roots
                    or (parts[0] == "users" and len(parts) < 3)))):
            raise ValueError("Workspace overlaps protected or runtime directories")
        normalized = str(path)
        if any(normalized.casefold() == other.casefold() for other in roots):
            raise ValueError("Duplicate workspace")
        roots.append(normalized)
    return {"allowed_roots": roots, "port": value["port"], "scope": scope}


def read_pairing(base: Path):
    try:
        token = _read(base / "token.txt", 1024).decode("ascii").strip()
    except (OSError, UnicodeError, ValueError):
        raise ValueError("Pairing missing or invalid; use installers/pairing.py") from None
    if not re.fullmatch(r"[A-Za-z0-9_-]{43,256}", token):
        raise ValueError("Invalid pairing token format")
    return token


def list_projects(roots, allowed, *, max_depth=3, limit=500, visit_limit=5000):
    """Bounded directory inventory only; never execute Git or traverse links."""
    pending = [(Path(root), 0) for root in roots]
    seen, projects, visited, skipped = set(), [], 0, 0
    excluded = {".git", "node_modules", ".venv", "venv", "__pycache__", ".ssh", ".aws", "appdata"}
    while pending and visited < visit_limit and len(projects) < limit:
        path, depth = pending.pop()
        try:
            no_links(path)
            canonical = path.resolve(strict=True)
            if canonical in seen or not allowed(str(canonical)):
                continue
            seen.add(canonical)
            visited += 1
            marker = canonical / ".git"
            if marker.exists():
                no_links(marker)
                if marker.is_dir() or marker.is_file():
                    projects.append(str(canonical))
            if depth < max_depth:
                with os.scandir(canonical) as entries:
                    for entry in entries:
                        if len(pending) + visited >= visit_limit:
                            break
                        if entry.name.casefold() not in excluded and entry.is_dir(follow_symlinks=False):
                            pending.append((Path(entry.path), depth + 1))
        except (OSError, ValueError):
            skipped += 1
    return {"ok": True, "count": len(projects), "projects": sorted(projects),
            "truncated": bool(pending), "skipped": skipped, "visited": visited}
