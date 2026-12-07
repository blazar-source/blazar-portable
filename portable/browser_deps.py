"""Pinned offline dependency payload for the Windows Browser module.

The build downloads official distribution archives; the end-user path does
not invoke npm, pip, a system Node installation, or an external installer.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
from installers.safe_files import no_links, read_regular, private_new_file

NODE_VERSION = "24.21.0"
NODE_ZIP_SHA256 = "158f7685b44de51f6c0df1d153526cbcd3e1bc739a8dfc607721cef75de9e541"
NODE_EXE_SHA256 = "ba4e6d110e8c1592a1ecd390f6b05f3da124b13871a5be62b341a07a853c6c32"
PLAYWRIGHT_VERSION = "1.64.1"
PLAYWRIGHT_INTEGRITY = "sha512-BC4s8y6SEVA6Q1rSxZTto8hI1KUI3xXlHGZgvGqP4IqPdI/a6FX9H29IDNz7vKo9l21b6LfYosScPL6M3xxyDQ=="
PAYLOAD = Path(__file__).resolve().parent / "browser_payload"
PAYLOAD_FILES = ("node.exe", "node-LICENSE.txt", "playwright-core.tgz")
NODE_LIMIT = 120 * 1024 * 1024
ARCHIVE_LIMIT = 64 * 1024 * 1024
TOTAL_LIMIT = 192 * 1024 * 1024
FILE_LIMIT = 32 * 1024 * 1024
RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def verified_node(path: Path) -> bytes:
    data = read_regular(path, limit=NODE_LIMIT)
    if hashlib.sha256(data).hexdigest() != NODE_EXE_SHA256:
        raise ValueError("Bundled Node executable hash mismatch")
    return data


def verified_archive(path: Path) -> bytes:
    data = read_regular(path, limit=ARCHIVE_LIMIT)
    actual = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")
    if actual != PLAYWRIGHT_INTEGRITY:
        raise ValueError("Pinned Playwright archive integrity mismatch")
    return data


def archive_files(data: bytes):
    """Yield only validated regular package files. No extractall or links."""
    seen = set()
    total = 0
    count = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member in tar:
            count += 1
            if count > 5000:
                raise ValueError("Playwright archive has too many entries")
            name = member.name.rstrip("/")
            parts = name.split("/")
            if (not parts or parts[0] != "package" or
                    any(not part or part in {".", ".."} or part.endswith((".", " "))
                        or re.search(r'[\\:*?"<>|\x00-\x1f]', part)
                        or part.split(".")[0].upper() in RESERVED for part in parts)):
                raise ValueError("Unsafe Playwright archive path")
            if len(parts) == 1 and member.isdir():
                continue
            if len(parts) < 2:
                raise ValueError("Unexpected Playwright archive root")
            relative = "/".join(parts[1:])
            key = relative.casefold()
            if key in seen:
                raise ValueError("Duplicate Playwright archive path")
            seen.add(key)
            if member.isdir():
                continue
            if not member.isfile() or member.size < 0 or member.size > FILE_LIMIT:
                raise ValueError("Unsupported Playwright archive member")
            total += member.size
            if total > TOTAL_LIMIT:
                raise ValueError("Playwright archive expanded size limit")
            stream = tar.extractfile(member)
            if stream is None:
                raise ValueError("Missing Playwright archive content")
            with stream:
                content = stream.read(member.size + 1)
            if len(content) != member.size:
                raise ValueError("Truncated Playwright archive member")
            yield relative, content


def check_payload(root: Path = PAYLOAD) -> None:
    no_links(root)
    verified_node(root / "node.exe")
    verified_archive(root / "playwright-core.tgz")
    if not read_regular(root / "node-LICENSE.txt", limit=2_000_000):
        raise ValueError("Node license is missing")


def install_payload(worker: Path, root: Path = PAYLOAD) -> None:
    """Write exact pinned bytes inside the caller's new private stage."""
    check_payload(root)
    private_new_file(worker / "node.exe", verified_node(root / "node.exe"))
    private_new_file(worker / "node-LICENSE.txt", read_regular(root / "node-LICENSE.txt", limit=2_000_000))
    package = worker / "node_modules/playwright-core"
    package.mkdir(parents=True)
    for relative, content in archive_files(verified_archive(root / "playwright-core.tgz")):
        destination = package.joinpath(*relative.split("/"))
        destination.parent.mkdir(parents=True, exist_ok=True)
        private_new_file(destination, content)
    verify_installed(worker, root)


def verify_installed(worker: Path, root: Path = PAYLOAD) -> None:
    verified_node(worker / "node.exe")
    package = worker / "node_modules/playwright-core"
    no_links(package)
    expected = set()
    for relative, content in archive_files(verified_archive(root / "playwright-core.tgz")):
        destination = package.joinpath(*relative.split("/"))
        if read_regular(destination, limit=FILE_LIMIT) != content:
            raise ValueError("Installed Playwright file mismatch")
        expected.add(relative)
    actual = set()
    for entry in package.rglob("*"):
        no_links(entry)
        if entry.is_file():
            actual.add(entry.relative_to(package).as_posix())
        elif not entry.is_dir():
            raise ValueError("Unexpected Playwright runtime entry")
    if expected != actual:
        raise ValueError("Installed Playwright file set mismatch")
    meta = json.loads(read_regular(package / "package.json").decode("utf-8"))
    if meta.get("version") != PLAYWRIGHT_VERSION:
        raise ValueError("Pinned Playwright version mismatch")
