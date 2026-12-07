"""Prepare private Windows x64 Browser payload from hash-pinned official archives."""
from __future__ import annotations
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from portable import browser_deps as deps

def fetch(url, dest, limit):
    with urllib.request.urlopen(url, timeout=30) as src, dest.open("xb") as out:
        if src.geturl() != url:
            raise ValueError("Unexpected dependency download redirect")
        total = 0
        while block := src.read(1024 * 1024):
            total += len(block)
            if total > limit:
                raise ValueError("Dependency download size limit")
            out.write(block)

def main():
    if os.name != "nt" or __import__("platform").machine().lower() not in {"amd64", "x86_64"}:
        raise SystemExit("Windows x64 payload only")
    if deps.PAYLOAD.exists():
        deps.check_payload()
        print("BROWSER_PAYLOAD_ALREADY_VERIFIED", flush=True)
        return
    with tempfile.TemporaryDirectory(prefix="blazar-deps-", dir=deps.PAYLOAD.parent) as d:
        stage = Path(d)
        node_zip = stage / "node.zip"
        name = f"node-v{deps.NODE_VERSION}-win-x64"
        fetch(f"https://nodejs.org/dist/v{deps.NODE_VERSION}/{name}.zip", node_zip, deps.NODE_LIMIT)
        if hashlib.sha256(node_zip.read_bytes()).hexdigest() != deps.NODE_ZIP_SHA256:
            raise ValueError("Official Node distribution hash mismatch")
        payload = stage / "payload"
        payload.mkdir()
        with zipfile.ZipFile(node_zip) as z:
            for source, dest, limit in [(f"{name}/node.exe","node.exe",deps.NODE_LIMIT),
                (f"{name}/LICENSE","node-LICENSE.txt",2_000_000)]:
                info = z.getinfo(source)
                if info.file_size > limit:
                    raise ValueError("Node archive member size limit")
                with z.open(info) as src, (payload/dest).open("xb") as out:
                    shutil.copyfileobj(src,out)
        print("OFFICIAL_NODE_VERIFIED", flush=True)
        fetch(f"https://registry.npmjs.org/playwright-core/-/playwright-core-{deps.PLAYWRIGHT_VERSION}.tgz",
              payload/"playwright-core.tgz",deps.ARCHIVE_LIMIT)
        deps.check_payload(payload)
        count=sum(1 for _ in deps.archive_files(deps.verified_archive(payload/"playwright-core.tgz")))
        if deps.PAYLOAD.exists():
            raise ValueError("Dependency payload already exists")
        payload.rename(deps.PAYLOAD)
        print(f"OFFLINE_BROWSER_PAYLOAD_PASS files={count}",flush=True)

if __name__=="__main__":
    main()
