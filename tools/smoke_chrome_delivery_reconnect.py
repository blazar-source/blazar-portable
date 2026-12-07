"""Frozen Native Host crash/reconnect with a completed synthetic download.

The attribution receipt is a fixture, not a real browser download. The
separate HTTPS fixture tests browser attribution and delivery end-to-end.
No owner settings, installed host or real user files are changed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from portable import chrome_native as native, chrome_transfer as transfer
from portable.chrome_download_delivery import prepare_delivery
from portable.resumable_transfer import _journal, _load
from portable.settings import write
from portable.terminal_jobs import get_json, put
from installers.safe_files import InstallError


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--workspace-parent", required=True, type=Path)
    a = parser.parse_args()
    size = 2 * 1024**3 + 65537
    if shutil.disk_usage(a.workspace_parent).free < size * 2 + 1024**3:
        raise ValueError("Insufficient disposable test space")
    with tempfile.TemporaryDirectory(prefix="blazar-delivery-reconnect-",
                                     dir=a.workspace_parent) as temp:
        root = Path(temp).resolve()
        appdata = root / "appdata"
        cfg = root / "settings" / "settings.json"
        work = root / "work"
        work.mkdir()
        write(cfg, {"schema_version": 1, "topology": "local",
                    "enabled_modules": ["core", "chrome"],
                    "permissions": {"allowed_roots": [],
                                    "chrome_file_access": "user_files"}})
        mailbox = appdata / "Blazar" / "ChromeBridge"
        native.provision_root(mailbox, cfg)
        ident = "a" * 32
        source = root / "downloads" / "BLAZAR-Transfers" / ident / "payload.txt"
        source.parent.mkdir(parents=True)
        with source.open("xb") as f:
            f.truncate(size)
            f.seek(0)
            f.write(b"START")
            f.seek(size - 3)
            f.write(b"END")
            f.flush()
            os.fsync(f.fileno())
        dest = work / "saved.txt"
        rec = {"kind": "download", "destination": str(dest), "name": source.name}
        folder = transfer.new_folder(mailbox, ident, rec, "download.json")
        put(folder / "started.json", {"ok": True, "download_id": 31})
        prepare_delivery(cfg, folder, ident, rec, {"ok": True, "state": "complete",
                         "filename": str(source), "size": size})
        env = {**os.environ, "LOCALAPPDATA": str(appdata)}
        receipt = _journal(cfg, source, dest)

        def launch():
            return subprocess.Popen([str(a.exe.resolve(strict=True)), native.ORIGIN],
                env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW)

        def poll(proc):
            native.write_frame(proc.stdin, {"type": "poll"})
            r = native.read_frame(proc.stdout)
            if r != {"type": "idle"}:
                raise RuntimeError("Unexpected fixture frame: " + repr(r))

        def stop(proc, abrupt=False):
            if proc.poll() is None:
                if abrupt:
                    proc.kill()  # only this disposable fixture child
                else:
                    proc.stdin.close()
                proc.wait(timeout=15)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if not stream.closed:
                    stream.close()

        proc = launch()
        try:
            deadline = time.monotonic() + 90
            offset = 0
            while time.monotonic() < deadline:
                poll(proc)
                try:
                    offset = _load(receipt)["offset"]
                except (OSError, ValueError, InstallError):
                    pass
                if 0 < offset < size:
                    break
                time.sleep(.05)
            assert 0 < offset < size, offset
            assert not dest.exists()
        finally:
            stop(proc, abrupt=True)
        checkpoint = _load(receipt)
        assert 0 < checkpoint["offset"] < size
        assert not dest.exists()
        assert not (folder / "result.json").exists()
        print(json.dumps({"result": "NATIVE_HOST_CRASH_CHECKPOINT_PASS",
                          "checkpoint_bytes": checkpoint["offset"],
                          "destination_published": False}), flush=True)

        proc = launch()
        try:
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                poll(proc)
                if (folder / "result.json").exists():
                    break
                time.sleep(.2)
            result = get_json(folder / "result.json")
            assert result["state"] == "saved", result
            assert result["resumed_bytes"] == checkpoint["offset"], result
            assert result["bytes"] == size
            with source.open("rb") as f:
                expected = hashlib.file_digest(f, "sha256").hexdigest()
            with dest.open("rb") as f:
                actual = hashlib.file_digest(f, "sha256").hexdigest()
            assert actual == expected == result["sha256"]
            print(json.dumps({"result": "FROZEN_NATIVE_HOST_RECONNECT_PASS",
                              "bytes": size, "resumed_bytes": result["resumed_bytes"],
                              "rewritten_checkpoint_bytes": 0, "sha256": actual,
                              "browser_attribution": "fixture",
                              "chat_status_polls": 0}), flush=True)
        finally:
            stop(proc)


if __name__ == "__main__":
    main()
