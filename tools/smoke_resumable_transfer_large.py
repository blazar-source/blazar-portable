"""Real multi-GiB local copy interrupted by child process exit and resumed."""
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
from portable.resumable_transfer import resume_copy, status, CHECKPOINT_BYTES
from portable.settings import write
from portable.stream_transfer import CHUNK_BYTES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination-parent", required=True, type=Path)
    args = parser.parse_args()
    size = 2 * 1024**3 + 65537
    stop_at = 1024**3
    source_parent = Path.home() / "Documents"
    destination_parent = args.destination_parent.resolve(strict=True)
    if min(shutil.disk_usage(source_parent).free,
           shutil.disk_usage(destination_parent).free) < size * 2 + 1024**3:
        raise ValueError("Insufficient space for disposable fixture")
    with tempfile.TemporaryDirectory(prefix="blazar-resume-big-src-", dir=source_parent) as src, \
            tempfile.TemporaryDirectory(prefix="blazar-resume-big-dst-", dir=destination_parent) as dst:
        source = Path(src).resolve() / "fixture.rpp"
        destination = Path(dst).resolve() / "fixture.rpp"
        config = Path(src).resolve() / "settings" / "settings.json"
        write(config, {"schema_version": 1, "topology": "local",
                       "enabled_modules": ["core", "chrome"],
                       "permissions": {"allowed_roots": [],
                                       "chrome_file_access": "user_files"}})
        with source.open("xb") as stream:
            stream.truncate(size)
            stream.seek(0)
            stream.write(b"START" * 1000)
            stream.seek(stop_at - 1000)
            stream.write(b"BOUNDARY" * 250)
            stream.seek(size - 1000)
            stream.write(b"END!" * 250)
            stream.flush()
            os.fsync(stream.fileno())
        # os._exit models abrupt process termination after an fsynced checkpoint.
        # It is invoked only inside the synthetic disposable fixture child.
        code = """
import os,sys
from pathlib import Path
from portable.resumable_transfer import resume_copy
from portable.stream_transfer import CHUNK_BYTES
n=0
def stop():
    global n
    n+=1
    if n==2+int(sys.argv[4])//CHUNK_BYTES:
        os._exit(73)
    return False
resume_copy(*map(Path,sys.argv[1:4]),cancelled=stop)
"""
        started = time.monotonic()
        result = subprocess.run([sys.executable, "-c", code, str(config),
                                 str(source), str(destination), str(stop_at)],
                                cwd=ROOT, timeout=180)
        assert result.returncode == 73, result.returncode
        saved = status(config, source, destination)
        assert saved["bytes"] == stop_at, saved
        assert not destination.exists()
        print(json.dumps({"result": "CRASH_CHECKPOINT_PASS",
                          "checkpoint_bytes": saved["bytes"],
                          "destination_published": False}), flush=True)
        final = resume_copy(config, source, destination)
        assert final["state"] == "copied" and final["resumed_bytes"] == stop_at, final
        assert destination.stat().st_size == size
        with source.open("rb") as stream:
            original = hashlib.file_digest(stream, "sha256").hexdigest()
        with destination.open("rb") as stream:
            received = hashlib.file_digest(stream, "sha256").hexdigest()
        assert original == received == final["sha256"]
        print(json.dumps({"result": "LARGE_CRASH_RESUME_PASS",
                          "total_bytes": size, "resumed_bytes": stop_at,
                          "rewritten_checkpoint_bytes": 0,
                          "newly_written_bytes": size-stop_at,
                          "sha256": received,
                          "elapsed_seconds": round(time.monotonic()-started, 3),
                          "source_drive": source.drive,
                          "destination_drive": destination.drive,
                          "provider_completion": "not_checked"}), flush=True)


if __name__ == "__main__":
    main()
