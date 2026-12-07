"""Real cross-volume stream test above the old 2 GiB ceiling. Synthetic only."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import tracemalloc

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from portable.settings import write
from portable.stream_transfer import copy_user_file

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination-parent", required=True, type=Path)
    parser.add_argument("--bytes", type=int, default=2 * 1024**3 + 65537)
    a = parser.parse_args()
    size = a.bytes
    source_parent = Path.home() / "Documents"
    destination_parent = a.destination_parent.resolve(strict=True)
    if size < 1:
        raise ValueError("Positive fixture size required")
    if min(shutil.disk_usage(source_parent).free,
           shutil.disk_usage(destination_parent).free) < size * 2 + 1024**3:
        raise ValueError("Insufficient free space for disposable fixture")
    with tempfile.TemporaryDirectory(prefix="blazar-stream-source-", dir=source_parent) as src, \
            tempfile.TemporaryDirectory(prefix="blazar-stream-destination-", dir=destination_parent) as dst:
        source = Path(src).resolve() / "synthetic.rpp"
        destination = Path(dst).resolve() / "synthetic.rpp"
        config = Path(src).resolve() / "settings" / "settings.json"
        write(config, {"schema_version": 1, "topology": "local",
                       "enabled_modules": ["core", "chrome"],
                       "permissions": {"allowed_roots": [],
                                       "chrome_file_access": "user_files"}})
        # Sparse/zero-filled regions with distinct nonzero boundaries. Both
        # actual file handles still process every byte, including >32-bit offsets.
        with source.open("xb") as stream:
            stream.truncate(size)
            stream.seek(0)
            stream.write(b"S" * min(65536, size))
            if size > 65536:
                stream.seek(size - 65536)
                stream.write(b"E" * 65536)
            stream.flush()
            os.fsync(stream.fileno())
        started = time.monotonic()
        tracemalloc.start()
        result = copy_user_file(config, source, destination)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        with source.open("rb") as stream:
            original = hashlib.file_digest(stream, "sha256").hexdigest()
        with destination.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        assert destination.stat().st_size == size
        assert original == actual == result["sha256"]
        assert peak < 40 * 1024**2
        print(json.dumps({"result": "LARGE_STREAM_TRANSFER_PASS",
                          "bytes": size, "source_drive": source.drive,
                          "destination_drive": destination.drive,
                          "python_peak_traced_bytes": peak,
                          "copy_seconds": result["elapsed_seconds"],
                          "total_verification_seconds": round(time.monotonic()-started, 3),
                          "sha256": actual,
                          "provider_completion": "not_checked"}), flush=True)

if __name__ == "__main__":
    main()
