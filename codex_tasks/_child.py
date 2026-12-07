"""Private process trampoline; parent assigns containment before releasing stdin."""

from __future__ import annotations

import json
import subprocess
import sys


def main() -> int:
    # No shell. This process cannot start Codex before its parent has attached
    # the Windows Job Object (or started the POSIX process session).
    message = json.loads(sys.stdin.buffer.readline().decode("utf-8"))
    command, prompt = message["command"], message["prompt"]
    if not isinstance(command, list) or not all(isinstance(v, str) for v in command):
        raise ValueError("invalid command")
    process = subprocess.Popen(command, stdin=subprocess.PIPE)
    process.communicate(prompt.encode("utf-8"))
    return process.returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("BLAZAR launcher: " + type(exc).__name__ + ": " + str(exc), file=sys.stderr)
        sys.exit(125)
