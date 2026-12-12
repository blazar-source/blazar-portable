"""Self-contained GUI/MCP launcher; the entrypoint for private binary bundles.

With no arguments it opens the same six-step local wizard. ``--package-check``
does not read or create a user configuration and is safe for clean-runner CI.
"""

from __future__ import annotations

import os
from importlib.metadata import version
import json
from pathlib import Path
import sys

from portable import VERSION


def package_check() -> int:
    from portable.__main__ import receipt
    from portable.settings import DEFAULTS
    from portable.wizard import UI_DIR
    from portable.launcher import client_launch

    try:
        files = [UI_DIR / name for name in ("index.html", "app.js", "onboarding.js", "i18n.js", "style.css", "external.html", "external.js")]
        if not all(path.is_file() and path.stat().st_size > 0 for path in files):
            raise RuntimeError("GUI resources are missing")
        actual = receipt(DEFAULTS)
        if (actual["tool_count"] != 1 or any(value != "PASS" for value in actual["checks"].values())):
            raise RuntimeError("Core MCP SDK registration failed")
        if os.name == "nt" and getattr(sys, "frozen", False):
            from portable.browser_deps import check_payload
            check_payload()
            from portable.computer_use_setup import check_payload as check_cu_payload
            check_cu_payload()
        detail = {
            "ok": True,
            "version": VERSION,
            "frozen": bool(getattr(sys, "frozen", False)),
            "mcp_version": version("mcp"),
            "core_tools": actual["tool_count"],
            "launch": client_launch(),
            "resources": "PASS",
        }
        print(json.dumps(detail, ensure_ascii=False))
        return 0
    except (OSError, RuntimeError, ValueError, ImportError) as exc:
        print(f"BLAZAR package verification failed: {exc}", file=sys.stderr)
        return 2


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    items = list(argv if argv is not None else sys.argv[1:])
    if items and items[0] == "--tunnel-supervisor":
        # A scheduled watchdog/probe must not start the GUI or read Portable
        # user settings. The same reviewed runtime also works from source.
        from agents.windows.tunnel_runtime import main as tunnel_main
        return tunnel_main(items[1:])
    if items and items[0].startswith("chrome-extension://"):
        from portable.chrome_native import main_native
        return main_native(items)
    if len(items) == 2 and items[0] == "--shared-terminal-console":
        # Private child entrypoint. No settings or credentials are read.
        import re
        if not re.fullmatch(r"[0-9a-f]{32}", items[1]):
            return 2
        from agents.windows.visible_console import _console_main
        sys.argv = [sys.argv[0], items[1]]
        return _console_main() or 0
    if items == ["--package-check"]:
        return package_check()
    if not items:
        items = ["wizard"]
    from portable.__main__ import main as portable_main
    return portable_main(items)


if __name__ == "__main__":
    raise SystemExit(main())
