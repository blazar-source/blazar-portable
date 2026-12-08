"""Reviewed Windows-MCP 0.9.1 local STDIO preset. Upstream safeguards intact."""
import os
import sys
from pathlib import Path

os.environ["ANONYMIZED_TELEMETRY"] = "false"
os.environ["POSTHOG_API_KEY"] = ""
os.environ["OTEL_SDK_DISABLED"] = "true"
os.environ["WINDOWS_MCP_WATCHDOG"] = "false"

from windows_mcp.desktop.control_win32 import _interactive_desktop
if not _interactive_desktop():
    sys.stderr.write("Interactive Windows user desktop is unavailable.\n")
    raise SystemExit(2)

from windows_mcp.__main__ import main

sys.argv = ["windows-mcp", "serve", "--transport", "stdio",
            "--config", str(Path(__file__).with_name("windows-mcp.toml")),
            "--tools", "App,DisplayInventory,Screenshot,Snapshot,Click,Type,Scroll,Move,Shortcut,Wait,WaitFor,ControlStatus"]
main()
