"""Small actual MCP endpoint, built atop the reviewed BLAZAR FastMCP runtime."""

from __future__ import annotations

import platform
import sys
from pathlib import Path

from bridge.server.blazar_runtime import MCPServer

from . import VERSION
from .catalog import enabled_tools
from .external_runtime import ExternalMCPServer


def build(settings: dict, config_path: Path | None = None) -> MCPServer:
    selected = enabled_tools(settings)
    server = ExternalMCPServer(name="blazar-mcp-bridge-portable", version=VERSION, log_level="WARNING", config_path=config_path)

    if "portable_status" in selected:
        @server.tool()
        def portable_status() -> dict:
            """Read-only status of this portable installation; never accesses personal data."""
            return {"product": "BLAZAR MCP Bridge Portable", "version": VERSION,
                    "topology": settings["topology"], "enabled_modules": settings["enabled_modules"]}

    if "portable_diagnostics" in selected:
        @server.tool()
        def portable_diagnostics() -> dict:
            """Read-only Python and operating-system diagnostic information."""
            return {"python": platform.python_version(), "system": platform.system(),
                    "machine": platform.machine(), "module_count": len(settings["enabled_modules"])}

    if "chrome_status" in selected:
        from .chrome_native import register
        register(server, config_path)

    if "browser_status" in selected:
        from .browser import register
        register(server, config_path)

    if "file_read" in selected:
        from .files_terminal import register
        register(server, config_path, settings)

    if "gui_windows" in selected:
        from .computer_use import register
        register(server, config_path, settings)

    if "blender_status" in selected:
        from .blender_module import register
        register(server, config_path, settings)

    if "reaper_status" in selected:
        from .reaper_module import register
        register(server, config_path, settings)
    if "sfx_status" in selected:
        from .sfx_module import register
        register(server, config_path, settings)

    if "email_list_accounts" in selected:
        from .mail_module import register
        register(server, config_path, settings)

    if "linux_status" in selected:
        from .linux_module import register
        register(server, config_path, settings)

    if "gateway_status" in selected:
        from .gateway_module import register
        register(server, config_path, settings)

    return server


def run(settings: dict, config_path: Path | None = None) -> None:
    # An explicitly enabled local browser is operator access. No unrelated
    # privileged tools are registered by this local module catalog.
    if {"chrome","browser","files-terminal","computer-use","blender","reaper","sfx","mail","linux-agent"} & set(settings["enabled_modules"]):
        import os
        os.environ.setdefault("BLAZAR_STDIO_ROLE", "operator")
    # An owner-created external registry is an explicit opt-in to operator
    # access for this local STDIO endpoint; no external tools for viewers.
    if config_path is not None:
        from .external_manager import root_path
        if root_path(config_path).is_dir():
            import os
            os.environ.setdefault("BLAZAR_STDIO_ROLE", "operator")
    build(settings, config_path).run(transport="stdio")
