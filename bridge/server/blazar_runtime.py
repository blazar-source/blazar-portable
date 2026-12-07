"""SDK adapter and per-tool policy for the portable distribution.

The existing tool implementation remains shared between stdio and HTTP.
HTTP authentication is provided by gateway.py; this module enforces roles
inside each invocation, not by trusting tool annotations or the model.
"""
from __future__ import annotations

import functools
import inspect
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

from mcp.server.fastmcp import FastMCP, Image
from mcp.types import ToolAnnotations


# A viewer can inspect infrastructure health, not read arbitrary files, shell
# output, screenshots, chats, job logs or Codex history.
VIEWER_TOOLS = frozenset({
    "bridge_status", "system_overview", "list_hosts", "windows_tunnel_status",
    "fleet_overview", "browser_status", "gui_status", "gui_remote_status",
    "am02_status", "vps_service_status", "vpn_status",
    "portable_status", "portable_diagnostics", "gateway_status", "linux_status",
})


class MCPServer(FastMCP):
    def __init__(self, *args, version: str | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self._mcp_server.version = version
        self.http_required = False
        self.audit_path: Path | None = None
        self._audit_lock = threading.Lock()

    def principal(self) -> dict:
        if self.http_required:
            try:
                request = self.get_context().request_context.request
                value = request.scope.get("blazar.principal") if request is not None else None
            except (AttributeError, LookupError, ValueError):
                value = None
            if not isinstance(value, dict) or value.get("role") not in ("viewer", "operator"):
                raise PermissionError("authenticated caller required")
            return value
        role = os.environ.get("BLAZAR_STDIO_ROLE", "viewer")
        if role not in ("viewer", "operator"):
            raise PermissionError("invalid stdio role")
        return {"id": "local-stdio", "role": role}

    def authorize(self, tool: str) -> None:
        principal = self.principal()
        allowed = principal["role"] == "operator" or tool in VIEWER_TOOLS
        if self.audit_path:
            record = {"at": datetime.now(timezone.utc).isoformat(),
                      "client": principal["id"], "role": principal["role"],
                      "tool": tool, "decision": "allow" if allowed else "deny"}
            with self._audit_lock:
                self.audit_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                if self.audit_path.is_symlink():
                    raise PermissionError("audit path must not be a symlink")
                with self.audit_path.open("a", encoding="utf-8") as stream:
                    stream.write(json.dumps(record, ensure_ascii=True) + "\n")
        if not allowed:
            raise PermissionError("viewer role cannot call this tool; explicit operator access required")

    def tool(self, *args, **kwargs):
        def decorate(fn):
            @functools.wraps(fn)
            def guarded(*values, **named):
                self.authorize(fn.__name__)
                return fn(*values, **named)
            guarded.__signature__ = inspect.signature(fn, eval_str=True)
            opts = dict(kwargs)
            opts.setdefault("annotations", ToolAnnotations(
                readOnlyHint=fn.__name__ in VIEWER_TOOLS,
                destructiveHint=fn.__name__ not in VIEWER_TOOLS,
                openWorldHint=True,
            ))
            super(MCPServer, self).tool(*args, **opts)(guarded)
            # Preserve direct internal calls: an operator-authenticated fleet
            # check can reuse the same implementation without duplicate audit.
            return fn
        return decorate
