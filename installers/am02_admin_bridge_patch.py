"""Prepare exactly one new MCP tool against a reviewed existing bridge source.

No deployment, service restart, signing-key generation or privileged access.
The legacy stdio adapter is selected only when the target's main is stdio and
its old SDK import has no role adapter. A separate local owner grant is still
required at invocation time.
"""
from __future__ import annotations
import ast
import hashlib
from pathlib import Path
import re

TOOL = '''@server.tool(description="Owner-enrolled administrative AM02 commands as root. Full system privileges. Stable job_id required for exec/start; long jobs use start/status/logs/cancel. No automatic replay. Never send sudo passwords or secrets. Local owner can disable the broker.")
def am02_sudo_exec(command: str | None = None, cwd: str | None = None,
                   timeout_s: int = 120, job_id: str | None = None,
                   action: str = "exec", wait_s: int = 10) -> dict:
    started = time.perf_counter()
    from admin_signer import admin_operation
    try:
        principal = server.principal()
    except (AttributeError, PermissionError, ValueError):
        return _err("am02_sudo_exec", "admin_operator_required", "Authenticated operator required", started)
    result = admin_operation(
        lambda envelope: _am02("/admin", "POST", envelope, timeout=18),
        SECRETS_DIR / "am02-admin-signing", principal, command=command, cwd=cwd,
        timeout_s=timeout_s, job_id=job_id, action=action, wait_s=wait_s)
    return _ok("am02_sudo_exec", result, started) if result.get("ok") else _proxy_error(
        "am02_sudo_exec", "admin_error", result, started)


'''
def tool_nodes(tree):
    return {n.name: ast.dump(n,include_attributes=False) for n in ast.walk(tree)
            if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and
            any(isinstance(d,ast.Call) and isinstance(d.func,ast.Attribute)
                and d.func.attr=="tool" for d in n.decorator_list)}

def transform(raw, *, legacy_stdio=False):
    text=raw.decode("utf-8")
    if "\r" in text:raise ValueError("expected LF source")
    tree=ast.parse(text)
    old=tool_nodes(tree)
    if "am02_sudo_exec" in old:raise ValueError("already installed")
    names={n.name for n in tree.body if isinstance(n,ast.FunctionDef)}
    if not {"am02_exec","am02_jobs","am02_git","_am02","_ok","_err","_proxy_error"}<=names:
        raise ValueError("unsupported Bridge API")
    imports={(n.module,n.names[0].name) for n in tree.body if isinstance(n,ast.ImportFrom) and n.names}
    tool=TOOL
    if legacy_stdio:
        if ("mcp.server.mcpserver","MCPServer") not in imports:
            raise ValueError("legacy SDK import mismatch")
        main=next((n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="main"),None)
        if main is None or ast.unparse(main)!="def main() -> None:\n    server.run(transport='stdio')":
            raise ValueError("legacy transport not exact stdio")
        tool=tool.replace("from admin_signer import admin_operation",
                          "from admin_signer import admin_operation, legacy_stdio_principal")
        tool=tool.replace("principal = server.principal()","principal = legacy_stdio_principal(SECRETS_DIR)")
    elif ("blazar_runtime","MCPServer") not in imports:
        raise ValueError("current role adapter required")
    node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="am02_git")
    if len(node.decorator_list)!=1:raise ValueError("unsupported insertion anchor")
    lines=text.splitlines(keepends=True)
    at=sum(len(line) for line in lines[:node.decorator_list[0].lineno-1])
    result=text[:at]+tool+text[at:]
    new=tool_nodes(ast.parse(result))
    if set(new)-set(old)!={"am02_sudo_exec"} or any(new[k]!=v for k,v in old.items()):
        raise ValueError("existing tool definitions changed")
    compile(result,"server.py","exec")
    return result.encode("utf-8")
