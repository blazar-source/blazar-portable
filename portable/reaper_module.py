"""Explicitly enrolled existing REAPER stdio server, reviewed read-only subset."""
from __future__ import annotations
import asyncio
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import ctypes
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import subprocess
import threading

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from jsonschema import Draft202012Validator
from installers.safe_files import no_links, InstallError
from .settings import read
from .files_terminal import executable_hash

from .reaper_projects import TOOLS as PROJECT_TOOLS
TOOLS=("reaper_status","reaper_tools_list","reaper_tool_call",*PROJECT_TOOLS)
REVIEWED = {'get_track_count': {'properties': {}, 'title': 'get_track_countArguments', 'type': 'object'}, 'get_track_volume': {'properties': {'track_index': {'title': 'Track Index', 'type': 'integer'}}, 'required': ['track_index'], 'title': 'get_track_volumeArguments', 'type': 'object'}, 'get_track_pan': {'properties': {'track_index': {'title': 'Track Index', 'type': 'integer'}}, 'required': ['track_index'], 'title': 'get_track_panArguments', 'type': 'object'}, 'get_tempo': {'properties': {}, 'title': 'get_tempoArguments', 'type': 'object'}, 'get_master_track': {'properties': {}, 'title': 'get_master_trackArguments', 'type': 'object'}, 'get_fx_list': {'properties': {'track_index': {'title': 'Track Index', 'type': 'integer'}}, 'required': ['track_index'], 'title': 'get_fx_listArguments', 'type': 'object'}}
def validate_config(value):
    if not isinstance(value,dict) or set(value)-{"python","server","editor"} or not ({"python","server"}<=set(value) or "editor" in value) or ("python" in value)!=("server" in value):
        raise ValueError("Select the existing REAPER MCP Python and server script")
    if "editor" in value:
        from .reaper_projects import validate_editor
        validate_editor(value["editor"])
    for key,name in (("python","python.exe"),("server","run_mcp_server.py")):
        if key not in value:continue
        raw=value[key]
        if not isinstance(raw,str) or not raw or len(raw)>1024 or not Path(raw).is_absolute() or ".." in Path(raw).parts or Path(raw).name.casefold()!=name or raw.startswith(("\\\\","//")):
            raise ValueError("Explicit absolute local REAPER MCP paths required")

def preflight(config,value):
    validate_config(value)
    if "editor" in value:
        from .reaper_projects import preflight as project_preflight
        project_preflight(config,value["editor"])
    for key in ("python","server"):
        if key not in value:continue
        path=Path(value[key]);no_links(path)
        if not path.is_file() or path.stat().st_nlink!=1:
            raise ValueError("REAPER MCP dependency unavailable")
    return value

def fingerprint(value):
    script=Path(value["server"])
    with script.open("rb") as f:
        digest=hashlib.file_digest(f,"sha256").hexdigest()
    return executable_hash(value["python"]),digest

@contextmanager
def lease():
    from ctypes import wintypes
    kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    kernel.CreateMutexW.argtypes=[ctypes.c_void_p,wintypes.BOOL,wintypes.LPCWSTR]
    kernel.CreateMutexW.restype=wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]
    kernel.WaitForSingleObject.restype=wintypes.DWORD
    kernel.ReleaseMutex.argtypes=[wintypes.HANDLE]
    kernel.CloseHandle.argtypes=[wintypes.HANDLE]
    handle=kernel.CreateMutexW(None,False,"Local\\BlazarPortableReaperMCP")
    if not handle:raise OSError("Cannot acquire REAPER mutex")
    owned=False
    try:
        if kernel.WaitForSingleObject(handle,0) not in (0,128):
            raise ValueError("Another Portable REAPER call is active")
        owned=True
        yield
    finally:
        if owned:kernel.ReleaseMutex(handle)
        kernel.CloseHandle(handle)

def process_state(value):
    # Only counts/booleans leave this probe, never process command lines.
    script=r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
$target=$env:BLAZAR_REAPER_SERVER
$rows=@(Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'")
$escaped=[regex]::Escape($target)
$pattern='^\s*(?:"[^"]+"|\S+)\s+(?:"'+$escaped+'"|'+$escaped+')(?:\s|$)'
$busy=@($rows | Where-Object {$_.CommandLine -and $_.CommandLine -match $pattern}).Count
$running=@(Get-Process reaper -ErrorAction SilentlyContinue).Count
@{busy=$busy;running=$running}|ConvertTo-Json -Compress
"""
    root=Path(os.environ["SystemRoot"])
    env={k:v for k,v in os.environ.items() if k.casefold() in {"systemroot","windir","systemdrive","temp","tmp","userprofile","localappdata","appdata","programfiles","programfiles(x86)"}}
    env["BLAZAR_REAPER_SERVER"]=value["server"]
    result=subprocess.run([str(root/"System32/WindowsPowerShell/v1.0/powershell.exe"),"-NoProfile","-NonInteractive","-Command",script],env=env,capture_output=True,encoding="utf-8",timeout=12,check=True,creationflags=subprocess.CREATE_NO_WINDOW)
    state=json.loads(result.stdout)
    if state["busy"]:
        raise ValueError("Existing REAPER MCP process detected; refusing concurrent call")
    return bool(state["running"])

async def upstream(value,tool=None,arguments=None):
    env={k:v for k,v in os.environ.items() if k.casefold() in {"systemroot","windir","systemdrive","temp","tmp","userprofile","localappdata","appdata","programfiles","programfiles(x86)","path","pathext"}}
    params=StdioServerParameters(command=value["python"],args=[value["server"]],
        cwd=str(Path(value["server"]).parent.parent),env=env)
    async with stdio_client(params) as (reader,writer):
        async with ClientSession(reader,writer,read_timeout_seconds=timedelta(seconds=20)) as session:
            init=await session.initialize()
            live=await session.list_tools()
            accepted={t.name:t for t in live.tools if t.name in REVIEWED and t.inputSchema==REVIEWED[t.name]}
            if tool is None:
                return {"ok":True,"server":init.serverInfo.name,"upstream_tool_count":len(live.tools),
                    "tools":[{"name":t.name,"inputSchema":t.inputSchema} for t in accepted.values()]}
            if tool not in accepted:raise ValueError("Upstream schema missing or changed")
            result=await session.call_tool(tool,arguments)
            payload=result.structuredContent
            if payload is None:
                payload=[x.text for x in result.content if x.type=="text"]
            if len(json.dumps(payload,ensure_ascii=True))>131072:raise ValueError("REAPER result too large")
            if isinstance(payload,dict) and (payload.get("ok") is False or payload.get("success") is False or payload.get("status")=="error"):
                return {"ok":False,"result":payload}
            return {"ok":not result.isError,"result":payload}

class Runtime:
    def __init__(self,config,settings):
        self.config=config
        self.enrolled=settings["permissions"].get("reaper")
        self.digest=None
        self.lock=threading.Lock()
    def access(self):
        if self.config is None or not self.enrolled:raise ValueError("REAPER not enrolled")
        current=read(self.config)
        if "reaper" not in current["enabled_modules"] or current["permissions"].get("reaper")!=self.enrolled:
            raise ValueError("REAPER disabled or permissions changed; reconnect")
        value=preflight(self.config,self.enrolled)
        digest=fingerprint(value) if "server" in value else ()
        if self.digest is None:self.digest=digest
        elif digest!=self.digest:raise ValueError("REAPER MCP files changed; reconnect after local review")
        return value
    def call(self,action,tool=None,arguments=None):
        try:
            with self.lock:
                value=self.access()
                if "server" not in value:
                    if action=="status":return {"ok":True,"state":"project_editor_only","transport_verified":False}
                    raise ValueError("Live REAPER MCP provider not enrolled")
                if action=="call":
                    if tool not in REVIEWED or not isinstance(arguments,dict):
                        raise ValueError("Only reviewed read-only REAPER tools are permitted")
                    schema={**REVIEWED[tool],"additionalProperties":False}
                    if not Draft202012Validator(schema).is_valid(arguments):
                        raise ValueError("Invalid REAPER tool arguments")
                with lease():
                    running=process_state(value)
                    if action=="status":
                        return {"ok":True,"state":"running_unverified" if running else "reaper_offline","transport_verified":False}
                    if action=="call" and not running:
                        return {"ok":False,"state":"reaper_offline","error":"REAPER is not running"}
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        return pool.submit(lambda: asyncio.run(asyncio.wait_for(upstream(value,tool,arguments),45))).result()
        except (OSError,ValueError,RuntimeError,InstallError,subprocess.SubprocessError,TimeoutError,ExceptionGroup) as exc:
            return {"ok":False,"error":str(exc)[:1000]}

def register(server,config,settings):
    runtime=Runtime(config,settings)
    from .reaper_projects import register as register_projects
    register_projects(server,config,settings)
    @server.tool()
    def reaper_status()->dict:
        """Check enrolled server paths and REAPER process availability, not a live project connection."""
        return runtime.call("status")
    @server.tool()
    def reaper_tools_list()->dict:
        """Read actual upstream schemas, exposing only the reviewed read-only subset."""
        return runtime.call("list")
    @server.tool()
    def reaper_tool_call(tool_name:str,arguments:dict)->dict:
        """Call one reviewed read-only REAPER operation. No project changes or write tools."""
        return runtime.call("call",tool_name,arguments)
