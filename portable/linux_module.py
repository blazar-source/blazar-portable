"""Optional Linux peer over an explicitly enrolled loopback SSH tunnel.

Reuse the authenticated Agent channel. No automatic tunnel creation, no
public agent HTTP, no secret output, no legacy Bearer fallback.
"""
from __future__ import annotations
import json
import hashlib
import hmac
from pathlib import Path, PurePosixPath
import re
import threading
from urllib.parse import urlencode
from bridge.server.agent_channel import AgentChannelClient, ChannelError
from installers.safe_files import InstallError, absolute_path, private_new_file
from installers.pairing import token_bytes
from .settings import read

TOOLS=("linux_status","linux_file_list","linux_file_read","linux_file_info",
       "linux_file_write","linux_job_start","linux_job_status","linux_job_logs",
       "linux_terminal_start","linux_terminal_input","linux_terminal_output","linux_terminal_stop","linux_terminal_list")
JOB_ID=re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\Z")

def validate_config(value):
    if not isinstance(value,dict) or set(value)!={"port","roots","allow_commands"}:
        raise ValueError("Select Linux tunnel port, remote workspace roots and terminal permission")
    if type(value["port"]) is not int or not 1024<=value["port"]<=65535:
        raise ValueError("Loopback tunnel port must be 1024..65535")
    if type(value["allow_commands"]) is not bool:
        raise ValueError("Explicit terminal permission required")
    roots=value["roots"]
    if not isinstance(roots,list) or not 1<=len(roots)<=20 or len(set(x for x in roots if isinstance(x,str)))!=len(roots):
        raise ValueError("Select one to twenty distinct remote workspace folders")
    for root in roots:
        path=remote_path(root)
        if len(path.parts)<3 or (path.parts[1]=="home" and len(path.parts)<4) or path.parts[1] in {"etc","proc","sys","dev","usr","boot","run","bin","sbin","lib","lib64","root"}:
            raise ValueError("Select dedicated Linux project folders")

def remote_path(raw):
    if not isinstance(raw,str) or not raw.startswith("/") or raw.startswith("//") or len(raw)>1024 or "\\" in raw or any(ord(c)<32 for c in raw):
        raise ValueError("Absolute Linux workspace path required")
    if any(x in {".",".."} for x in raw.split("/")):
        raise ValueError("Path traversal denied")
    return PurePosixPath(raw)

def pairing_path(config):
    return absolute_path(config.absolute()).with_name(config.name+".linux-pairing")

def import_pairing(config,source):
    # Import is a local CLI action, never a tool exposed to MCP.
    read(config)
    target=pairing_path(config)
    raw=token_bytes(absolute_path(source))
    private_new_file(target,raw+b"\n")
    return {"ok":True,"live_verified":False}

def preflight(config,value):
    validate_config(value)
    token_bytes(pairing_path(config))

class LinuxClient(AgentChannelClient):
    """Check peer identity in the same authenticated epoch as the operation."""
    def _exchange(self,origin,context,headers,raw,timeout,response_limit=32*1024*1024):
        value,epoch,status=super()._exchange(origin,context,headers,raw,timeout,response_limit)
        if context.kind=="hello" and (value.get("agent")!="blazar-linux-agent" or value.get("ok") is not True):
            raise ChannelError("Enrolled peer is not a compatible signed Linux Agent")
        return value,epoch,status

class Runtime:
    def __init__(self,config,settings):
        self.config=config
        self.enrolled=settings["permissions"].get("linux-agent")
        self.lock=threading.RLock()
        self.terminal_ids=set()
    def access(self):
        if self.config is None or not self.enrolled:
            raise ValueError("Linux peer not configured")
        current=read(self.config)
        if "linux-agent" not in current["enabled_modules"] or current["permissions"].get("linux-agent")!=self.enrolled:
            raise ValueError("Linux module disabled or permissions changed; reconnect")
        validate_config(self.enrolled)
        secret=token_bytes(pairing_path(self.config)).decode("ascii")
        namespace=hmac.new(secret.encode("ascii"),str(self.config.absolute()).encode("utf-8"),hashlib.sha256).hexdigest()[:16]
        return LinuxClient(secret),namespace
    def scope(self,raw):
        path=remote_path(raw)
        if not any(path==PurePosixPath(r) or PurePosixPath(r) in path.parents for r in self.enrolled["roots"]):
            raise ValueError("Outside enrolled Linux workspace")
        return str(path)
    def call(self,action,**args):
        try:
            with self.lock:
                client,namespace=self.access()
                body=None;timeout=15
                if action=="status":
                    target="/host/status"
                elif action in {"list","read","info"}:
                    target="/fs/"+action+"?"+urlencode({"path":self.scope(args["path"])})
                elif action=="write":
                    content=args["content"]
                    if not isinstance(content,str) or len(content.encode("utf-8"))>1_000_000:
                        raise ValueError("Text content exceeds 1 MB")
                    target="/fs/write";body={"path":self.scope(args["path"]),"content":content}
                elif action in {"start","job_status","logs"}:
                    if not self.enrolled["allow_commands"]:
                        raise ValueError("Terminal access not enrolled")
                    job_id=args["job_id"]
                    if not isinstance(job_id,str) or not JOB_ID.fullmatch(job_id):
                        raise ValueError("Stable job id required")
                    job_id="p-"+namespace+"-"+hashlib.sha256(job_id.encode("ascii")).hexdigest()[:32]
                    if action=="start":
                        command=args["command"];duration=args["timeout_s"]
                        if not isinstance(command,str) or not command.strip() or len(command)>8192 or "\0" in command:
                            raise ValueError("Invalid command")
                        if type(duration) is not int or not 1<=duration<=3600:
                            raise ValueError("Timeout must be 1..3600 seconds")
                        target="/job/start";body={"job_id":job_id,"command":command,
                            "cwd":self.scope(args["cwd"]),"timeout_s":duration}
                    else:
                        target="/job/"+job_id+("/logs" if action=="logs" else "")
                elif action.startswith("terminal_"):
                    if not self.enrolled["allow_commands"]:
                        raise ValueError("Terminal access not enrolled")
                    mode=action.removeprefix("terminal_")
                    sid=args.get("session_id")
                    if mode=="list":
                        target="/sessions"
                    elif mode=="start":
                        if type(args["visible"]) is not bool:
                            raise ValueError("Invalid visible flag")
                        if args["visible"]:
                            health=client.request_json(f"http://127.0.0.1:{self.enrolled['port']}/health",method="GET",timeout=10)
                            if health.get("capabilities",{}).get("visible_terminal") is not True:
                                raise ValueError("Upgrade the enrolled Linux Agent before visible mode")
                        target="/session/start";timeout=60
                        if sid is not None:
                            if sid not in self.terminal_ids:
                                raise ValueError("Session not attached to this profile")
                            body={"session_id":sid,"visible":args["visible"]}
                        else:
                            key=args["client_key"]
                            if not isinstance(key,str) or not JOB_ID.fullmatch(key):
                                raise ValueError("Stable client key required")
                            key="p-"+namespace+"-"+hashlib.sha256(key.encode("ascii")).hexdigest()[:32]
                            command=args["command"]
                            if command is not None and (not isinstance(command,str) or not command.strip() or len(command)>8192 or "\\0" in command):
                                raise ValueError("Invalid command")
                            body={"shell":"bash","cwd":self.scope(args["cwd"]),"client_key":key,
                                  "visible":args["visible"]}
                            if command is not None:body["command"]=command
                    else:
                        if not isinstance(sid,str) or sid not in self.terminal_ids:
                            raise ValueError("Session not attached to this profile")
                        if mode=="output":
                            offset=args["offset"];limit=args["max_bytes"]
                            if type(offset) is not int or offset<0 or type(limit) is not int or not 1<=limit<=65536:
                                raise ValueError("Invalid output cursor")
                            target="/session/output?"+urlencode({"session_id":sid,"offset":offset,"max_bytes":limit,"normalize":"0"})
                        elif mode=="input":
                            text=args["text"];keys=args["keys"] or []
                            allowed={"ctrl+c","ctrl+d","ctrl+z","tab","esc","up","down","left","right","enter"}
                            if (text is not None and (not isinstance(text,str) or len(text.encode())>16000)
                                    or not isinstance(keys,list) or len(keys)>100 or any(k not in allowed for k in keys)
                                    or type(args["enter"]) is not bool):
                                raise ValueError("Invalid terminal input")
                            target="/session/input";body={"session_id":sid,"keys":keys,"enter":args["enter"]}
                            if text is not None:body["text"]=text
                        elif mode=="stop":
                            target="/session/stop";body={"session_id":sid}
                        else:raise ValueError("Unknown terminal operation")
                else:raise ValueError("Unsupported Linux operation")
                data=json.dumps(body).encode() if body is not None else None
                result=client.request_json(f"http://127.0.0.1:{self.enrolled['port']}"+target,
                     data=data,method="POST" if data is not None else "GET",timeout=timeout)
                if action=="terminal_start" and result.get("ok") is True:
                    sid=result.get("session_id")
                    if not isinstance(sid,str) or not re.fullmatch(r"[a-f0-9]{32}",sid):
                        raise ValueError("Invalid peer session receipt")
                    self.terminal_ids.add(sid)
                if action=="terminal_list" and result.get("ok") is True:
                    result={**result,"sessions":[x for x in result.get("sessions",[]) if x.get("session_id") in self.terminal_ids]}
                if len(json.dumps(result,ensure_ascii=True))>2_000_000:
                    return {"ok":False,"error":"Linux response too large","retry_safe":False,
                            "outcome_unknown":body is not None}
                return result
        except ChannelError as exc:
            return {"ok":False,"error":exc.code,"outcome_unknown":exc.outcome_unknown,"retry_safe":False}
        except (ValueError,OSError,InstallError):
            return {"ok":False,"error":"Linux permission, pairing or workspace unavailable","retry_safe":False}

def register(server,config,settings):
    runtime=Runtime(config,settings)
    @server.tool()
    def linux_status()->dict:
        """Read authenticated Linux peer status through the enrolled protected tunnel."""
        return runtime.call("status")
    @server.tool()
    def linux_file_list(path:str)->dict:
        """List an enrolled Linux workspace."""
        return runtime.call("list",path=path)
    @server.tool()
    def linux_file_read(path:str)->dict:
        """Read text in an enrolled Linux workspace."""
        return runtime.call("read",path=path)
    @server.tool()
    def linux_file_info(path:str)->dict:
        """Read file metadata in an enrolled Linux workspace."""
        return runtime.call("info",path=path)
    @server.tool()
    def linux_file_write(path:str,content:str)->dict:
        """Write bounded text to an enrolled Linux workspace; no blind retries."""
        return runtime.call("write",path=path,content=content)
    @server.tool()
    def linux_job_start(job_id:str,command:str,cwd:str,timeout_s:int=300)->dict:
        """Start a stable-id Bash job only with explicit terminal permission. Runs with Linux owner rights, not sandboxed. Confirm consequential changes."""
        return runtime.call("start",job_id=job_id,command=command,cwd=cwd,timeout_s=timeout_s)
    @server.tool()
    def linux_job_status(job_id:str)->dict:
        """Inspect a previously submitted stable job id."""
        return runtime.call("job_status",job_id=job_id)
    @server.tool()
    def linux_job_logs(job_id:str)->dict:
        """Inspect bounded output from a previously submitted stable job id."""
        return runtime.call("logs",job_id=job_id)

    @server.tool()
    def linux_terminal_start(cwd:str|None=None,client_key:str|None=None,session_id:str|None=None,command:str|None=None,visible:bool=False)->dict:
        """Open Bash on the enrolled Linux Agent; visible=true shares the desktop terminal. Explicit existing command permission required."""
        return runtime.call("terminal_start",cwd=cwd,client_key=client_key,session_id=session_id,command=command,visible=visible)
    @server.tool()
    def linux_terminal_input(session_id:str,text:str|None=None,enter:bool=True,keys:list[str]|None=None)->dict:
        """Send sequential input to an owned Linux terminal; owner types passwords locally."""
        return runtime.call("terminal_input",session_id=session_id,text=text,enter=enter,keys=keys)
    @server.tool()
    def linux_terminal_output(session_id:str,offset:int=0,max_bytes:int=65536)->dict:
        """Read bounded Linux PTY output and next_offset."""
        return runtime.call("terminal_output",session_id=session_id,offset=offset,max_bytes=max_bytes)
    @server.tool()
    def linux_terminal_stop(session_id:str)->dict:
        """Stop an owned Linux terminal."""
        return runtime.call("terminal_stop",session_id=session_id)
    @server.tool()
    def linux_terminal_list()->dict:
        """List only Linux terminals associated with the current MCP process."""
        return runtime.call("terminal_list")
