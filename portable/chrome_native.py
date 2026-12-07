"""Chrome Native Messaging host and bounded local MCP command mailbox.

No network listener, CDP, cookie API, arbitrary script or filesystem access.
One owner-enabled Chrome profile may connect at a time. The private mailbox
is a same-Windows-account trust boundary, not an OS sandbox.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import struct
import sys
import time
from contextlib import ExitStack
from . import chrome_transfer as transfers
from installers.safe_files import (absolute_path,no_links,private_staging,private_new_file,read_regular,atomic_json,InstallError)
from .settings import read
from .terminal_jobs import put,get_json
from .browser_maintenance import WorkerLease

HOST="com.blazar.chrome_bridge"
EXT_ID="lpehjckegfcibodcfmbckkmibconnnce"
ORIGIN="chrome-extension://"+EXT_ID+"/"
EXTENSION=Path(__file__).with_name("chrome_extension")
MAX=262144
TOOLS=("chrome_status","chrome_tabs","chrome_open","chrome_navigate","chrome_snapshot","chrome_action","chrome_activate","chrome_close","chrome_upload","chrome_download","chrome_transfer_status","chrome_view")
ACTIONS=frozenset(("status","tabs","open","navigate","snapshot","action","activate","close","capture"))|transfers.DOWNLOAD_ACTIONS|frozenset(("picker_arm","picker_status"))

def default_root():
    if os.name!="nt":raise ValueError("Windows Chrome bridge only")
    return absolute_path(Path(os.environ["LOCALAPPDATA"])/"Blazar"/"ChromeBridge")

def owner_config(root):
    no_links(root)
    value=get_json(root/"owner.json")
    if set(value)!={"version","config","origin"} or value["version"]!=1 or value["origin"]!=ORIGIN:
        raise ValueError("Foreign Chrome bridge receipt")
    config=absolute_path(value["config"])
    no_links(config)
    return config

def permitted(root,config=None):
    path=owner_config(root)
    if config is not None and path!=absolute_path(config.absolute()):raise ValueError("Chrome bridge is paired to a different Portable configuration")
    if "chrome" not in read(path)["enabled_modules"]:raise ValueError("Chrome module disabled")
    return path

def provision_root(root,config):
    config=absolute_path(config.absolute());root=absolute_path(root)
    if "chrome" not in read(config)["enabled_modules"]:raise ValueError("Enable ordinary Chrome module first")
    if root.exists():
        permitted(root,config)
        return
    root.parent.mkdir(parents=True,exist_ok=True);no_links(root.parent)
    stage=private_staging(root.parent,".chrome-bridge-")
    try:
        for name in ("connection","requests"):
            (stage/name).mkdir()
        put(stage/"owner.json",{"version":1,"config":str(config),"origin":ORIGIN})
        stage.rename(root)
    finally:
        if stage.exists():shutil.rmtree(stage)

def setup(config):
    """Explicit local owner command. Never silently installs an extension."""
    if os.name!="nt" or not getattr(sys,"frozen",False):raise ValueError("Use the packaged BLAZAR EXE for local Chrome connection")
    import winreg
    root=default_root()
    reg=r"Software\Google\Chrome\NativeMessagingHosts\com.blazar.chrome_bridge"
    manifest=root/"native-host.json"
    # Detect foreign registrations before writing anything.
    for hive in (winreg.HKEY_CURRENT_USER,winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_32KEY,winreg.KEY_WOW64_64KEY):
            try:
                with winreg.OpenKey(hive,reg,0,winreg.KEY_READ|view) as key:
                    old=winreg.QueryValueEx(key,None)[0]
                    if hive!=winreg.HKEY_CURRENT_USER or os.path.normcase(str(old))!=os.path.normcase(str(manifest)):
                        raise ValueError("Existing foreign Native Messaging registration; no overwrite")
            except FileNotFoundError:pass
    provision_root(root,config)
    exe=absolute_path(Path(sys.executable));no_links(exe)
    expected={"name":HOST,"description":"BLAZAR local Chrome bridge","path":str(exe),"type":"stdio","allowed_origins":[ORIGIN]}
    if manifest.exists():
        if get_json(manifest)!=expected:raise ValueError("Native host manifest changed; no overwrite")
    else:put(manifest,expected)
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER,reg,0,winreg.KEY_SET_VALUE|winreg.KEY_WOW64_64KEY) as key:
        winreg.SetValueEx(key,None,0,winreg.REG_SZ,str(manifest))
    return {"ok":True,"extension_folder":str(EXTENSION),"extension_id":EXT_ID,"next":"Open chrome://extensions, enable Developer mode, Load unpacked, select extension_folder, then click Connect / Enable."}

def heartbeat(root,connection,state="connected"):
    path=root/"connection"/"heartbeat.json"
    value={"connection":connection,"state":state,"time":time.time()}
    if path.exists():
        old=read_regular(path,private=True)
        atomic_json(path,value,hashlib.sha256(old).hexdigest())
    else:put(path,value)

def connection(root):
    path=root/"connection"/"heartbeat.json"
    value=get_json(path)
    if value.get("state")!="connected" or not 0<=time.time()-value.get("time",0)<15 or not re.fullmatch(r"[0-9a-f]{32}",str(value.get("connection"))):
        raise ValueError("Chrome extension not connected; enable it in normal Chrome")
    return value["connection"]

def read_frame(stream):
    header=stream.read(4)
    if not header:return None
    if len(header)!=4:raise ValueError("Incomplete frame")
    size=struct.unpack("<I",header)[0]
    if not 1<=size<=MAX:raise ValueError("Native message too large")
    data=stream.read(size)
    if len(data)!=size:raise ValueError("Incomplete frame")
    value=json.loads(data)
    if not isinstance(value,dict):raise ValueError("Native message must be object")
    return value

def write_frame(stream,value):
    data=json.dumps(value,ensure_ascii=True,separators=(",",":")).encode()
    if len(data)>MAX:raise ValueError("Native message too large")
    stream.write(struct.pack("<I",len(data))+data);stream.flush()

def serve_native(root,source,sink):
    permitted(root)
    ident=secrets.token_hex(16)
    requests=root/"requests";no_links(requests)
    with WorkerLease(root/"connection"), ExitStack() as transfer_stack:
        from .chrome_download_delivery import DeliveryRunner
        from .chrome_batch_picker import BatchRunner
        runner=DeliveryRunner(root)
        batch_runner=BatchRunner(root)
        current=None;last_beat=0.0;upload=None
        try:
            while True:
                msg=read_frame(source)
                if msg is None:return 0
                config=permitted(root)
                if time.monotonic()-last_beat>=1.5:
                    heartbeat(root,ident);last_beat=time.monotonic()
                if msg=={"type":"poll"}:
                    runner.tick(config)
                    batch_runner.tick(config)
                    if current is not None:
                        write_frame(sink,{"type":"idle"});continue
                    selected=None
                    candidates=[];background=[]
                    for f in sorted(requests.iterdir()):
                        if not re.fullmatch(r"req-[0-9a-f]{32}",f.name):continue
                        try:
                            no_links(f)
                            if (f/"claimed.json").exists():continue
                            row=get_json(f/"request.json")
                            if row.get("background") is True:
                                if row.get("action")=="download_check":background.append((f,False))
                            else:candidates.append((f,False))
                        except (OSError,ValueError,InstallError):continue
                    candidates.extend((f,True) for f in sorted(transfers.pending_uploads(root)))
                    candidates.extend(background)
                    for folder,is_upload in candidates:
                        if not re.fullmatch(r"req-[0-9a-f]{32}",folder.name):continue
                        try:
                            no_links(folder)
                            if (folder/"claimed.json").exists():continue
                            req=get_json(folder/"request.json")
                            allowed={"upload"} if is_upload else ACTIONS
                            if req.get("connection")!=ident or req.get("expires",0)<=time.time() or req.get("action") not in allowed:continue
                            if not isinstance(req.get("args"),dict):continue
                            put(folder/"claimed.json",{"connection":ident,"claimed_at":time.time()})
                            selected=(folder,req,is_upload);break
                        except (OSError,ValueError,InstallError):continue
                    if selected:
                        current,req,is_upload=selected
                        args=req["args"]
                        if is_upload:
                            try:
                                meta,stream=transfer_stack.enter_context(transfers.prepare_upload(config,args))
                                upload={"stream":stream,"remaining":meta["size"],"seq":0,"expires":req["expires"],"eof":False}
                                args={**meta,"expires_at":req["expires"]}
                            except (OSError,ValueError,RuntimeError,InstallError):
                                put(current/"result.json",{"ok":False,"state":"not_submitted","error":"Selected file unavailable or changed; no bytes sent","retry_safe":True})
                                current=None
                                transfer_stack.close()
                                write_frame(sink,{"type":"idle"});continue
                        write_frame(sink,{"type":"request","id":current.name[4:],"request":{"action":req["action"],"args":args}})
                    else:write_frame(sink,{"type":"idle"})
                elif msg.get("type")=="upload_next" and current is not None and upload is not None:
                    if set(msg)!={"type","id","seq"} or msg["id"]!=current.name[4:] or type(msg["seq"]) is not int or msg["seq"]!=upload["seq"] or upload["eof"]:
                        raise ValueError("Invalid upload chunk sequence")
                    if time.time()>=upload["expires"]:
                        write_frame(sink,{"type":"upload_error","id":msg["id"],"seq":msg["seq"]});continue
                    frame,upload["remaining"]=transfers.chunk_frame(upload["stream"],msg["id"],msg["seq"],upload["remaining"])
                    upload["seq"]+=1;upload["eof"]=frame["eof"]
                    write_frame(sink,frame)
                elif msg.get("type")=="result" and current is not None and msg.get("id")==current.name[4:] and isinstance(msg.get("result"),dict):
                    result=msg["result"]
                    if type(result.get("ok")) is not bool:raise ValueError("Invalid native result")
                    if upload is not None:
                        if result["ok"] and (not upload["eof"] or result.get("state")!="selected"):
                            raise ValueError("Upload success before complete byte selection")
                        transfer_stack.close();upload=None
                    put(current/"result.json",result);current=None
                    write_frame(sink,{"type":"ack"})
                else:raise ValueError("Unexpected native message")
        finally:
            batch_runner.close()
            runner.close()
            heartbeat(root,ident,"disconnected")

def main_native(args):
    if not args or args[0]!=ORIGIN:return 2
    try:
        import msvcrt
        msvcrt.setmode(sys.stdin.fileno(),os.O_BINARY);msvcrt.setmode(sys.stdout.fileno(),os.O_BINARY)
        return serve_native(default_root(),sys.stdin.buffer,sys.stdout.buffer)
    except (OSError,ValueError,RuntimeError,InstallError):
        # No page content, credentials or command data on stdout/stderr.
        return 2

def call(root,config,action,*,_background=False,**args):
    request=None
    try:
        if config is None:raise ValueError("Local config required")
        permitted(root,config)
        ident=connection(root)
        if action not in ACTIONS:raise ValueError("Unsupported Chrome action")
        if _background and action!="download_check":raise ValueError("Background operation must be a download status check")
        if action=="capture":
            from agents.windows.chrome_view_image import validate_args
            if set(args)!={"tab_id","expected_origin","max_width"}:raise ValueError("Invalid capture arguments")
            validate_args(**args)
        if len(json.dumps(args,ensure_ascii=True).encode())>16000:raise ValueError("Chrome request too large")
        def reserve():
            nonlocal request
            permitted(root,config)
            if connection(root)!=ident:raise ValueError("Chrome connection changed")
            for pending in transfers.pending_uploads(root):
                rec=get_json(pending/"request.json")
                if rec.get("connection")==ident and rec.get("expires",0)>time.time():
                    raise ValueError("Chrome upload pending; inspect chrome_transfer_status first")
            folder=private_staging(root/"requests","req-")
            request=root/"requests"/("req-"+secrets.token_hex(16))
            try:
                put(folder/"request.json",{"connection":ident,"expires":time.time()+15,"action":action,"args":args,"background":_background})
                folder.rename(request)
            finally:
                if folder.exists():shutil.rmtree(folder)
        def wait_result():
            deadline=time.monotonic()+16
            while time.monotonic()<deadline:
                permitted(root,config)
                if (request/"result.json").exists():
                    result=get_json(request/"result.json")
                    for name in ("request.json","claimed.json","result.json"):
                        (request/name).unlink()
                    request.rmdir()
                    return result
                time.sleep(.1)
            return {"ok":False,"error":"Chrome request timed out; outcome unknown, inspect page before retrying","outcome_unknown":True,"retry_safe":False}
        # A background read-only status check releases the submission lease
        # before waiting; normal commands can queue and get dispatch priority.
        with WorkerLease(root/"requests"):
            reserve()
            if not _background:return wait_result()
        return wait_result()
    except (OSError,ValueError,RuntimeError,InstallError) as exc:
        if request is not None and request.exists():return {"ok":False,"error":"Chrome request interrupted; outcome unknown, inspect page before retrying","outcome_unknown":True,"retry_safe":False}
        return {"ok":False,"error":str(exc)[:300]}

def register(server,config):
    def run(action,**args):
        try:return call(default_root(),config,action,**args)
        except (OSError,ValueError,InstallError):return {"ok":False,"error":"Chrome module not connected"}
    @server.tool()
    def chrome_status()->dict:
        """Check the owner-enabled extension in the user's existing Chrome profile."""
        return run("status")
    @server.tool()
    def chrome_tabs()->dict:
        """List eligible open HTTPS tabs in the connected ordinary Chrome profile."""
        return run("tabs")
    @server.tool()
    def chrome_open(url:str)->dict:
        """Open a public HTTPS page in ordinary Chrome, preserving the user's existing session."""
        return run("open",url=url)
    @server.tool()
    def chrome_navigate(tab_id:int,url:str)->dict:
        """Navigate an eligible tab. Authentication pages remain owner-operated."""
        return run("navigate",tab_id=tab_id,url=url)
    @server.tool()
    def chrome_snapshot(tab_id:int)->dict:
        """Read bounded visible main-frame text and element metadata, not cookies or input values."""
        return run("snapshot",tab_id=tab_id)
    @server.tool()
    def chrome_action(tab_id:int,kind:str,selector:str="",value:str="")->dict:
        """Click, fill, select or scroll on a normal page. No arbitrary JS or credential entry."""
        return run("action",tab_id=tab_id,kind=kind,selector=selector,value=value)
    from agents.windows.chrome_view_image import DESCRIPTION
    @server.tool(structured_output=False,description=DESCRIPTION)
    def chrome_view(tab_id:int,expected_origin:str,max_width:int=1280):
        from mcp.server.fastmcp import Image
        from agents.windows.chrome_view_image import validate_args,validate_capture
        try:
            validate_args(tab_id,expected_origin,max_width)
            result=run("capture",tab_id=tab_id,expected_origin=expected_origin,max_width=max_width)
            if result.get("ok") is not True:return result
            raw,fmt=validate_capture(result,tab_id,max_width)
            return Image(data=raw,format=fmt)
        except (ValueError,TypeError,KeyError):
            return {"ok":False,"error":"Chrome screenshot refused or invalid"}
    @server.tool()
    def chrome_activate(tab_id:int)->dict:return run("activate",tab_id=tab_id)
    @server.tool()
    def chrome_close(tab_id:int)->dict:return run("close",tab_id=tab_id)
    @server.tool()
    def chrome_upload(tab_id:int,selector:str,path:str,expected_origin:str)->dict:
        """Select an explicitly requested local file, directory, or JSON array of absolute file paths. A batch returns preparing_batch; poll chrome_transfer_status until batch_ready, then call chrome_upload using next_path (batch:ID) and a fresh matching file-input ref on the same tab/origin. Native picker arms without clicking; use authorized desktop UI for exact chooser selection. Selection may disclose bytes and is not remote upload completion. Never replay an uncertain selection."""
        return transfers.upload(default_root(),config,tab_id,selector,path,expected_origin)
    @server.tool()
    def chrome_download(tab_id:int,selector:str,destination:str,expected_origin:str)->dict:
        """Download one direct HTTPS link or a labelled Export/Download ref from fresh chrome_snapshot into a new authorized file. Plain ref or click:ref launches a synthetic click. For sites requiring trusted GUI input, arm:ref prepares a single export receipt WITHOUT clicking; then perform one owner-authorized GUI click on the same visible final control. Poll chrome_transfer_status; never repeat an uncertain export."""
        return transfers.download(default_root(),config,tab_id,selector,destination,expected_origin)
    @server.tool()
    def chrome_transfer_status(transfer_id:str)->dict:
        """Check an owned transfer receipt. Completed browser downloads queue a resumable local delivery; poll saving/saved for checkpoint progress and final SHA-256. Existing files are never overwritten and uncertain browser operations are not replayed."""
        return transfers.status(default_root(),config,transfer_id)
