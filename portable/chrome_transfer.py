"""Owner-selected file transfers for ordinary Chrome.

Only metadata and bounded chunks travel through the local native port.
The MCP response is a receipt, never file bytes. A selected input may
immediately transmit to its site; selection is not upload completion.
"""
from __future__ import annotations

import base64
import mimetypes
import os
from pathlib import Path
import re
import secrets
import shutil
import time
from contextlib import contextmanager
from urllib.parse import urlsplit

from agents.windows.workspace_paths import WorkspacePaths
from installers.safe_files import InstallError, no_links, private_staging
from .chrome_file_access import mode, transfer_paths
from .settings import read
from .terminal_jobs import get_json, put
from .browser_maintenance import WorkerLease

MAX_UPLOAD = 128 * 1024 * 1024
MAX_DOWNLOAD = 2 * 1024 * 1024 * 1024
CHUNK = 128 * 1024
UPLOAD_TTL = 180
ID = re.compile(r"[0-9a-f]{32}\Z")
EXTENSIONS = frozenset(".png .jpg .jpeg .webp .gif .bmp .tiff .avif .mp4 .mov .webm .mkv .wav .mp3 .ogg .flac .aac .m4a .pdf .txt .glb .gltf .obj .fbx .stl .zip".split())
DOWNLOAD_ACTIONS = frozenset(("download_start", "download_check"))

def workspace(config, path):
    return transfer_paths(config, read(config)["permissions"], path)

def origin(value):
    if not isinstance(value, str) or len(value)>300:
        raise ValueError("Expected explicit HTTPS origin")
    u=urlsplit(value)
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.port or u.path or u.query or u.fragment or "." not in u.hostname:
        raise ValueError("Expected HTTPS origin without path or credentials")
    if value!="https://"+u.hostname:
        raise ValueError("Use the exact canonical HTTPS origin")
    return value

def page_args(tab_id, selector, expected_origin):
    if type(tab_id) is not int or tab_id<0 or not isinstance(selector,str) or not 1<=len(selector)<=200 or any(ord(c)<32 for c in selector):
        raise ValueError("Expected one tab and exact CSS selector")
    return {"tab_id":tab_id,"selector":selector,"expected_origin":origin(expected_origin)}

def file_suffix(path):
    suffix=path.suffix.lower()
    if suffix not in EXTENSIONS:
        raise ValueError("File type is not supported for this media transfer")
    return suffix

def transfer_root(root):
    target=root/"transfers"
    no_links(target)
    if not target.exists():
        stage=private_staging(root,".transfers-")
        try:
            try:stage.rename(target)
            except OSError:
                if not target.is_dir():raise
        finally:
            if stage.exists():stage.rmdir()
    no_links(target)
    if not target.is_dir():raise ValueError("Invalid transfer journal")
    return target

def folder_for(root, ident):
    if not isinstance(ident,str) or not ID.fullmatch(ident):raise ValueError("Invalid transfer ID")
    folder=transfer_root(root)/("req-"+ident)
    no_links(folder)
    if not folder.is_dir():raise ValueError("Unknown transfer ID")
    return folder

def new_folder(root, ident, record, filename):
    parent=transfer_root(root)
    stage=private_staging(parent,".transfer-")
    dest=parent/("req-"+ident)
    try:
        put(stage/filename,record)
        stage.rename(dest)
    finally:
        if stage.exists():shutil.rmtree(stage)
    return dest

def file_identity(info):
    return [info.st_dev,info.st_ino,info.st_size,info.st_mtime]

@contextmanager
def open_source(config, path, *, native=False):
    permissions=read(config)["permissions"]
    paths=transfer_paths(config, permissions, path)
    path,root=paths._candidate(path)
    if mode(permissions)=="workspaces":
        file_suffix(path)
    if path==root.path:raise ValueError("Expected file, not workspace")
    with paths._directory(path.parent,root) as parent:
        with paths._file(parent,path.name,read=True,directory=False) as (stream,info):
            if not native and not 0<info.st_size<=MAX_UPLOAD:raise ValueError("Chunked upload requires a nonempty file up to 128 MiB; use native picker")
            yield path,stream,info

def upload(root,config,tab_id,selector,path,expected_origin):
    from .chrome_native import permitted, connection
    try:
        permitted(root,config)
        use_picker=isinstance(selector,str) and selector.startswith("picker:")
        args=page_args(tab_id,selector[7:] if use_picker else selector,expected_origin)
        from . import chrome_batch_picker as batch
        prepared=batch.BATCH_REF.fullmatch(path) if isinstance(path,str) else None
        if prepared:
            return batch.arm(root,config,args,prepared.group(1))
        spec=batch.selection(config,path,permissions=read(config)["permissions"])
        if spec is not None:
            return batch.queue(root,config,args,spec)
        with open_source(config,path,native=True) as (source,stream,info):
            if use_picker or not 0<info.st_size<=MAX_UPLOAD:
                from .chrome_picker import arm
                return arm(root,config,args,source,info,os.fstat(stream.fileno()).st_mtime_ns//1_000_000)
            args.update(path=str(source),identity=file_identity(info))
        ident=secrets.token_hex(16)
        with WorkerLease(root/"requests"):
            permitted(root,config)
            conn=connection(root)
            # One pending upload per connected browser. This is a busy guard,
            # not a lifetime limit on the durable transfer journal.
            for folder in pending_uploads(root):
                req=get_json(folder/"request.json")
                if req.get("connection")==conn and req.get("expires",0)>time.time() and not (folder/"result.json").exists():
                    raise ValueError("Another upload is pending; inspect its receipt")
            new_folder(root,ident,{"connection":conn,"expires":time.time()+UPLOAD_TTL,"action":"upload","args":args},"request.json")
        return {"ok":True,"transfer_id":ident,"state":"queued","size":info.st_size,"selection_only":True}
    except (OSError,ValueError,RuntimeError,InstallError) as exc:
        return {"ok":False,"error":str(exc)[:300],"execution_state":"not_submitted"}

def pending_uploads(root):
    parent=root/"transfers"
    if not parent.exists():return []
    no_links(parent)
    # Terminal receipts are not claimed again, even after reconnect.
    result=[]
    for f in parent.iterdir():
        if not re.fullmatch(r"req-[0-9a-f]{32}",f.name):continue
        no_links(f)
        if f.is_dir() and (f/"request.json").exists() and not (f/"result.json").exists():result.append(f)
    return result

@contextmanager
def prepare_upload(config, args):
    page=page_args(args["tab_id"],args["selector"],args["expected_origin"])
    with open_source(config,args["path"]) as (path,stream,info):
        if file_identity(info)!=args["identity"]:raise ValueError("Selected file changed after submission")
        meta={**page,"name":path.name,"size":info.st_size,"mime":mimetypes.guess_type(path.name)[0] or "application/octet-stream"}
        yield meta,stream

def chunk_frame(stream, ident, seq, remaining):
    size=min(CHUNK,remaining)
    block=stream.read(size)
    if len(block)!=size:raise ValueError("Upload source changed during read")
    return {"type":"upload_chunk","id":ident,"seq":seq,"data":base64.b64encode(block).decode("ascii"),"eof":size==remaining},remaining-size

def destination_path(config,destination):
    paths=workspace(config,destination)
    path,root=paths._candidate(destination)
    suffix=file_suffix(path)
    if path==root.path:raise ValueError("Expected destination filename")
    with paths._directory(path.parent,root) as parent:
        try:
            with paths._file(parent,path.name,directory=False):pass
        except FileNotFoundError:pass
        else:raise ValueError("Destination exists; never overwrite")
    return path,suffix

def start_failure(result):
    # Once a durable receipt exists, an unclassified failure is NOT proof
    # that the click did not happen. Older native/extension versions returned
    # only a generic error. Keep it recoverable rather than implying retry.
    result=dict(result)
    if result.get("execution_state")=="not_submitted" and result.get("outcome_unknown") is not True:
        result.update(state="not_submitted",retry_safe=True)
    else:
        result.update(state="outcome_unknown",retry_safe=False,outcome_unknown=True)
    return result

def download(root,config,tab_id,selector,destination,expected_origin):
    from .chrome_native import permitted, call
    folder=None
    try:
        permitted(root,config)
        args=page_args(tab_id,selector,expected_origin)
        path,suffix=destination_path(config,destination)
        ident=secrets.token_hex(16)
        name="payload"+suffix
        folder=new_folder(root,ident,{"kind":"download","destination":str(path),"name":name},"download.json")
        result=call(root,config,"download_start",**args,transfer_id=ident,name=name)
        if not result.get("ok"):
            result=start_failure(result)
            put(folder/"started.json",result)
            put(folder/"result.json",result)
            return {**result,"transfer_id":ident}
        put(folder/"started.json",result)
        return {"ok":True,"transfer_id":ident,"state":"awaiting_download" if result.get("download_id")==-1 else "downloading"}
    except (OSError,ValueError,RuntimeError,InstallError) as exc:
        if folder is not None:return {"ok":False,"transfer_id":ident,"state":"outcome_unknown","retry_safe":False}
        return {"ok":False,"error":str(exc)[:300],"execution_state":"not_submitted"}

def save_download(config, source, destination, ident, name, expected_size):
    # Only the exact random directory and generated filename belonging to
    # our extension-created download may be used. No arbitrary source path.
    source=Path(source)
    if not source.is_absolute() or source.name!=name or source.parent.name!=ident or source.parent.parent.name!="BLAZAR-Transfers":
        raise ValueError("Download path does not match owned receipt")
    if type(expected_size) is not int or not 0<=expected_size<=MAX_DOWNLOAD:
        raise ValueError("Download limit: 2 GiB")
    src=WorkspacePaths([source.parent])
    dest=workspace(config,destination)
    dp,_=dest._candidate(destination)
    file_suffix(dp)
    from .stream_transfer import copy_verified
    result=copy_verified(src,source,dest,dp,expected_size=expected_size)
    # Keep the existing browser receipt schema and current synchronous
    # delivery limit. The reusable byte engine has no size ceiling.
    return {"ok":True,"state":"saved","path":result["path"],
            "bytes":result["bytes"],"sha256":result["sha256"]}


def status(root,config,transfer_id,*,_background=False):
    from .chrome_native import permitted, connection, call
    try:
        permitted(root,config)
        folder=folder_for(root,transfer_id)
        if (folder/"result.json").exists():
            return {"transfer_id":transfer_id,**get_json(folder/"result.json")}
        if (folder/"delivery.json").exists():
            from .chrome_download_delivery import delivery_status
            return delivery_status(config,folder,transfer_id)
        if (folder/"request.json").exists():
            req=get_json(folder/"request.json")
            try:live=connection(root)==req["connection"]
            except (OSError,ValueError,InstallError):live=False
            claimed=(folder/"claimed.json").exists()
            if not live or req["expires"]<=time.time():
                return {"ok":False,"transfer_id":transfer_id,"state":"outcome_unknown" if claimed else "expired","retry_safe":not claimed}
            return {"ok":True,"transfer_id":transfer_id,"state":"transferring" if claimed else "queued"}
        try:
            lease=WorkerLease(folder)
        except ValueError as exc:
            if str(exc).startswith("Browser is in use") and (folder/"download.json").is_file():
                return {"ok":True,"transfer_id":transfer_id,"state":"checking_download"}
            raise
        with lease:
            if (folder/"result.json").exists():return {"transfer_id":transfer_id,**get_json(folder/"result.json")}
            if (folder/"delivery.json").exists():
                from .chrome_download_delivery import delivery_status
                return delivery_status(config,folder,transfer_id)
            if (folder/"batch-picker.json").exists():
                from .chrome_batch_picker import status as batch_status
                return batch_status(root,config,folder,transfer_id)
            if (folder/"picker.json").exists():
                from .chrome_picker import status as picker_status
                return picker_status(root,config,transfer_id,folder)
            rec=get_json(folder/"download.json")
            if not (folder/"started.json").exists():return {"ok":False,"state":"outcome_unknown","retry_safe":False,"transfer_id":transfer_id}
            started=get_json(folder/"started.json")
            if not started.get("ok"):
                result=start_failure(started)
                put(folder/"result.json",result)
                return {"transfer_id":transfer_id,**result}
            r=call(root,config,"download_check",**({"_background":True} if _background else {}),transfer_id=transfer_id,name=rec["name"],download_id=started["download_id"])
            if not r.get("ok"):
                # Browser reported a terminal, non-replayable outcome. Preserve
                # it instead of leaving an unresolved journal forever. Transport
                # failures without explicit terminal evidence remain unresolved.
                if r.get("state")=="outcome_unknown" and r.get("retry_safe") is False:
                    put(folder/"result.json",r)
                return {"transfer_id":transfer_id,**r}
            if r.get("state")=="interrupted":
                result={"ok":False,"state":"interrupted","retry_safe":False,"error":"Chrome download interrupted; inspect its browser receipt before restarting"}
                put(folder/"result.json",result)
                return {"transfer_id":transfer_id,**result}
            if r.get("state")!="complete":return {"ok":True,"transfer_id":transfer_id,"state":r.get("state","unknown")}
            if (folder/"save-claimed.json").exists():
                # Legacy synchronous claim cannot safely be replayed.
                return {"ok":False,"transfer_id":transfer_id,"state":"save_outcome_unknown","retry_safe":False}
            from .chrome_download_delivery import prepare_delivery
            try:
                return prepare_delivery(config,folder,transfer_id,rec,r)
            except (OSError,ValueError,RuntimeError,InstallError):
                failure={"ok":False,"state":"save_failed","error":"Attributed download unavailable or destination changed; original preserved","retry_safe":False}
                put(folder/"result.json",failure)
                return {"transfer_id":transfer_id,**failure}
    except (OSError,ValueError,RuntimeError,InstallError) as exc:
        return {"ok":False,"error":str(exc)[:300]}
