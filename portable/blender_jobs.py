"""Blender durable jobs on the existing owner-local journal/runner.

Only locally granted exact script bytes may execute. Scripts retain the owner's
OS privileges and are NOT sandboxed. No model-supplied Python is executed
implicitly, and no grant or runner starts through MCP.
"""
from __future__ import annotations
import hashlib
import os
from pathlib import Path
import re
import tempfile
from installers.safe_files import (InstallError, private_staging, private_new_file, no_links)
from .terminal_jobs import Journal, get_json, digest
from .settings import read, write
from .files_terminal import executable_hash

def validate_scripts(values):
    if not isinstance(values,list) or len(values)>20:
        raise ValueError("At most 20 locally approved Blender scripts")
    ids=set()
    for row in values:
        if not isinstance(row,dict) or set(row)!={"id","path","sha256"}:
            raise ValueError("Invalid script grant")
        name=row["id"];path=row["path"];sha=row["sha256"]
        if not isinstance(name,str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}",name) or name in ids:
            raise ValueError("Invalid or duplicate Blender script ID")
        if not isinstance(path,str) or len(path)>1024 or not Path(path).is_absolute() or Path(path).suffix.lower()!=".py":
            raise ValueError("Absolute .py path required")
        if not isinstance(sha,str) or not re.fullmatch(r"[0-9a-f]{64}",sha):
            raise ValueError("Invalid script hash")
        ids.add(name)

def script_bytes(paths,raw):
    path,root=paths._candidate(raw)
    if path==root.path or path.suffix.lower()!=".py":raise ValueError("Workspace Python file required")
    with paths._directory(path.parent,root) as parent:
        data=paths._read_at(parent,path.name,256_000)
    if not data or len(data)>256_000:raise ValueError("Script size outside bounds")
    data.decode("utf-8-sig",errors="strict")
    return data

def enroll_script(config,script_id,path):
    from .blender_module import preflight
    settings=read(config)
    value=settings["permissions"].get("blender")
    if "blender" not in settings["enabled_modules"]:raise ValueError("Enable Blender first")
    paths=preflight(config,value)
    data=script_bytes(paths,str(path))
    grant={"id":script_id,"path":str(path),"sha256":hashlib.sha256(data).hexdigest()}
    grants=[g for g in value.get("scripts",[]) if g["id"]!=script_id]+[grant]
    validate_scripts(grants)
    value["scripts"]=grants
    write(config,settings)
    return {"ok":True,"id":script_id,"sha256":grant["sha256"],"warning":"Approved script runs with your OS rights; not sandboxed"}

def revoke_script(config,script_id):
    settings=read(config);value=settings["permissions"].get("blender")
    if not value:raise ValueError("Blender not configured")
    value["scripts"]=[g for g in value.get("scripts",[]) if g["id"]!=script_id]
    write(config,settings)
    return {"ok":True,"id":script_id}

def grant_for(value,name):
    grant=next((x for x in value.get("scripts",[]) if x["id"]==name),None)
    if grant is None:raise ValueError("Script has no local owner grant")
    return grant

def read_approved(paths,value,name):
    grant=grant_for(value,name)
    raw=script_bytes(paths,grant["path"])
    if hashlib.sha256(raw).hexdigest()!=grant["sha256"]:
        raise ValueError("Approved script changed; renew local grant")
    return raw

class BlenderJournal(Journal):
    def __init__(self,config):
        super().__init__(config)
        self.root=self.config.with_name(self.config.name+".blender-jobs")

    def authorized(self):
        settings=read(self.config)
        if "blender" not in settings["enabled_modules"] or not settings["permissions"].get("blender"):
            raise ValueError("Blender module disabled")
        return settings["permissions"]

    def render_start(self,job_id,project_path,frames,size,device,timeout_s):
        return self.reserve(job_id,"render",timeout_s,{"project":project_path,"frames":frames,"size":size,"device":device})

    def script_start(self,job_id,script_id,timeout_s):
        return self.reserve(job_id,"script",timeout_s,{"script_id":script_id})

    def validate_submission(self,command_id,extra,permissions):
        from .blender_module import preflight
        value=permissions["blender"]
        paths=preflight(self.config,value)
        if command_id=="render":
            if not isinstance(extra,dict) or set(extra)!={"project","frames","size","device"}:raise ValueError("Invalid render spec")
            path=paths.check(extra["project"])
            if path.suffix.lower()!=".blend" or not path.is_file():raise ValueError("Existing workspace .blend required")
            frames=extra["frames"]
            if not isinstance(frames,list) or not 1<=len(frames)<=120 or any(type(x) is not int or not 1<=x<=1000 for x in frames) or len(set(frames))!=len(frames):
                raise ValueError("Choose 1..120 distinct frames in 1..1000")
            if type(extra["size"]) is not int or not 64<=extra["size"]<=1920:raise ValueError("Render size must be 64..1920")
            if extra["device"] not in {"CPU","CUDA","OPTIX","HIP","ONEAPI"}:raise ValueError("Unknown render backend")
            if extra["device"]!="CPU" and not value.get("allow_gpu",False):raise ValueError("GPU rendering not enrolled")
        elif command_id=="script":
            if not isinstance(extra,dict) or set(extra)!={"script_id"}:raise ValueError("Invalid script spec")
            read_approved(paths,value,extra["script_id"])
        else:raise ValueError("Unknown Blender job type")

    def execute_request(self,request,cancelled):
        from .blender_module import Runtime, preflight, execute
        permissions=self.authorized()
        if digest(permissions)!=request["permission_sha256"]:
            return {"ok":False,"cancelled":True,"not_submitted":True}
        value=permissions["blender"]
        extra=request["spec"];kind=request["command_id"]
        self.validate_submission(kind,extra,permissions)
        if kind=="render":
            settings=read(self.config)
            return Runtime(self.config,settings).call("frames",**extra,_long=True,
                _timeout=request["timeout_s"],_cancel=cancelled)
        paths=preflight(self.config,value)
        source=read_approved(paths,value,extra["script_id"])
        exe=Path(value["exe"]);executable_hash(exe)
        root=paths.check(value["root"])
        output=Path(tempfile.mkdtemp(prefix="blazar-script-output-",dir=root))/"result.blend"
        stage=private_staging(self.root,".script-")
        snapshot=stage/"approved.py"
        try:
            private_new_file(snapshot,source)
            # Execute a closed private snapshot of the approved bytes, not a
            # mutable workspace path. No script code or secrets in argv.
            output_log=execute(exe,["--background","--factory-startup","--disable-autoexec",
                "--python-exit-code","7","--python",str(snapshot)],{},root,request["timeout_s"],
                cancel=cancelled,script_output=output)
            no_links(output)
            if not output.is_file() or output.stat().st_size==0:
                return {"ok":False,"error":"Approved script did not produce BLAZAR_OUTPUT_BLEND"}
            return {"ok":True,"path":str(output),"bytes":output.stat().st_size,"stdout":output_log[-32000:]}
        except InterruptedError:
            return {"ok":False,"cancelled":True,"error":"Script cancellation requested; effects may remain"}
        except TimeoutError:
            return {"ok":False,"timed_out":True,"error":"Script timeout; effects may remain"}
        except (ValueError,OSError,InstallError):
            return {"ok":False,"error":"Approved script failed; inspect output and do not replay blindly"}
        finally:
            if snapshot.exists():snapshot.unlink()
            try:stage.rmdir()
            except OSError:pass

    def result(self,job_id):
        folder,request=self.request(job_id)
        if digest(self.authorized())!=request["permission_sha256"]:
            raise ValueError("Original Blender permissions changed; local review required")
        status=self.status(job_id)
        path=self.directory(job_id)/"result.json"
        if not path.exists():return status
        result=get_json(path)
        return {**status,"result":result}
