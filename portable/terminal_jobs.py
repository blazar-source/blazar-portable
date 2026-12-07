"""Private append-only receipts and independently launched Windows job workers.

A stable ID reserves execution once. Unknown outcomes never trigger replay.
The only process that cancels a command is its owning worker. No PID-only kill.
No external service or arbitrary model-supplied shell is introduced.
"""
from __future__ import annotations
import ctypes
from ctypes import wintypes
import hashlib
import logging
import shutil
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
from installers.safe_files import (absolute_path, no_links, private_new_file,
    private_staging, read_regular, InstallError, exclusive_lock, atomic_json)
from .settings import read
from .files_terminal import policy, execute_grant

ID_RE=re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\Z")
DEFAULT_RETENTION={"hot_limit":500,"target_percent":60,"warning_percent":80,"interval_seconds":30,"archive_limit_bytes":1_000_000_000}
LOG=logging.getLogger(__name__)

def encoded(value):
    return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":")).encode()

def digest(value):
    return hashlib.sha256(encoded(value)).hexdigest()

def get_json(path,limit=1_500_000):
    return json.loads(read_regular(path,limit=limit,private=True).decode("utf-8"))

def put(path,value):
    # Publish closed, fully written private receipt; Windows rename does not
    # replace an existing file. Readers never see an incomplete JSON file.
    temporary=path.with_name(".receipt-"+secrets.token_hex(16))
    private_new_file(temporary,encoded(value))
    try:
        temporary.rename(path)
    except FileExistsError:
        raise InstallError("FILE_EXISTS","Job receipt already exists") from None
    finally:
        if temporary.exists():temporary.unlink()

def identity(pid=None):
    from agents.windows.windows_job_keeper import Native
    native=Native()
    if pid is None:return native.own_identity()
    api=native.api
    api.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]
    api.OpenProcess.restype=wintypes.HANDLE
    api.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]
    api.WaitForSingleObject.restype=wintypes.DWORD
    handle=api.OpenProcess(0x1000|0x00100000,False,pid)
    if not handle:return None
    try:
        if api.WaitForSingleObject(handle,0)!=258:return None
        try:return native.process(handle)
        except OSError:return None
    finally:api.CloseHandle(handle)

class Journal:
    def __init__(self,config):
        if os.name!="nt":raise ValueError("Windows terminal jobs only")
        self.config=absolute_path(config.absolute())
        self.root=self.config.with_name(self.config.name+".terminal-jobs")
    def ensure(self):
        no_links(self.root)
        if not self.root.exists():
            stage=private_staging(self.root.parent,".terminal-jobs-new-")
            try:
                put(stage/"owner.json",{"version":1,"config":str(self.config)})
                try:stage.rename(self.root)
                except OSError:
                    if not self.root.is_dir():raise
            finally:
                if stage.exists():
                    (stage/"owner.json").unlink()
                    stage.rmdir()
        if get_json(self.root/"owner.json")!={"version":1,"config":str(self.config)}:
            raise ValueError("Foreign job journal")
    def archive_root(self):
        archive=self.root/"archive"
        no_links(archive)
        if not archive.exists():
            stage=private_staging(self.root,".archive-new-")
            try:
                try:stage.rename(archive)
                except OSError:
                    if not archive.is_dir():raise
            finally:
                if stage.exists():stage.rmdir()
        if not archive.is_dir():raise ValueError("Invalid job archive")
        return archive
    def retention(self):
        try:cfg=get_json(self.root/"retention.json")
        except (OSError,InstallError):
            if (self.root/"retention.json").exists():raise
            return dict(DEFAULT_RETENTION)
        if set(cfg)-set(DEFAULT_RETENTION):raise ValueError("Unknown retention settings")
        cfg={**DEFAULT_RETENTION,**cfg}
        bounds={"hot_limit":(10,100000),"target_percent":(10,79),"warning_percent":(20,95),"interval_seconds":(1,3600),"archive_limit_bytes":(1_000_000,10**15)}
        if any(type(cfg[k]) is not int or not lo<=cfg[k]<=hi for k,(lo,hi) in bounds.items()) or cfg["target_percent"]>=cfg["warning_percent"]:
            raise ValueError("Invalid retention settings")
        return cfg
    def hot_folders(self):
        return [x for x in self.root.iterdir() if re.fullmatch(r"job-[0-9a-f]{64}",x.name)]
    def archived_folders(self):
        archive=self.root/"archive";no_links(archive)
        if not archive.exists():return []
        return [x for x in archive.iterdir() if re.fullmatch(r"job-[0-9a-f]{64}",x.name)]
    def directory(self,job_id):
        if not isinstance(job_id,str) or not ID_RE.fullmatch(job_id):
            raise ValueError("Invalid job ID")
        name="job-"+hashlib.sha256(job_id.encode()).hexdigest()
        hot=self.root/name;cold=self.root/"archive"/name
        no_links(cold);no_links(hot)
        hot_seen=hot.exists();cold_seen=cold.exists()
        if hot_seen and cold_seen and hot.exists():raise ValueError("Duplicate job identity; no retry")
        return cold if cold_seen else hot
    def authorized(self):
        settings=read(self.config)
        if "files-terminal" not in settings["enabled_modules"]:
            raise ValueError("Terminal module disabled")
        return settings["permissions"]
    def request(self,job_id):
        self.ensure()
        folder=self.directory(job_id)
        try:request=get_json(folder/"request.json")
        except (OSError,InstallError):
            current=self.directory(job_id)
            if current==folder:raise
            folder=current;request=get_json(folder/"request.json")
        if request.get("job_id")!=job_id or request.get("version")!=1:
            raise ValueError("Invalid job receipt")
        return folder,request
    def start(self,job_id,command_id,timeout_s):
        return self.reserve(job_id,command_id,timeout_s)
    def validate_submission(self,command_id,extra,permissions):
        grant=next((x for x in permissions.get("terminal_commands",[]) if x["id"]==command_id),None)
        if grant is None:raise ValueError("Command has no local owner grant")
        paths=policy(self.config,permissions["allowed_roots"])
        paths.check(grant["cwd"])
    def execute_request(self,request,cancelled):
        permissions=self.authorized()
        grant=next((x for x in permissions.get("terminal_commands",[]) if x["id"]==request["command_id"]),None)
        if grant is None:raise ValueError("Grant revoked")
        return execute_grant(grant,policy(self.config,permissions["allowed_roots"]),request["timeout_s"],cancel=cancelled,long_job=True)
    def reserve(self,job_id,command_id,timeout_s,extra=None):
        permissions=self.authorized()
        if type(timeout_s) is not int or not 1<=timeout_s<=3600:
            raise ValueError("Job timeout must be 1..3600 seconds")
        if not isinstance(command_id,str):
            raise ValueError("Command ID required")
        self.ensure()
        with exclusive_lock(self.root/"submission.lock"):
            folder=self.directory(job_id)
            if not folder.exists():folder=self.directory(job_id)
            if folder.exists():
                _,prior=self.request(job_id)
                if (prior["command_id"],prior["timeout_s"],prior.get("spec"))!=(command_id,timeout_s,extra):
                    raise ValueError("Job ID already reserved for another request")
                return {**self.status(job_id),"idempotent":True}
            runner_record=self.live_runner()
            if not runner_record:raise ValueError("Start the local terminal-job-runner first")
            self.validate_submission(command_id,extra,permissions)
            stage=private_staging(self.root,".submit-")
            # Store only permission digest, never argv or actual environment.
            record={"version":1,"job_id":job_id,"command_id":command_id,
                    "timeout_s":timeout_s,"permission_sha256":digest(permissions),
                    "submitted_at":time.time(),"runner":runner_record}
            if extra is not None:record["spec"]=extra
            try:
                put(stage/"request.json",record)
                stage.rename(folder)
            finally:
                if stage.exists():
                    (stage/"request.json").unlink()
                    stage.rmdir()
            return {"ok":True,"job_id":job_id,"state":"queued","idempotent":False}
    def live_runner(self):
        try:
            record=get_json(self.root/"runner.json")
            return record if identity(record["pid"])==record else None
        except (OSError,ValueError,InstallError,KeyError):
            return None
    def runner_alive(self):
        return self.live_runner() is not None
    def status(self,job_id):
        self.authorized()
        for _ in range(2):
            before=self.directory(job_id)
            try:result=self._status(job_id)
            except (OSError,InstallError):
                if before==self.directory(job_id):raise
                continue
            if before==self.directory(job_id):return result
        return self._status(job_id)
    def _status(self,job_id):
        self.authorized()
        folder,request=self.request(job_id)
        common={"ok":True,"job_id":job_id,"command_id":request["command_id"]}
        folder=self.directory(job_id)
        if (folder/"result.json").exists():
            try:result=get_json(folder/"result.json")
            except (OSError,InstallError):
                current=self.directory(job_id)
                if current==folder:raise
                result=get_json(current/"result.json")
            return {**common,"state":result["state"],"result_verified":True,
                    "exit_code":result.get("exit_code"),"command_ok":result.get("ok",False)}
        if (folder/"claimed.json").exists():
            claim=get_json(folder/"claimed.json")
            if identity(claim["pid"])==claim:
                return {**common,"state":"cancel_requested" if (folder/"cancel.json").exists() else "running",
                        "worker_alive":True,"result_verified":False}
        if not (folder/"dispatched.json").exists() and request.get("runner")==self.live_runner() and self.runner_alive():
            return {**common,"state":"queued","result_verified":False}
        # Reservation alone is not proof the process was started or executed.
        return {**common,"state":"outcome_unknown","result_verified":False,"retry_safe":False}
    def logs(self,job_id):
        self.authorized()
        for _ in range(2):
            before=self.directory(job_id)
            try:result=self._logs(job_id)
            except (OSError,InstallError):
                if before==self.directory(job_id):raise
                continue
            if before==self.directory(job_id):return result
        return self._logs(job_id)
    def _logs(self,job_id):
        self.authorized()
        folder,request=self.request(job_id)
        if digest(self.authorized())!=request["permission_sha256"]:
            raise ValueError("Original command permissions changed; historical logs require local review")
        status=self.status(job_id)
        folder=self.directory(job_id)
        if (folder/"result.json").exists():
            result=get_json(folder/"result.json")
            return {**status,"stdout":result.get("stdout",""),"stderr":result.get("stderr","")}
        return {**status,"stdout":"","stderr":"","logs_final":False}
    def cancel(self,job_id):
        self.authorized()
        folder,_=self.request(job_id)
        if (folder/"result.json").exists():return self.status(job_id)
        try:put(folder/"cancel.json",{"requested_at":time.time()})
        except InstallError as exc:
            if exc.code!="FILE_EXISTS":raise
        return {"ok":True,"job_id":job_id,"state":"cancel_requested","result_verified":False}
    def list(self,limit=50):
        self.authorized();self.ensure()
        if type(limit) is not int or not 1<=limit<=100:raise ValueError("Limit 1..100")
        entries=[]
        for folder in self.root.iterdir():
            if not re.fullmatch(r"job-[0-9a-f]{64}",folder.name):continue
            try:request=get_json(folder/"request.json")
            except (OSError,InstallError):
                if not folder.exists():continue
                raise
            if self.directory(request["job_id"]).name!=folder.name:raise ValueError("Mismatched job receipt")
            entries.append((request["submitted_at"],request["job_id"]))
        entries.sort(reverse=True)
        diagnostic=self.diagnostics()
        return {"ok":True,"jobs":[self.status(jid) for _,jid in entries[:limit]],"total":diagnostic["total"],
                "retention":diagnostic}
    def diagnostics(self):
        try:cfg=self.retention()
        except (OSError,ValueError,InstallError):cfg=DEFAULT_RETENTION
        hot=len(self.hot_folders());archived=len(self.archived_folders())
        usage=shutil.disk_usage(self.root)
        try:receipt=get_json(self.root/"retention-status.json")
        except (OSError,ValueError,InstallError):receipt={}
        return {"hot":hot,"archived":archived,"total":hot+archived,"hot_limit":cfg["hot_limit"],
            "warning":hot*100>=cfg["hot_limit"]*cfg["warning_percent"],"warning_percent":cfg["warning_percent"],
            "archive_limit_bytes":cfg["archive_limit_bytes"],"disk_free_bytes":usage.free,**receipt,"archive_delete":False}
    def rotate(self):
        cfg=self.retention();folders=self.hot_folders()
        if len(folders)<cfg["hot_limit"]*cfg["warning_percent"]//100:return 0
        archive=self.archive_root()
        candidates=[]
        for folder in folders:
            try:
                req=get_json(folder/"request.json");res=get_json(folder/"result.json")
                if res.get("state") not in {"finished","failed","cancelled","timed_out","spawn_failed","not_submitted"}:continue
                if (folder/"claimed.json").exists():
                    claim=get_json(folder/"claimed.json")
                    if identity(claim["pid"])==claim:continue
                candidates.append((req["submitted_at"],req["job_id"],folder))
            except (OSError,ValueError,KeyError,InstallError):continue
        moved=0
        for _,jid,folder in sorted(candidates):
            if len(folders)-moved<=cfg["hot_limit"]*cfg["target_percent"]//100:break
            try:
                # Only the owner-runner rotates. Windows rename is atomic and
                # non-replacing. Lookups check hot then archive, so no lost ID.
                if self.directory(jid)!=folder:continue
                if (folder/"claimed.json").exists():
                    claim=get_json(folder/"claimed.json")
                    if identity(claim["pid"])==claim:continue
                get_json(folder/"result.json")
                target=archive/folder.name
                if target.exists():continue
                folder.rename(target)
                moved+=1
            except (OSError,ValueError,InstallError):continue
        LOG.warning("Job retention threshold reached: %s hot, %s archived in sweep",len(folders),moved)
        return moved
    def maintenance(self):
        try:
            moved=self.rotate()
            cfg=self.retention()
            total=sum(f.stat().st_size for folder in self.archived_folders() for f in folder.iterdir() if f.is_file() and not f.is_symlink())
            value={"archive_bytes":total,"archive_warning":total*100>=cfg["archive_limit_bytes"]*cfg["warning_percent"],"rotation_error":None,"last_sweep_moved":moved}
        except (OSError,ValueError,InstallError) as exc:
            value={"rotation_error":type(exc).__name__}
        target=self.root/"retention-status.json"
        try:
            if target.exists():
                original=read_regular(target,private=True)
                atomic_json(target,value,hashlib.sha256(original).hexdigest())
            else:put(target,value)
        except (OSError,ValueError,InstallError):pass


def worker(config,job_id,journal_type=Journal):
    journal=journal_type(config)
    folder,request=journal.request(job_id)
    if (folder/"result.json").exists() or not (folder/"dispatched.json").exists():return 2
    # Exclusive one-shot claim. Even a crash between reservation and execution
    # can never permit the same ID to run again automatically.
    try:put(folder/"claimed.json",identity())
    except InstallError:return 2
    def cancelled():
        if (folder/"cancel.json").exists():return True
        if request.get("runner")!=journal.live_runner():return True
        try:return digest(journal.authorized())!=request["permission_sha256"]
        except (ValueError,OSError,InstallError):return True
    try:
        if cancelled():result={"ok":False,"cancelled":True,"not_submitted":True}
        else:
            result=journal.execute_request(request,cancelled)
        state=("cancelled" if result.get("cancelled") else "timed_out" if result.get("timed_out")
               else "finished" if result.get("ok") else "failed")
        put(folder/"result.json",{**result,"state":state})
        return 0
    except (OSError,ValueError,RuntimeError,InstallError,subprocess.SubprocessError):
        # Exception after process launch may hide effects. Preserve the claim.
        # Never write a falsely verified terminal result or restart the command.
        return 2

def runner(config,journal_type=Journal,worker_verb="terminal-job-worker"):
    """Explicit owner-started local service loop, separate from MCP process tree."""
    from .browser_maintenance import WorkerLease
    journal=journal_type(config)
    journal.authorized()
    journal.ensure()
    with WorkerLease(journal.root):
        path=journal.root/"runner.json"
        record=identity()
        if path.exists():
            raw=read_regular(path,private=True)
            atomic_json(path,record,hashlib.sha256(raw).hexdigest())
        else:put(path,record)
        print("Local job runner ready. Ctrl+C stops accepting jobs.",flush=True)
        next_sweep=0.0
        while True:
            try:journal.authorized()
            except (OSError,ValueError,InstallError):return 0
            if time.monotonic()>=next_sweep:
                journal.maintenance()
                try:interval=journal.retention()["interval_seconds"]
                except (OSError,ValueError,InstallError):interval=30
                next_sweep=time.monotonic()+interval
            for folder in sorted(journal.root.iterdir()):
                if not re.fullmatch(r"job-[0-9a-f]{64}",folder.name):continue
                if (folder/"result.json").exists() or (folder/"dispatched.json").exists():continue
                req=get_json(folder/"request.json")
                jid=req["job_id"]
                if journal.directory(jid)!=folder:raise ValueError("Invalid job receipt")
                if req.get("runner")!=record:
                    # Old runner reservations never auto-dispatch under a new runner.
                    put(folder/"result.json",{"ok":False,"state":"not_submitted","not_submitted":True})
                    continue
                # Dispatch claim is immutable, even if runner dies before Popen.
                try:put(folder/"dispatched.json",{"at":time.time()})
                except InstallError as exc:
                    if exc.code=="FILE_EXISTS":continue
                    raise
                argv=[sys.executable]
                if not getattr(sys,"frozen",False):argv+=["-m","portable"]
                argv+=["--config",str(journal.config),worker_verb,jid]
                env={k:v for k,v in os.environ.items() if k.casefold() in {
                    "systemroot","windir","systemdrive","temp","tmp","userprofile","home","localappdata","appdata","programfiles","programfiles(x86)","path","pathext"}}
                try:
                    child=subprocess.Popen(argv,cwd=str(Path(__file__).resolve().parents[1] if not getattr(sys,"frozen",False) else Path(sys.executable).parent),
                        env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                        creationflags=subprocess.CREATE_NO_WINDOW)
                except OSError:
                    put(folder/"result.json",{"state":"spawn_failed","ok":False,"not_submitted":True})
                    continue
                # Serial queue; worker owns cancellation and command timeout.
                child.wait()
            time.sleep(.15)
