"""Read-only, owner-local evidence of a live Windows job's native ownership.

This is not a maintenance permit, an updater or a replacement for the
complete active-job inventory. Never changes a receipt, process, task,
credential, job object or service. Unknown/access denied is not absence.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import ctypes
from ctypes import wintypes
import hashlib
import json
from pathlib import Path
import re
import sys

JOB_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}\Z")
EXECUTION = re.compile(r"[a-f0-9]{32}\Z")
CREATED = re.compile(r"[1-9][0-9]{0,19}\Z")
PROTOCOL = "blazar-windows-job-keeper-v1"


def identity(value):
    if (not isinstance(value, dict) or type(value.get("pid")) is not int
            or not 0 < value["pid"] <= 0xffffffff
            or not isinstance(value.get("created"), str)
            or not CREATED.fullmatch(value["created"])
            or int(value["created"]) > 0xffffffffffffffff):
        raise ValueError("Invalid process creation identity")
    return {"pid": value["pid"], "created": value["created"]}


def validate(record, job_id):
    if (not isinstance(record, dict) or not JOB_ID.fullmatch(job_id)
            or record.get("job_id") != job_id
            or record.get("state") != "running"
            or record.get("journal_error") or record.get("process_exit_confirmed")
            or record.get("spawn_attempted") is not True
            or record.get("keeper_protocol") != PROTOCOL
            or record.get("exit_code") is not None):
        raise ValueError("Verified running job receipt required")
    execution = record.get("execution_id")
    if (not isinstance(execution, str) or not EXECUTION.fullmatch(execution)
            or record.get("job_object") != "Local\\BlazarJob-" + execution):
        raise ValueError("Recorded job object identity invalid")
    root, keeper = [identity(record.get(k)) for k in ("process_identity", "keeper_identity")]
    if root["pid"] != record.get("pid") or root["pid"] == keeper["pid"]:
        raise ValueError("Root and keeper identity inconsistent")
    return root, keeper, record["job_object"]


class Native:
    """Only PROCESS_QUERY_LIMITED_INFORMATION, SYNCHRONIZE and JOB_OBJECT_QUERY."""
    def __init__(self):
        if sys.platform != "win32":
            raise OSError("Windows required")
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        H,D,B,P = wintypes.HANDLE,wintypes.DWORD,wintypes.BOOL,ctypes.c_void_p
        for name, args, rest in (
            ("OpenProcess",[D,B,D],H), ("GetProcessTimes",[H,P,P,P,P],B),
            ("WaitForSingleObject",[H,D],D),
            ("OpenJobObjectW",[D,B,wintypes.LPCWSTR],H),
            ("IsProcessInJob",[H,H,P],B),
            ("QueryInformationJobObject",[H,ctypes.c_int,P,D,P],B),
            ("CloseHandle",[H],B)):
            fn=getattr(self.api,name);fn.argtypes=args;fn.restype=rest

    def close(self, handle):
        if not self.api.CloseHandle(handle):
            raise ctypes.WinError(ctypes.get_last_error())

    def open_process(self, value):
        value=identity(value)
        handle=self.api.OpenProcess(0x100000|0x1000,False,value["pid"])
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            self.check_process(handle,value)
            return handle
        except BaseException:
            self.close(handle)
            raise

    def check_process(self, handle, value):
        stamps=[wintypes.FILETIME() for _ in range(4)]
        if not self.api.GetProcessTimes(handle,*(ctypes.byref(x) for x in stamps)):
            raise ctypes.WinError(ctypes.get_last_error())
        stamp=str((stamps[0].dwHighDateTime<<32)|stamps[0].dwLowDateTime)
        if stamp!=value["created"] or self.api.WaitForSingleObject(handle,0)!=258:
            raise ValueError("Process identity changed or exited")

    def open_job(self, name):
        handle=self.api.OpenJobObjectW(4,False,name)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        return handle

    def member(self, process, job):
        flag=wintypes.BOOL()
        if not self.api.IsProcessInJob(process,job,ctypes.byref(flag)):
            raise ctypes.WinError(ctypes.get_last_error())
        return bool(flag.value)

    def active_count(self, job):
        class Accounting(ctypes.Structure):
            _fields_=[("times",ctypes.c_longlong*4),("faults",wintypes.DWORD),
                      ("total",wintypes.DWORD),("active",wintypes.DWORD),
                      ("terminated",wintypes.DWORD)]
        value=Accounting()
        if not self.api.QueryInformationJobObject(job,1,ctypes.byref(value),ctypes.sizeof(value),None):
            raise ctypes.WinError(ctypes.get_last_error())
        return int(value.active)


def inspect(record, job_id, native, *, separate=(), members=()):
    root,keeper,name=validate(record,job_id)
    separate=[identity(v) for v in separate]
    members=[identity(v) for v in members]
    pids=[v["pid"] for v in [root,keeper,*separate,*members]]
    if len(set(pids))!=len(pids):
        raise ValueError("Ambiguous process identities")
    with ExitStack() as stack:
        def process(value):
            h=native.open_process(value)
            stack.callback(native.close,h)
            return h
        j=native.open_job(name);stack.callback(native.close,j)
        rh,kh=process(root),process(keeper)
        excluded=[(v,process(v)) for v in separate]
        included=[(v,process(v)) for v in members]
        if not native.member(rh,j) or native.member(kh,j):
            raise ValueError("Root membership or keeper separation failed")
        if any(native.member(h,j) for _,h in excluded):
            raise ValueError("A separate process is part of the workload")
        if any(not native.member(h,j) for _,h in included):
            raise ValueError("Expected workload member is outside the job")
        count=native.active_count(j)
        if count<1+len(included):
            raise ValueError("Job active accounting inconsistent")
        for v,h in [(root,rh),(keeper,kh),*excluded,*included]:
            native.check_process(h,v)
        return {"job_id":job_id,"execution_id":record["execution_id"],
                "root":root,"keeper":keeper,"active_processes":count,
                "root_in_job":True,"keeper_outside_job":True,
                "separate_processes":separate,"confirmed_members":members,
                "read_only":True,"maintenance_authorized":False}


def parse_identity(text):
    parts=text.split(":")
    if len(parts)!=2 or not parts[0].isdigit():
        raise argparse.ArgumentTypeError("Use exact PID:creation-filetime")
    try:
        return identity({"pid":int(parts[0]),"created":parts[1]})
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent-dir",required=True,type=Path)
    parser.add_argument("--job-id",required=True)
    parser.add_argument("--separate",type=parse_identity,action="append",default=[])
    parser.add_argument("--member",type=parse_identity,action="append",default=[])
    args=parser.parse_args()
    if not args.agent_dir.is_absolute() or not JOB_ID.fullmatch(args.job_id):
        raise SystemExit("Absolute Agent directory and exact job ID required")
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"agents/windows"))
    from workspace_paths import WorkspacePaths
    policy=WorkspacePaths([args.agent_dir])
    target=args.agent_dir/"jobs"/args.job_id/"status.json"
    before=policy.read(target,max_bytes=1_000_000)["content"]
    result=inspect(json.loads(before),args.job_id,Native(),separate=args.separate,members=args.member)
    after=policy.read(target,max_bytes=1_000_000)["content"]
    if before!=after:
        raise ValueError("Receipt changed during observation")
    result["receipt_sha256"]=hashlib.sha256(before.encode("utf-8")).hexdigest()
    print(json.dumps(result,sort_keys=True),flush=True)


if __name__=="__main__":
    main()
