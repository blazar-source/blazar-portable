"""Owner maintenance: close a lost-result job from a previous Windows boot.

No process termination, no automatic retries, no success/exit-code invention.
Default is inspect; apply requires the exact reviewed receipt hash.
"""
from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys

MAX_READ = 1_000_000
MAX_WRITE = 5_000_000
PROTOCOL = "blazar-windows-job-keeper-v1"
MARGIN_TICKS = 60 * 10_000_000
JOB_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}")

def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def validate(record, job_id, boot_ticks):
    if not JOB_ID.fullmatch(job_id) or record.get("job_id") != job_id:
        raise ValueError("job identity mismatch")
    if record.get("state") != "unknown_result" or record.get("journal_error") or record.get("exit_code") is not None:
        raise ValueError("only readable unknown_result without an exit code is eligible")
    execution = record.get("execution_id")
    if (not isinstance(execution, str) or not re.fullmatch(r"[a-f0-9]{32}", execution)
            or record.get("job_object") != "Local\\BlazarJob-" + execution
            or record.get("keeper_protocol") != PROTOCOL
            or record.get("spawn_attempted") is not True):
        raise ValueError("missing exact job/keeper identity")
    identities = []
    for field in ("process_identity", "keeper_identity"):
        identity = record.get(field)
        if not isinstance(identity, dict):
            raise ValueError("missing process identity")
        pid, created = identity.get("pid"), identity.get("created")
        if type(pid) is not int or not 0 < pid <= 0xFFFFFFFF or not isinstance(created, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", created):
            raise ValueError("invalid process identity")
        if int(created) + MARGIN_TICKS >= boot_ticks:
            raise ValueError("not conclusively from a previous boot")
        identities.append(identity)
    if identities[0]["pid"] != record.get("pid") or identities[0]["pid"] == identities[1]["pid"]:
        raise ValueError("inconsistent root/keeper identity")
    return identities

class Native:
    def __init__(self):
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        H, D, B, P = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, ctypes.c_void_p
        for name, args, result in (
            ("GetSystemTimeAsFileTime", [P], None),
            ("GetTickCount64", [], ctypes.c_ulonglong),
            ("OpenProcess", [D,B,D], H),
            ("GetProcessTimes", [H,P,P,P,P], B),
            ("WaitForSingleObject", [H,D], D),
            ("OpenJobObjectW", [D,B,wintypes.LPCWSTR], H),
            ("CloseHandle", [H], B),
        ):
            fn=getattr(self.api,name);fn.argtypes=args;fn.restype=result

    def boot_ticks(self):
        stamp=wintypes.FILETIME()
        self.api.GetSystemTimeAsFileTime(ctypes.byref(stamp))
        now=(stamp.dwHighDateTime<<32)|stamp.dwLowDateTime
        return now-int(self.api.GetTickCount64())*10_000

    def gone(self, identity):
        handle=self.api.OpenProcess(0x100000|0x1000,False,identity["pid"])
        if not handle:
            if ctypes.get_last_error() in (87,1168):return True
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            t=[wintypes.FILETIME() for _ in range(4)]
            if not self.api.GetProcessTimes(handle,*(ctypes.byref(x) for x in t)):
                raise ctypes.WinError(ctypes.get_last_error())
            if str((t[0].dwHighDateTime<<32)|t[0].dwLowDateTime)!=identity["created"]:return True
            state=self.api.WaitForSingleObject(handle,0)
            if state==0:return True
            if state==258:return False
            raise ctypes.WinError(ctypes.get_last_error())
        finally:self.api.CloseHandle(handle)

    def object_absent(self, name):
        handle=self.api.OpenJobObjectW(4,False,name)
        if handle:
            self.api.CloseHandle(handle)
            return False
        if ctypes.get_last_error()==2:return True
        raise ctypes.WinError(ctypes.get_last_error())

def evidence(record, job_id, native):
    boot=native.boot_ticks()
    identities=validate(record,job_id,boot)
    if not all(native.gone(x) for x in identities):
        raise ValueError("original root or keeper is still alive")
    if not native.object_absent(record["job_object"]):
        raise ValueError("named Job Object exists; refuse closure")
    return {"method":"previous_windows_boot+root_keeper_identity+job_object_absent",
            "boot_filetime":str(boot),"root_gone":True,"keeper_gone":True,
            "job_object_absent":True}

def close_record(record, proof, sha):
    stamp=datetime.now(timezone.utc).isoformat()
    return {**record,"state":"interrupted","process_exit_confirmed":True,
            "may_be_running":False,"outcome_unknown":True,
            "maintenance_closed_at":stamp,
            "maintenance_ack":{"owner_confirmed":True,"prior_state":record["state"],
                "prior_receipt_sha256":sha,"evidence":proof},
            "note":"owner acknowledged prior-boot process-tree closure; historical result unknown; no execution or retry"}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--agent-dir",required=True,type=Path)
    ap.add_argument("--job-id",required=True)
    ap.add_argument("--apply",action="store_true")
    ap.add_argument("--expected-sha256")
    args=ap.parse_args()
    if sys.platform!="win32":raise SystemExit("Windows only")
    if not JOB_ID.fullmatch(args.job_id) or args.job_id.upper() in {"CON","PRN","AUX","NUL",*(f"COM{i}" for i in range(1,10)),*(f"LPT{i}" for i in range(1,10))}:raise SystemExit("invalid job ID")
    if not args.agent_dir.is_absolute():raise SystemExit("absolute Agent directory required")
    # Import reviewed path implementation from the source checkout, not user data.
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"agents/windows"))
    from workspace_paths import WorkspacePaths
    paths=WorkspacePaths([args.agent_dir])
    target=args.agent_dir/"jobs"/args.job_id/"status.json"
    old=paths.read(target,max_bytes=MAX_READ)["content"]
    record=json.loads(old);sha=digest(old)
    native=Native()
    proof=evidence(record,args.job_id,native)
    if not args.apply:
        print(json.dumps({"eligible":True,"job_id":args.job_id,"sha256":sha,"evidence":proof}))
        return
    if args.expected_sha256!=sha:raise SystemExit("receipt changed or explicit reviewed SHA-256 missing")
    backup=target.with_name("status.before-maintenance-"+sha+".json")
    if backup.exists():raise SystemExit("backup already exists; inspect previous attempt")
    paths.write(backup,old,max_bytes=MAX_WRITE)
    if digest(paths.read(backup,max_bytes=MAX_READ)["content"])!=sha:raise SystemExit("backup verification failed")
    # Repeat actual OS observations immediately before compare-and-patch.
    proof=evidence(record,args.job_id,native)
    new=json.dumps(close_record(record,proof,sha),ensure_ascii=False,indent=1)
    paths.patch(target,old,new,max_read_bytes=MAX_READ,max_write_bytes=MAX_WRITE)
    check=json.loads(paths.read(target,max_bytes=MAX_READ)["content"])
    if check.get("maintenance_ack",{}).get("prior_receipt_sha256")!=sha:raise SystemExit("closure verification failed")
    print(json.dumps({"closed":True,"job_id":args.job_id,"state":"interrupted","outcome_unknown":True,"backup":str(backup)}))

if __name__=="__main__":
    main()
