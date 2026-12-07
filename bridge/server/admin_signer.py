"""Bridge-side signing: private key never sent to AM02 or returned to MCP."""
from __future__ import annotations
import base64
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import time

PROTOCOL = "blazar-linux-admin-v1"
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
TERMINAL = {"finished", "failed", "cancelled", "timed_out", "spawn_failed", "unknown"}

def sign_request(key, action, body, actor):
    key = Path(key).absolute()
    for p in (key, *key.parents):
        s = p.lstat()
        if stat.S_ISLNK(s.st_mode): raise ValueError("admin_signing_path_symlink")
        if p != key and (not stat.S_ISDIR(s.st_mode) or s.st_uid not in {0, os.getuid()} or s.st_mode & 0o022):
            raise ValueError("admin_signing_parent_not_protected")
    s = key.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o077 or s.st_nlink != 1:
        raise ValueError("admin_signing_key_not_private")
    raw = json.dumps({"protocol": PROTOCOL, "timestamp": int(time.time()), "nonce": secrets.token_hex(16),
                      "action": action, "body": body, "actor": actor}, sort_keys=True,
                     ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    if len(raw) > 180000: raise ValueError("admin_request_too_large")
    r = subprocess.run(["/usr/bin/ssh-keygen", "-Y", "sign", "-f", str(key), "-n", PROTOCOL],
                       input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                       env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"}, timeout=5)
    if r.returncode or not r.stdout.startswith(b"-----BEGIN SSH SIGNATURE-----") or len(r.stdout) > 8192:
        raise ValueError("admin_signing_failed")
    return {"payload": base64.b64encode(raw).decode("ascii"),
            "signature": base64.b64encode(r.stdout).decode("ascii")}

def admin_operation(call, key, principal, *, command=None, cwd=None, timeout_s=120,
                    job_id=None, action="exec", wait_s=10):
    """One stable ID per command; finite wait; start/status/logs never replay."""
    if not isinstance(principal, dict) or principal.get("role") != "operator":
        return {"ok":False, "error_code":"admin_operator_required", "execution_state":"not_submitted"}
    actor = principal.get("id")
    if not isinstance(actor,str) or not 1 <= len(actor) <= 128 or any(ord(c)<32 for c in actor):
        return {"ok":False,"error_code":"admin_invalid_principal","execution_state":"not_submitted"}
    if action not in {"exec","start","status","logs","cancel","list","probe"}:
        return {"ok":False,"error_code":"invalid_admin_action","execution_state":"not_submitted"}
    if action in {"exec","start","status","logs","cancel"} and (not isinstance(job_id,str) or not ID.fullmatch(job_id)):
        return {"ok":False,"error_code":"stable_job_id_required","execution_state":"not_submitted"}
    if type(wait_s) is not int or not 0<=wait_s<=20:
        return {"ok":False,"error_code":"invalid_wait_s","execution_state":"not_submitted"}
    if action in {"exec","start"}:
        if (not isinstance(command,str) or not command.strip() or "\0" in command or len(command.encode("utf-8"))>64000
                or type(timeout_s) is not int or not 1<=timeout_s<=86400):
            return {"ok":False,"error_code":"invalid_admin_command_or_timeout","execution_state":"not_submitted"}
        body={"job_id":job_id,"command":command,"cwd":cwd or "/","timeout_s":timeout_s}
    else:
        body={"job_id":job_id} if action in {"status","logs","cancel"} else {}
        if command is not None or cwd is not None:
            return {"ok":False,"error_code":"unexpected_admin_arguments","execution_state":"not_submitted"}
    def rpc(kind, payload):
        try: envelope=sign_request(key,kind,payload,actor)
        except (OSError,ValueError,TypeError,subprocess.SubprocessError):
            return {"ok":False,"error_code":"admin_signing_not_enrolled_or_failed","error":"owner admin signing unavailable",
                    "execution_state":"not_submitted","retry_safe":False}
        try: result=call(envelope)
        except (OSError, ValueError, TypeError, subprocess.SubprocessError):
            return {"ok":False,"error_code":"admin_outcome_unknown","job_id":job_id,
                    "outcome_unknown":True,"execution_state":"unknown","retry_safe":False}
        if job_id is not None and "job_id" not in result: result={**result,"job_id":job_id}
        return result
    result=rpc("start" if action=="exec" else action,body)
    if action!="exec" or not result.get("ok"): return result
    until=time.monotonic()+wait_s
    while result.get("state") not in TERMINAL and time.monotonic()<until:
        time.sleep(.25)
        value=rpc("status",{"job_id":job_id})
        if not value.get("ok"):
            return {**value,"job_id":job_id,"outcome_unknown":True,"execution_state":"unknown","retry_safe":False}
        result=value
    if result.get("state") in TERMINAL:
        value=rpc("logs",{"job_id":job_id})
        return value if value.get("ok") else {**value,"job_id":job_id,"outcome_unknown":True,"retry_safe":False}
    return {**result,"job_id":job_id,"accepted":True,"hint":"use action=status or logs with the same job_id"}

def legacy_stdio_principal(secrets_dir):
    """Only the reviewed owner-only stdio adapter may use this explicit grant."""
    path=Path(secrets_dir)/"am02-admin-stdio-owner.json"
    for p in (path,*path.parents):
        try:s=p.lstat()
        except OSError:raise PermissionError("legacy stdio not owner enrolled") from None
        if stat.S_ISLNK(s.st_mode):raise PermissionError("unsafe owner grant")
        if p!=path and (not stat.S_ISDIR(s.st_mode) or s.st_uid not in {0,os.getuid()} or s.st_mode&0o022):
            raise PermissionError("unsafe owner grant directory")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as stream:
        s=os.fstat(stream.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_nlink!=1 or s.st_mode&0o077:
            raise PermissionError("unsafe owner grant file")
        raw=stream.read(4097)
    if len(raw)>4096:raise PermissionError("oversized owner grant")
    if json.loads(raw)!={"schema_version":1,"owner_opt_in":True,"transport":"stdio"}:
        raise PermissionError("legacy stdio not owner enrolled")
    return {"id":"owner-secure-stdio","role":"operator"}
