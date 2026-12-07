#!/usr/bin/env python3
"""Explicit one-time owner action. Installs only the optional Linux root broker."""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import struct
import subprocess
import tempfile

APP = Path("/opt/blazar-am02-admin")
POLICY = Path("/etc/blazar-am02-admin")
STATE = Path("/var/lib/blazar-am02-admin")
UNIT = Path("/etc/systemd/system/blazar-am02-admin.service")
BROKER_SHA256 = "7d6299fa9e228ca24b57b969904e4c92edff05d3c1152eb3c3b34c34750be129"
UNIT_BYTES = b"""[Unit]
Description=BLAZAR owner-enabled local Linux administrative broker
After=local-fs.target
[Service]
Type=simple
User=root
Group=root
UMask=0077
RuntimeDirectory=blazar-am02-admin
RuntimeDirectoryMode=0755
StateDirectory=blazar-am02-admin
StateDirectoryMode=0700
ExecStart=/usr/bin/python3 -I -S -B /opt/blazar-am02-admin/admin_broker.py
Restart=on-failure
RestartSec=2s
TimeoutStopSec=15s
KillMode=control-group
[Install]
WantedBy=multi-user.target
"""
ENV = {"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C.UTF-8"}
def sha(data):return hashlib.sha256(data).hexdigest()
def jbytes(value):return (json.dumps(value, sort_keys=True, indent=2)+"\n").encode("ascii")
def require_owner():
    if os.geteuid()!=0:raise ValueError("Run once locally using sudo, as the intended AM02 owner.")
    raw=os.environ.get("SUDO_UID","")
    if not raw.isdigit() or int(raw)<1000:raise ValueError("Run sudo from the intended ordinary owner account.")
    uid=int(raw);account=pwd.getpwuid(uid)
    if account.pw_name!=os.environ.get("SUDO_USER"):raise ValueError("Owner identity mismatch.")
    return uid
def dir_check(p, mode, create=False):
    for parent in reversed(p.parents):
        s=parent.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:
            raise ValueError("unsafe system directory: "+str(parent))
    if create and not os.path.lexists(p):p.mkdir(mode=mode)
    s=p.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or stat.S_IMODE(s.st_mode)!=mode:
        raise ValueError("unsafe managed directory: "+str(p))
def read(p, limit, *, installed=False, mode=None):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:raise ValueError("nonregular input")
        if installed and (s.st_uid!=0 or stat.S_IMODE(s.st_mode)!=mode):raise ValueError("managed file permission mismatch")
        raw=f.read(limit+1)
    if len(raw)>limit:raise ValueError("file exceeds bound")
    return raw
def put(p, raw, mode, expected=None):
    if os.path.lexists(p):
        if expected is None:raise ValueError("unmanaged file exists: "+str(p))
        if read(p,1_000_000,installed=True,mode=mode)!=expected:raise ValueError("managed file changed: "+str(p))
    fd,name=tempfile.mkstemp(prefix=".blazar-",dir=p.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(raw);os.fchmod(f.fileno(),mode);f.flush();os.fsync(f.fileno())
        if expected is None:
            os.link(name,p,follow_symlinks=False)
        else:
            if read(p,1_000_000,installed=True,mode=mode)!=expected:raise ValueError("concurrent policy change")
            os.replace(name,p)
        d=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(d)
        finally:os.close(d)
    finally:
        if os.path.exists(name):os.unlink(name)
def command(*args, timeout=35):
    result=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          env=ENV,timeout=timeout)
    if result.returncode:raise RuntimeError(Path(args[0]).name+" failed ("+str(result.returncode)+")")
    return result.stdout
def public_line(path):
    raw=read(path,8192).decode("ascii").strip().splitlines()
    if len(raw)!=1:raise ValueError("one ED25519 public key required")
    parts=raw[0].split()
    if len(parts)<2 or parts[0]!="ssh-ed25519":raise ValueError("ED25519 public key required")
    blob=base64.b64decode(parts[1],validate=True)
    if len(blob)!=51 or blob[:15]!=struct.pack(">I",11)+b"ssh-ed25519" or blob[15:19]!=struct.pack(">I",32):
        raise ValueError("malformed ED25519 public key")
    return ('blazar-admin namespaces="blazar-linux-admin-v1" ssh-ed25519 '+parts[1]+"\n").encode("ascii")
def policy(uid,enabled):
    return jbytes({"schema_version":1,"enabled":enabled,"owner_uid":uid,"scope":"full_root"})
def local_status(uid):
    for p,mode in ((APP,0o755),(POLICY,0o700),(STATE,0o700)):dir_check(p,mode)
    data=read(POLICY/"policy.json",4096,installed=True,mode=0o600)
    p=json.loads(data)
    if data!=policy(uid,p.get("enabled")) or type(p.get("enabled")) is not bool:
        raise ValueError("existing policy is not this owner's managed policy")
    if read(UNIT,8192,installed=True,mode=0o644)!=UNIT_BYTES:raise ValueError("unit changed")
    if sha(read(APP/"admin_broker.py",1_000_000,installed=True,mode=0o644))!=BROKER_SHA256:
        raise ValueError("installed broker version differs; reviewed upgrade needed")
    read(POLICY/"allowed_signers",8192,installed=True,mode=0o600)
    return p,data
def enable(uid,source,public_key):
    code=read(source/"agents/linux/admin_broker.py",1_000_000)
    if sha(code)!=BROKER_SHA256:raise ValueError("broker SHA-256 mismatch; nothing installed")
    compile(code,"admin_broker.py","exec")
    signers=public_line(public_key)
    policy_path=POLICY/"policy.json"
    # Existing policy is never silently adopted or overwritten.
    present=[os.path.lexists(p) for p in (APP,POLICY,STATE,UNIT)]
    if any(present):
        if not all(present):raise ValueError("partial installation; review existing files")
        p,old=local_status(uid)
        if read(POLICY/"allowed_signers",8192,installed=True,mode=0o600)!=signers:
            raise ValueError("different signing key; explicit reviewed rotation required")
    else:
        for p,mode in ((APP,0o755),(POLICY,0o700),(STATE,0o700)):dir_check(p,mode,create=True)
        put(APP/"admin_broker.py",code,0o644)
        put(POLICY/"allowed_signers",signers,0o600)
        put(UNIT,UNIT_BYTES,0o644)
        put(policy_path,policy(uid,False),0o600)
        old=policy(uid,False)
    command("/usr/bin/systemd-analyze","verify",str(UNIT))
    command("/usr/bin/systemctl","daemon-reload")
    put(policy_path,policy(uid,True),0o600,expected=old)
    try:
        command("/usr/bin/systemctl","enable","--now",UNIT.name)
        command("/usr/bin/systemctl","is-active","--quiet",UNIT.name)
        # Service may be in the startup window; require the exact local socket.
        import time
        for _ in range(40):
            try:
                s=Path("/run/blazar-am02-admin/broker.sock").lstat()
                if stat.S_ISSOCK(s.st_mode) and s.st_uid==uid and stat.S_IMODE(s.st_mode)==0o600:break
            except FileNotFoundError:pass
            time.sleep(.1)
        else:raise RuntimeError("admin socket unavailable")
    except BaseException:
        put(policy_path,policy(uid,False),0o600,expected=policy(uid,True))
        subprocess.run(["/usr/bin/systemctl","disable","--now",UNIT.name],env=ENV,check=False,timeout=35)
        raise
    return {"ok":True,"enabled":True,"owner_uid":uid,"scope":"full_root","service":UNIT.name,
            "owner_action_required":False,"password_stored":False,"ordinary_agent_changed":False}
def disable(uid):
    p,old=local_status(uid)
    put(POLICY/"policy.json",policy(uid,False),0o600,expected=old)
    command("/usr/bin/systemctl","disable","--now",UNIT.name)
    return {"ok":True,"enabled":False,"journal_preserved":True,"ordinary_agent_changed":False}
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("action",choices=("enable","disable","status"))
    ap.add_argument("--public-key",type=Path)
    ap.add_argument("--source",type=Path,default=Path(__file__).resolve().parents[1])
    args=ap.parse_args()
    try:
        uid=require_owner()
        if args.action=="enable":
            if args.public_key is None:raise ValueError("--public-key required")
            result=enable(uid,args.source.absolute(),args.public_key.absolute())
        elif args.action=="disable":result=disable(uid)
        else:
            p,_=local_status(uid)
            result={"ok":True,"enabled":p["enabled"],"owner_uid":uid,"scope":"full_root"}
        print(json.dumps(result,sort_keys=True));return 0
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print(json.dumps({"ok":False,"error":str(exc)[:500]}));return 1
if __name__=="__main__":raise SystemExit(main())
