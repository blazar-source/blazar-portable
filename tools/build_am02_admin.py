#!/usr/bin/env python3
"""Build the reviewed optional AM02 admin source/update kit; no runtime state."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import subprocess
import zipfile

ROOT=Path(__file__).resolve().parents[1]
VERSION="1.0.0"
SHARED=(
    "agents/linux/__init__.py","agents/linux/agent.py","agents/linux/storage.py",
    "agents/linux/paths.py","agents/linux/jobs.py","agents/linux/job_worker.py",
    "agents/linux/git_ops.py","agents/linux/sessions.py","agents/linux/_pty_child.py",
    "agents/linux/README.md","agents/linux/admin_relay.py","agents/linux/admin_broker.py",
    "agents/windows/workspace_paths.py","bridge/server/agent_channel.py",
    "bridge/server/admin_signer.py","installers/__init__.py","installers/safe_files.py",
    "installers/install-linux-agent.py","installers/install.py",
    "installers/install-am02-admin.py","installers/am02_admin_bridge_patch.py",
    "docs/AM02_ADMIN.md","tests/test_am02_admin.py","tests/test_linux_agent.py",
    "tests/test_linux_agent_install.py",
    "tools/build_am02_admin.py",
)
PERSONAL=(
    "agents/linux/config.py","agents/linux/release.py","agents/linux/artifacts.py",
    "installers/update_linux_agent.py","installers/update-linux-agent.py",
    "tests/test_am02_personal.py","tests/test_am02_full_computer.py",
    "tests/test_am02_full_computer_update.py",
)
def sha(b):return hashlib.sha256(b).hexdigest()
def read(name):
    p=ROOT/name
    if not p.is_file() or p.is_symlink():raise ValueError("missing/unsafe release input: "+name)
    return p.read_bytes()
def build(out):
    out=Path(out).absolute()
    if out.exists():raise FileExistsError(out)
    if out.is_relative_to(ROOT):raise ValueError("output outside source tree required")
    personal=(ROOT/"agents/linux/config.py").is_file()
    names=SHARED+(PERSONAL if personal else ())
    files={n:read(n) for n in names}
    files["tests/__init__.py"]=b""
    tree=ast.parse(files["agents/linux/__init__.py"])
    agent_version=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="VERSION" for t in n.targets))
    installer=ast.parse(files["installers/install-am02-admin.py"])
    broker_hash=next(ast.literal_eval(n.value) for n in installer.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="BROKER_SHA256" for t in n.targets))
    if broker_hash!=sha(files["agents/linux/admin_broker.py"]):raise ValueError("broker pin mismatch")
    for n,b in files.items():
        if n.endswith(".py"):compile(b,n,"exec")
    if any(read(n)!=files[n] for n in names):raise ValueError("input changed during build")
    def git(*args):
        return subprocess.check_output(["git","-C",str(ROOT),*args],text=True).strip()
    metadata={"schema_version":1,"component":"am02-admin","version":VERSION,
              "edition":"personal" if personal else "portable","agent_version":agent_version,
              "source_commit":git("rev-parse","HEAD"),
              "selected_paths_dirty":bool(git("status","--porcelain","--",*names)),
              "activation":"owner_opt_in_required","broker_sha256":broker_hash,
              "files":{n:{"sha256":sha(b),"bytes":len(b)} for n,b in sorted(files.items())}}
    files["VERSION"]=(agent_version+"\n").encode("ascii")
    files["BUILD-RECEIPT.json"]=(json.dumps(metadata,sort_keys=True,indent=2)+"\n").encode()
    files["SHA256SUMS"]="".join(sha(b)+"  "+n+"\n" for n,b in sorted(files.items())).encode("ascii")
    out.parent.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(out,"x",zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for n,b in sorted(files.items()):
            info=zipfile.ZipInfo(n,(2026,11,27,0,0,0));info.create_system=3;info.external_attr=0o100644<<16
            z.writestr(info,b,compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    with zipfile.ZipFile(out) as z:
        if z.testzip() or z.namelist()!=sorted(files) or any(z.read(n)!=b for n,b in files.items()):
            raise ValueError("archive verification failed")
    return {"ok":True,"archive":str(out),"bytes":out.stat().st_size,"sha256":sha(out.read_bytes()),
            "edition":metadata["edition"],"files":len(files),"agent_version":agent_version,
            "commit":metadata["source_commit"],"selected_paths_dirty":metadata["selected_paths_dirty"]}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",required=True,type=Path)
    args=parser.parse_args()
    print(json.dumps(build(args.out),indent=2,sort_keys=True))
if __name__=="__main__":main()
