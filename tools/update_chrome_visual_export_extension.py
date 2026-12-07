"""Owner-local extension-only update 0.2.1 -> 0.3.0 for the reviewed Personal install.

No change to the native EXE, pairing, config, registration, browser profile,
Agent or Gateway. Pause the existing extension before apply/rollback.
"""
from __future__ import annotations
import argparse,hashlib,json,os,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from installers.safe_files import no_links,private_staging,private_new_file
from portable.browser_maintenance import WorkerLease
from portable.chrome_native import owner_config
from tools.update_chrome_files_host import require_ordinary_user,registration,pending,raw,transact
FILES={
 "manifest.json":("29c6ac9368c5ecea4f10cfdff23608575a007ebed4df25384cc0a30365826265","308e9324089359109ba1addeba6df72c7bec91be34ab9c63aaec8f269397eb1c"),
 "worker.js":("20070eed8338ccb685c047478eb491e96617caa8c78e9f1a7162c17123c0ecd5","c53d691e4b19e25709df90a807590b0bcecdc1d44afcfb4e7ef9635693d93e5d"),
}

def sha(b):return hashlib.sha256(b).hexdigest()

def inspect(stage,rollback=False):
    base=Path(os.environ["LOCALAPPDATA"])/"Blazar"
    mailbox=base/"ChromeBridge"
    old=base/"ChromeConnector-alpha1"
    ext=old/"_internal"/"portable"/"chrome_extension"
    for p in (stage,base,mailbox,old,ext):no_links(p)
    registration(mailbox)
    if owner_config(mailbox)!=old/"settings.json":raise ValueError("Unexpected owner pairing")
    host=json.loads(raw(mailbox/"native-host.json"))
    exe=base/"ChromeConnector-alpha2"/"BLAZAR-Portable.exe"
    no_links(exe)
    if Path(host["path"])!=exe or not exe.is_file():raise ValueError("Unexpected native host")
    with exe.open("rb") as f:
        if hashlib.file_digest(f,"sha256").hexdigest()!="e2d9b2f52efa26291aed7cfdc735b467742bdf7d8e4a7a440c781dd24d2cd71a":raise ValueError("Native host drift")
    paths={n:ext/n for n in FILES}
    before={n:raw(stage/"baseline"/n) for n in FILES}
    after={n:raw(stage/"candidate"/n) for n in FILES}
    if any((sha(before[n]),sha(after[n]))!=pair for n,pair in FILES.items()):raise ValueError("Package hash drift")
    oldm=json.loads(before["manifest.json"]);newm=json.loads(after["manifest.json"])
    if oldm["version"]!="0.2.1" or newm["version"]!="0.3.0" or {k:v for k,v in oldm.items() if k!="version"}!={k:v for k,v in newm.items() if k!="version"}:
        raise ValueError("Extension identity/permission drift")
    if rollback:before,after=after,before
    if any(raw(paths[n])!=before[n] for n in FILES):raise ValueError("Installed extension drift")
    return base,mailbox,paths,before,after

def ensure_idle(mailbox):
    pending(mailbox)
    root=mailbox/"transfers"
    if root.exists():
        no_links(root)
        for f in root.iterdir():
            if not f.name.startswith("req-"):continue
            no_links(f)
            if (f/"result.json").exists():continue
            if (f/"download.json").exists() and (f/"started.json").exists():
                rec=json.loads(raw(f/"started.json"))
                if rec.get("ok") is False and rec.get("execution_state")=="not_submitted":continue
            raise ValueError("Unresolved file transfer: "+f.name)

def main():
    require_ordinary_user()
    a=argparse.ArgumentParser()
    a.add_argument("mode",choices=["preflight","apply","rollback"])
    a.add_argument("--stage",type=Path,required=True)
    args=a.parse_args()
    rollback=args.mode=="rollback"
    initial=inspect(args.stage,rollback)
    print("VISUAL_EXPORT_PREFLIGHT_PASS; 0.2.1 -> 0.3.0; two extension files only; apply still requires Pause and idle leases",flush=True)
    if args.mode=="preflight":return
    word="ROLLBACK" if rollback else "UPDATE"
    if input("Pause existing BLAZAR Browser; stop other Chrome work; type "+word+": ")!=word:raise ValueError("Not confirmed")
    base,mailbox,paths,before,after=initial
    with WorkerLease(mailbox/"connection"),WorkerLease(mailbox/"requests"):
        ensure_idle(mailbox)
        if inspect(args.stage,rollback)!=initial:raise ValueError("Preflight drift")
        backup=private_staging(base,"chrome-visual-export-backup-")
        for n in FILES:private_new_file(backup/n,before[n])
        private_new_file(backup/"receipt.json",json.dumps({"mode":args.mode,"before":{n:sha(b) for n,b in before.items()},"after":{n:sha(b) for n,b in after.items()}},indent=2).encode())
        print("BACKUP="+str(backup),flush=True)
        transact(paths,before,after,("worker.js","manifest.json"))
    print("VISUAL_EXPORT_UPDATE_PASS; reload existing extension, then Connect / Enable",flush=True)

if __name__=="__main__":
    try:main()
    except Exception as e:
        print("STOP: "+str(e),file=sys.stderr);raise SystemExit(1)
