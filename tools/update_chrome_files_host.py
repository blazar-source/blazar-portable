"""Personal alpha.1 -> alpha.2 Chrome connector cutover.

Run under the same Windows user as ordinary Chrome. The user pauses the
extension first, then reloads it in the same unpacked folder afterwards.
Do not change the profile, extension ID, native registration or old EXE.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import secrets

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from installers.safe_files import no_links, private_new_file, private_staging, read_regular
from portable.browser_maintenance import WorkerLease
from portable.chrome_native import HOST, ORIGIN, owner_config, permitted
from portable.files_terminal import policy
from portable.settings import validate

EXE_SHA="e2d9b2f52efa26291aed7cfdc735b467742bdf7d8e4a7a440c781dd24d2cd71a"
BASELINE={
 "native-host.json":"694f4edd09232ae2434f6b374571f7e2a065bb3748defddfb3086c68436ed15f",
 "settings.json":"9c5966215b540a066df0ccc4f42572cf04efa16db84e76d43e5188442b3490f0",
 "manifest.json":"ab26d9edae26bb0f4e883b557e66b754f354fd9499db1000b8cc023ac3f41bb8",
 "popup.html":"2e18a883a062818e62b3300d3a52c967d726e48b306614865695a90f67fdb3ce",
 "popup.js":"aa816d4e7963b24b58327c98d5d953bde08c352acfab49833f1eddf80c76670d",
 "worker.js":"354ba3ec12468e9e91f32165b351039d04b97667563f43330644e1c3e6386901",
}
OWNER_SHA="3a850dc358ec892ec13c16a13212cb39ce167026b7ffd58e830b8c4b2cd9f0b6"
OLD_EXE_SHA="612190bd54791f8f105c6824d1478679337359c4af53fda8f1f93b373c8c5a4b"
EXT_FILES=("worker.js","popup.js","popup.html","manifest.json")
REG=r"Software\Google\Chrome\NativeMessagingHosts\com.blazar.chrome_bridge"

def sha(data):return hashlib.sha256(data).hexdigest()
def file_sha(path):
    no_links(path)
    if not path.is_file() or path.stat().st_nlink!=1:raise ValueError("Expected regular single-link file: "+str(path))
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def raw(path):
    no_links(path)
    if not path.is_file() or path.stat().st_nlink!=1:raise ValueError("Expected single-link file: "+path.name)
    return read_regular(path,limit=1_000_000)

def locations(stage):
    base=Path(os.environ["LOCALAPPDATA"])/"Blazar"
    old=base/"ChromeConnector-alpha1"
    new=base/"ChromeConnector-alpha2"
    mailbox=base/"ChromeBridge"
    ext=old/"_internal"/"portable"/"chrome_extension"
    paths={"native-host.json":mailbox/"native-host.json","settings.json":old/"settings.json",**{n:ext/n for n in EXT_FILES}}
    bundle=stage/"dist"/"BLAZAR-Portable"
    return base,old,new,mailbox,paths,bundle

def registration(mailbox):
    import winreg
    found=[]
    for view in (winreg.KEY_WOW64_32KEY,winreg.KEY_WOW64_64KEY):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,REG,0,winreg.KEY_READ|view) as key:
                found.append(Path(winreg.QueryValueEx(key,None)[0]))
        except FileNotFoundError:pass
    if not found or any(v!=mailbox/"native-host.json" for v in found):
        raise ValueError("Unexpected Native Messaging registration")
    for view in (winreg.KEY_WOW64_32KEY,winreg.KEY_WOW64_64KEY):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,REG,0,winreg.KEY_READ|view):
                raise ValueError("Foreign machine-wide native registration")
        except FileNotFoundError:pass

def verify_bundle(bundle, records):
    no_links(bundle)
    if not bundle.is_dir():raise ValueError("Bundle missing")
    actual={}
    for p in bundle.rglob("*"):
        no_links(p)
        if p.is_file():actual[p.relative_to(bundle).as_posix()]={"sha256":file_sha(p),"size":p.stat().st_size}
    if actual!=records:raise ValueError("Candidate bundle hash inventory mismatch")
    if actual["BLAZAR-Portable.exe"]["sha256"]!=EXE_SHA:raise ValueError("Unexpected executable")
    return len(actual)

def inspect(stage,roots):
    base,old,new,mailbox,paths,bundle=locations(stage)
    for path in (base,old,new,mailbox,stage):no_links(path)
    registration(mailbox)
    if file_sha(mailbox/"owner.json")!=OWNER_SHA or owner_config(mailbox)!=paths["settings.json"]:
        raise ValueError("Pairing drift")
    if file_sha(old/"BLAZAR-Portable.exe")!=OLD_EXE_SHA:raise ValueError("Old host drift")
    before={name:raw(path) for name,path in paths.items()}
    if {n:sha(v) for n,v in before.items()}!=BASELINE:raise ValueError("Installed connector baseline drift")
    host=json.loads(before["native-host.json"])
    if host.get("name")!=HOST or host.get("allowed_origins")!=[ORIGIN] or host.get("type")!="stdio" or Path(host["path"])!=old/"BLAZAR-Portable.exe":
        raise ValueError("Unexpected native manifest")
    settings=json.loads(before["settings.json"])
    if settings["enabled_modules"]!=["core","chrome"] or settings["permissions"]["allowed_roots"]:
        raise ValueError("Unexpected owner settings")
    settings["permissions"]["allowed_roots"]=roots
    validate(settings);policy(paths["settings.json"],roots)
    manifest_raw=raw(stage/"candidate-manifest.json")
    if sha(manifest_raw)!="c6ddc80ad0ccc3a307aaada802ea8be948361d301e7ffd96facd0cc3b51cf076":raise ValueError("Candidate manifest drift")
    manifest=json.loads(manifest_raw)
    records=manifest["files"]
    count=verify_bundle(bundle,records)
    if new.exists():verify_bundle(new,records)
    candidate_ext=bundle/"_internal"/"portable"/"chrome_extension"
    candidate_manifest=json.loads(raw(candidate_ext/"manifest.json"))
    old_manifest=json.loads(before["manifest.json"])
    if candidate_manifest["version"]!="0.2.0" or candidate_manifest["key"]!=old_manifest["key"]:
        raise ValueError("Extension version or identity mismatch")
    after={n:raw(candidate_ext/n) for n in EXT_FILES}
    host["path"]=str(new/"BLAZAR-Portable.exe")
    after["native-host.json"]=(json.dumps(host,ensure_ascii=False,indent=2)+"\n").encode()
    after["settings.json"]=(json.dumps(settings,ensure_ascii=False,indent=2)+"\n").encode()
    return paths,before,after,records,count

def install_candidate(stage,records):
    base,old,new,mailbox,paths,bundle=locations(stage)
    if new.exists():
        verify_bundle(new,records)
        return
    temp=private_staging(base,".chrome-alpha2-")
    try:
        for key in records:
            dest=temp.joinpath(*key.split("/"))
            dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(bundle.joinpath(*key.split("/")),dest)
        verify_bundle(temp,records)
        temp.rename(new)
    finally:
        if temp.exists():shutil.rmtree(temp)

def replace_bytes(path,old,new):
    # Backup is made independently before this function is called.
    # Write in the same directory and use atomic os.replace, not ReplaceFileW.
    if raw(path)!=old:raise ValueError("Concurrent file change: "+path.name)
    temp=path.with_name(".blazar-native-"+secrets.token_hex(16)+".tmp")
    try:
        private_new_file(temp,new)
        if raw(path)!=old:raise ValueError("Concurrent file change: "+path.name)
        os.replace(temp,path)
        if raw(path)!=new:raise ValueError("Publication verification failed: "+path.name)
    finally:
        if temp.exists():temp.unlink()

def pending(mailbox):
    if any(x.name.startswith("req-") and x.is_dir() and not (x/"result.json").exists() for x in (mailbox/"requests").iterdir()):
        raise ValueError("Pending Chrome mailbox request; inspect before cutover")
    # Never use a live native connection for maintenance.

def save_backup(base,before,after):
    folder=private_staging(base,"chrome-files-backup-")
    for n,data in before.items():private_new_file(folder/("old-"+n),data)
    for n,data in after.items():private_new_file(folder/("new-"+n),data)
    private_new_file(folder/"receipt.json",json.dumps({"old":{n:sha(x) for n,x in before.items()},"new":{n:sha(x) for n,x in after.items()}},indent=2).encode())
    return folder

def transact(paths,before,after,order):
    changed=[]
    try:
        for n in order:
            changed.append(n)
            replace_bytes(paths[n],before[n],after[n])
    except BaseException:
        for n in reversed(changed):
            current=raw(paths[n])
            if current==before[n]:continue
            if current!=after[n]:raise ValueError("Unknown file state; use verified backup: "+n)
            replace_bytes(paths[n],after[n],before[n])
        print("HOST_ROLLBACK_PASS",flush=True)
        raise

def require_ordinary_user():
    if os.name!="nt":raise ValueError("Windows only")
    import ctypes
    if ctypes.windll.shell32.IsUserAnAdmin():
        raise ValueError("Run in ordinary PowerShell as the Chrome owner, NOT as Administrator. Elevated default file ownership is incompatible with the private mailbox.")

def main():
    require_ordinary_user()
    ap=argparse.ArgumentParser()
    ap.add_argument("mode",choices=("preflight","stage","apply","rollback"))
    ap.add_argument("--stage",type=Path,required=True)
    ap.add_argument("--roots",nargs="+")
    ap.add_argument("--backup",type=Path)
    a=ap.parse_args()
    base,old,new,mailbox,paths,bundle=locations(a.stage)
    if a.mode=="rollback":
        if a.backup is None or a.backup.parent!=base or not a.backup.name.startswith("chrome-files-backup-"):raise ValueError("Specify exact local backup")
        no_links(a.backup)
        rec=json.loads(raw(a.backup/"receipt.json"))
        before={n:raw(a.backup/("old-"+n)) for n in paths}
        after={n:raw(a.backup/("new-"+n)) for n in paths}
        if {n:sha(x) for n,x in before.items()}!=BASELINE or rec!={"old":BASELINE,"new":{n:sha(x) for n,x in after.items()}}:raise ValueError("Backup mismatch")
        if input("Pause extension and other Chrome work; type ROLLBACK: ")!="ROLLBACK":raise ValueError("Not confirmed")
        with WorkerLease(mailbox/"connection"),WorkerLease(mailbox/"requests"):
            registration(mailbox);pending(mailbox)
            if file_sha(mailbox/"owner.json")!=OWNER_SHA:raise ValueError("Pairing drift")
            if any(raw(paths[n])!=after[n] for n in paths):raise ValueError("Live state differs from backup")
            transact(paths,after,before,("native-host.json","settings.json",*EXT_FILES))
        print("HOST_ROLLBACK_PASS; reload the same extension folder")
        return
    if not a.roots:raise ValueError("Choose existing owner workspace roots")
    paths,before,after,records,count=inspect(a.stage,a.roots)
    print("HOST_PREFLIGHT_PASS bundle_files="+str(count)+" roots="+json.dumps(a.roots,ensure_ascii=False),flush=True)
    if a.mode=="preflight":return
    if a.mode=="stage":
        install_candidate(a.stage,records)
        print("HOST_CANDIDATE_STAGED; existing connector unchanged")
        return
    if input("Confirm these file roots, pause extension and other Chrome work; type UPDATE: ")!="UPDATE":raise ValueError("Not confirmed")
    with WorkerLease(mailbox/"connection"),WorkerLease(mailbox/"requests"):
        pending(mailbox)
        paths2,before2,after2,records2,_=inspect(a.stage,a.roots)
        if (paths,before,after,records)!=(paths2,before2,after2,records2):raise ValueError("Preflight drift")
        install_candidate(a.stage,records)
        backup=save_backup(base,before,after)
        print("HOST_BACKUP="+str(backup),flush=True)
        transact(paths,before,after,(*EXT_FILES,"settings.json","native-host.json"))
    print("HOST_UPDATE_PASS; reload existing BLAZAR extension, Connect / Enable, Enable downloads",flush=True)

if __name__=="__main__":
    try:main()
    except Exception as exc:
        print("STOP: "+str(exc),file=sys.stderr);raise SystemExit(1)
