"""Real Chromium and frozen Native Messaging host, disposable registry name.
Does not install BLAZAR into the personal Chrome profile or access its data.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import winreg
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from portable import chrome_native as c
from portable.settings import DEFAULTS,write

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--exe",type=Path,required=True);ap.add_argument("--chromium",type=Path,required=True);args=ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="blazar-chrome-native-real-") as d:
        root=Path(d);config=root/"settings.json"
        write(config,{**DEFAULTS,"enabled_modules":["core","chrome"]})
        mailbox=root/"Blazar"/"ChromeBridge";c.provision_root(mailbox,config)
        name="com.blazar.fixture_"+secrets.token_hex(8)
        ext=root/"extension";shutil.copytree(c.EXTENSION,ext)
        manifest=ext/"manifest.json";value=json.loads(manifest.read_text())
        # Test-only pre-grant. The shipping extension requires a user click.
        value["host_permissions"]=value.pop("optional_host_permissions")
        manifest.write_text(json.dumps(value),encoding="utf-8")
        worker=ext/"worker.js";worker.write_text(worker.read_text().replace(c.HOST,name),encoding="utf-8")
        native=root/"native-host.json"
        native.write_text(json.dumps({"name":name,"description":"Disposable BLAZAR test","path":str(args.exe.resolve()),"type":"stdio","allowed_origins":[c.ORIGIN]}),encoding="utf-8")
        keys=[]
        try:
            for product in ("Google\\Chrome","Chromium"):
                reg="Software\\"+product+"\\NativeMessagingHosts\\"+name
                for view in (winreg.KEY_WOW64_32KEY,winreg.KEY_WOW64_64KEY):
                    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER,reg,0,winreg.KEY_SET_VALUE|view) as key:
                        winreg.SetValueEx(key,None,0,winreg.REG_SZ,str(native))
                    keys.append((reg,view))
            env=os.environ.copy();env["NODE_PATH"]=str(args.exe.resolve().parent/"_internal"/"portable"/"browser_payload"/"node_modules")
            from portable import browser_deps
            dep=root/"deps";dep.mkdir();browser_deps.install_payload(dep)
            env["NODE_PATH"]=str(dep/"node_modules")
            # Use the verified installed Node from the existing build payload.
            node=ROOT/"portable/browser_payload/node.exe"
            subprocess.run([str(node),str(ROOT/"tools/smoke_chrome_extension.cjs"),str(root),str(ext),str(args.chromium),sys.executable,str(ROOT)],env=env,cwd=ROOT,check=True,timeout=120)
        finally:
            for reg,view in reversed(keys):
                try:winreg.DeleteKeyEx(winreg.HKEY_CURRENT_USER,reg,view,0)
                except FileNotFoundError:pass
    print("REAL_CHROMIUM_EXTENSION_FROZEN_NATIVE_HOST_PASS",flush=True)
if __name__=="__main__":main()
