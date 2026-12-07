"""Full Windows frozen-MCP/native-host/browser transfer acceptance, synthetic only."""
import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import winreg

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from portable import chrome_native as c
from portable.settings import DEFAULTS,write

def main():
    p=argparse.ArgumentParser()
    for n in ("exe","chromium","openssl","workspace-parent","node-modules"):
        p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix="blazar-frozen-transfer-",dir=a.workspace_parent) as d:
        root=Path(d);cfg=root/"settings"/"settings.json";work=root/"work";work.mkdir()
        write(cfg,{**DEFAULTS,"enabled_modules":["core","chrome"],"permissions":{"allowed_roots":[str(work)]}})
        c.provision_root(root/"Blazar"/"ChromeBridge",cfg)
        name="com.blazar.fixture_"+secrets.token_hex(8)
        native=root/"native.json";native.write_text(json.dumps({"name":name,"description":"Disposable BLAZAR transfer test","path":str(a.exe.resolve()),"type":"stdio","allowed_origins":[c.ORIGIN]}),encoding="utf-8")
        keys=[]
        try:
            for product in ("Google\\Chrome","Chromium"):
                reg="Software\\"+product+"\\NativeMessagingHosts\\"+name
                for view in (winreg.KEY_WOW64_32KEY,winreg.KEY_WOW64_64KEY):
                    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER,reg,0,winreg.KEY_SET_VALUE|view) as key:winreg.SetValueEx(key,None,0,winreg.REG_SZ,str(native))
                    keys.append((reg,view))
            env={**os.environ,"NODE_PATH":str(a.node_modules),"BLAZAR_TRANSFER_FIXTURE_ROOT":str(root),"BLAZAR_TRANSFER_NATIVE_HOST":name,
                "BLAZAR_TRANSFER_EXE":str(a.exe.resolve()),"BLAZAR_TRANSFER_CONFIG":str(cfg),"BLAZAR_TRANSFER_PYTHON":sys.executable}
            node=Path(os.environ.get("BLAZAR_TEST_NODE_EXE",str(ROOT/"portable/browser_payload/node.exe")))
            subprocess.run([str(node),str(ROOT/"tools/smoke_chrome_transfers.cjs"),str(a.chromium),str(a.openssl)],env=env,cwd=ROOT,check=True,timeout=330)
        finally:
            for reg,view in reversed(keys):
                try:winreg.DeleteKeyEx(winreg.HKEY_CURRENT_USER,reg,view,0)
                except FileNotFoundError:pass
    print("FROZEN_CHROME_EXPORT_ONLY_PASS" if os.environ.get("BLAZAR_EXPORT_ONLY")=="1" else "FROZEN_CHROME_SNAPSHOT_PRIORITY_ONLY_PASS" if os.environ.get("BLAZAR_SNAPSHOT_PRIORITY_ONLY")=="1" else "FROZEN_CHROME_TRANSFER_END_TO_END_PASS",flush=True)

if __name__=="__main__":main()
