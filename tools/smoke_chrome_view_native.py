"""Real frozen native host and MCP screenshot acceptance with disposable Chromium.
Never accesses, changes or restarts the user's ordinary Chrome profile."""
import argparse,json,os,secrets,shutil,subprocess,sys,tempfile,winreg
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from portable import chrome_native as c
from portable.settings import DEFAULTS,write

def main():
    p=argparse.ArgumentParser()
    for name in ("exe","node","node-modules","workspace-parent"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--headed",action="store_true")
    args=p.parse_args()
    with tempfile.TemporaryDirectory(prefix="blazar-view-native-",dir=args.workspace_parent) as d:
        root=Path(d);cfg=root/"settings.json"
        write(cfg,{**DEFAULTS,"enabled_modules":["core","chrome"]})
        c.provision_root(root/"Blazar"/"ChromeBridge",cfg)
        name="com.blazar.fixture_"+secrets.token_hex(8)
        native=root/"native.json"
        native.write_text(json.dumps({"name":name,"description":"Disposable BLAZAR screenshot fixture","path":str(args.exe.resolve()),"type":"stdio","allowed_origins":[c.ORIGIN]}),encoding="utf-8")
        keys=[]
        try:
            for product in ("Google\\Chrome","Chromium"):
                reg="Software\\"+product+"\\NativeMessagingHosts\\"+name
                for view in (winreg.KEY_WOW64_32KEY,winreg.KEY_WOW64_64KEY):
                    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER,reg,0,winreg.KEY_SET_VALUE|view) as key:
                        winreg.SetValueEx(key,None,0,winreg.REG_SZ,str(native))
                    keys.append((reg,view))
            env={**os.environ,"NODE_PATH":str(args.node_modules),"BLAZAR_VIEW_FIXTURE_ROOT":str(root),
                 "BLAZAR_VIEW_NATIVE_HOST":name,"BLAZAR_VIEW_EXE":str(args.exe.resolve()),
                 "BLAZAR_VIEW_CONFIG":str(cfg),"BLAZAR_VIEW_PYTHON":sys.executable,
                 "BLAZAR_VIEW_HEADED":"1" if args.headed else "0","PYTHONUTF8":"1"}
            subprocess.run([str(args.node),str(ROOT/"tools/smoke_chrome_view_native.cjs")],env=env,cwd=ROOT,check=True,timeout=240)
        finally:
            for reg,view in reversed(keys):
                try:winreg.DeleteKeyEx(winreg.HKEY_CURRENT_USER,reg,view,0)
                except FileNotFoundError:pass
    print("FROZEN_CHROME_VIEW_END_TO_END_PASS",flush=True)
if __name__=="__main__":main()
