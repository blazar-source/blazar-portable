"""Exercise the actual packaged wizard against a disposable local MCP."""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import httpx
from portable.settings import write,DEFAULTS


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--binary",required=True,type=Path)
    args=parser.parse_args()
    binary=args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory() as name:
        root=Path(name).resolve()
        config=root/"settings.json"
        write(config,DEFAULTS)
        script=root/"fixture.py"
        script.write_text(
            "from mcp.server.fastmcp import FastMCP\n"
            "m=FastMCP('frozen-ui-fixture',log_level='ERROR')\n"
            "@m.tool()\ndef echo(value:str)->dict:return {'echo':value}\n"
            "m.run()\n",encoding="utf-8")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        base=f"http://127.0.0.1:{port}"
        with (root/"wizard.log").open("w+b") as log:
            process=subprocess.Popen([str(binary),"--config",str(config),"wizard",
                "--no-browser","--port",str(port)],cwd=root,stdout=log,stderr=log,
                stdin=subprocess.DEVNULL,creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0) if os.name=="nt" else 0)
            try:
                with httpx.Client(base_url=base,timeout=20,trust_env=False) as http:
                    for _ in range(120):
                        if process.poll() is not None:
                            raise RuntimeError("Frozen wizard stopped")
                        try:
                            r=http.get("/api/external/state",timeout=.5)
                            if r.status_code==200:break
                        except httpx.HTTPError:pass
                        time.sleep(.15)
                    else:raise RuntimeError("Frozen wizard not ready")
                    state=r.json()
                    assert state["configured"] and state["connections"]==[]
                    page=http.get("/external")
                    assert page.status_code==200 and "ext-transport" in page.text
                    assert http.get("/external.js").status_code==200
                    headers={"Origin":base,"X-Blazar-CSRF":state["csrf"]}
                    payload={"confirm":"add-stdio","alias":"fixture","program":sys.executable,
                            "argv":[str(script)],"cwd":str(root),"review_files":[],"env_names":[]}
                    r=http.post("/api/external/add-stdio",json=payload,headers=headers)
                    assert r.status_code==200,r.text
                    identity=r.json()["id"]
                    r=http.post("/api/external/refresh",json={"confirm":"refresh","id":identity},headers=headers)
                    assert r.status_code==200 and r.json()["tool_count"]==1,r.text
                    state=http.get("/api/external/state").json()
                    assert state["connections"][0]["tools"][0]["name"]=="ext_fixture__echo"
                    r=http.post("/api/external/remove",json={"confirm":"remove","id":identity},headers=headers)
                    assert r.status_code==200,r.text
                    assert http.get("/api/external/state").json()["connections"]==[]
                    print("FROZEN_WIZARD_STDIO_ADD_PUBLISH_REMOVE_PASS")
            finally:
                process.terminate()
                try:process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


if __name__=="__main__":
    main()
