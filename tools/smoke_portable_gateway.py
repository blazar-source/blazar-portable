"""Actual local HTTP MCP process and signed test peer. No production endpoints."""
from __future__ import annotations
import argparse
import asyncio
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/"tests")]
from test_portable_linux_gateway import FixturePeer
from installers.safe_files import private_new_file
from portable import linux_module as linux,gateway_module as gw
from portable.settings import DEFAULTS,write,read
from portable.wizard import WizardService

def data(result):
    if result.isError:raise AssertionError(str(result.content))
    return result.structuredContent or json.loads(result.content[0].text)

def reserve_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]

async def smoke(url,viewer,operator,config,peer):
    for token,role in ((viewer,"viewer"),(operator,"operator")):
        async with httpx.AsyncClient(headers={"Authorization":"Bearer "+token},trust_env=False,timeout=20) as http:
            async with streamable_http_client(url,http_client=http) as (r,w,_):
                async with ClientSession(r,w) as session:
                    await session.initialize()
                    tools={t.name for t in (await session.list_tools()).tools}
                    assert tools=={"portable_status","portable_diagnostics","gateway_status",*linux.TOOLS},tools
                    assert data(await session.call_tool("gateway_status",{}))["configured"]
                    assert data(await session.call_tool("linux_status",{}))["fixture"]
                    path="/home/test/project/sdk.txt"
                    result=await session.call_tool("linux_file_write",{"path":path,"content":"http-fixture"})
                    if role=="viewer":
                        assert result.isError and path not in peer.files
                    else:
                        assert data(result)["ok"]
                        assert data(await session.call_tool("linux_file_read",{"path":path}))["content"]=="http-fixture"
                        args={"job_id":"sdk","command":"printf fixture","cwd":"/home/test/project","timeout_s":10}
                        assert data(await session.call_tool("linux_job_start",args))["ok"]
                        assert data(await session.call_tool("linux_job_start",args))["idempotent"]
                        assert data(await session.call_tool("linux_job_status",{"job_id":"sdk"}))["ok"]
                        assert data(await session.call_tool("linux_job_logs",{"job_id":"sdk"}))["ok"]
    print("GATEWAY_REAL_HTTP_SDK_ROLE_SIGNED_PEER_PASS",flush=True)
    gw.change_client(config,"operator")
    headers={"Authorization":"Bearer "+operator,"Accept":"application/json, text/event-stream"}
    rpc={"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}
    with httpx.Client(trust_env=False,timeout=10) as http:
        assert http.post(url,headers=headers,json=rpc).status_code==401
        write(config,DEFAULTS)
        headers["Authorization"]="Bearer "+viewer
        assert http.post(url,headers=headers,json=rpc).status_code==503
    print("GATEWAY_IMMEDIATE_CLIENT_AND_MODULE_REVOCATION_PASS",flush=True)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--exe",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="blazar-gateway-smoke-") as d:
        root=Path(d);config=root/"settings.json";write(config,DEFAULTS)
        secret=secrets.token_urlsafe(48)
        token=root/"fixture.token";private_new_file(token,(secret+"\n").encode())
        linux.import_pairing(config,token)
        gw.init(config,"viewer","viewer");gw.change_client(config,"operator","operator")
        viewer=(gw.root_path(config)/"viewer.token").read_text().strip()
        operator=(gw.root_path(config)/"operator.token").read_text().strip()
        peer=FixturePeer(secret)
        try:
            port=reserve_port()
            wizard=WizardService(config)
            selection={"topology":"local","enabled_modules":["core","diagnostics","linux-agent","gateway"],
                "linux-agent":{"port":peer.port,"roots":["/home/test/project"],"allow_commands":True},
                "gateway":{"port":port,"public_url":""}}
            plan=wizard.preview(selection,wizard.state()["revision"])
            assert plan["tool_count"]==11
            wizard.apply(plan["ticket"],"create-portable-local-settings",True)
            exe=args.exe.resolve() if args.exe else None
            argv=[str(exe or sys.executable),*([] if exe else ["-m","portable"]),"--config",str(config),"gateway"]
            env=os.environ.copy();env.pop("BLAZAR_STDIO_ROLE",None)
            proc=subprocess.Popen(argv,cwd=str(exe.parent if exe else ROOT),env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            url=f"http://127.0.0.1:{port}/mcp"
            try:
                for i in range(100):
                    if proc.poll() is not None:
                        raise RuntimeError("Gateway exited before readiness")
                    try:
                        with httpx.Client(trust_env=False,timeout=.5) as http:
                            if http.get(url).status_code==401:break
                    except httpx.TransportError:pass
                    time.sleep(.05)
                else:raise RuntimeError("Gateway readiness timeout")
                asyncio.run(smoke(url,viewer,operator,config,peer))
            finally:
                proc.terminate()
                try:out,err=proc.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill();out,err=proc.communicate(timeout=10)
                for key in (viewer,operator,secret):
                    assert key.encode() not in out+err
            audit=(gw.root_path(config)/"audit.jsonl").read_text()
            for key in (viewer,operator,secret,"http-fixture"):
                assert key not in audit
        finally:peer.close()
    print("GATEWAY_FROZEN_TRANSPORT_PASS" if args.exe else "GATEWAY_SOURCE_TRANSPORT_PASS",flush=True)

if __name__=="__main__":main()
