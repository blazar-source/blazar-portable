"""Opt-in live, read-only MCP acceptance via the documented Microsoft Learn service.

No account, user data or paid operation. The downstream transport is a private
local STDIO connection or the existing authenticated loopback gateway.
"""
import argparse
import asyncio
import copy
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

import httpx
from portable.external_manager import open_manager
from portable.external_mcp import local_session,remote_session
from portable.settings import write,DEFAULTS
from portable import gateway_module as gw

ENDPOINT="https://learn.microsoft.com/api/mcp"
QUERY="Microsoft .NET HttpClient guidelines reuse clients connection pooling"


async def verify(session):
    tools={t.name:t for t in (await session.session.list_tools()).tools}
    name="ext_mslearn__microsoft_docs_search"
    assert name in tools and "portable_status" in tools
    assert "query" in tools[name].inputSchema.get("properties",{})
    result=await session.session.call_tool(name,{"query":QUERY})
    size=sum(len(x.text) for x in result.content if x.type=="text")
    assert not result.isError and size>0,"Live read-only search failed"
    print("LIVE_DOWNSTREAM_CATALOG",len(tools),"RESPONSE_TEXT_CHARS",size,flush=True)


async def check(binary,transport):
    with tempfile.TemporaryDirectory(prefix="blazar-live-https-") as name:
        root=Path(name).resolve()
        config=root/"settings.json"
        settings=copy.deepcopy(DEFAULTS)
        if transport=="gateway":
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0))
                port=sock.getsockname()[1]
            settings["enabled_modules"].append("gateway")
            settings["permissions"]["gateway"]={"port":port,"public_url":""}
        write(config,settings)
        manager=open_manager(config,create=True)
        c=manager.registry.add(alias="mslearn",endpoint=ENDPOINT,auth="none")
        count=await manager.refresh(c.id)
        assert count>0
        print("LIVE_PROVIDER_CATALOG",count,flush=True)
        executable=binary or Path(sys.executable)
        prefix=[] if binary else ["-m","portable"]
        if transport=="stdio":
            async with local_session("qa",executable,prefix+["--config",str(config),"mcp"],
                    cwd=Path(__file__).resolve().parents[1],
                    env={"BLAZAR_STDIO_ROLE":"operator"},timeout=40) as session:
                await verify(session)
        else:
            owner=gw.init(config,"qa-owner","operator")
            viewer=gw.change_client(config,"qa-viewer",role="viewer")
            owner_token=Path(owner["credential_file"]).read_text().strip()
            viewer_token=Path(viewer["credential_file"]).read_text().strip()
            with (root/"gateway.log").open("w+b") as log:
                process=subprocess.Popen([str(executable),*prefix,"--config",str(config),"gateway"],
                    cwd=Path(__file__).resolve().parents[1],stdout=log,stderr=log,
                    stdin=subprocess.DEVNULL)
                try:
                    endpoint=f"http://127.0.0.1:{port}/mcp"
                    async with httpx.AsyncClient(trust_env=False,timeout=.5) as http:
                        for _ in range(120):
                            if process.poll() is not None:
                                raise RuntimeError("Private gateway stopped")
                            try:
                                response=await http.get(endpoint)
                                if response.status_code==401:break
                            except httpx.HTTPError:pass
                            await asyncio.sleep(.15)
                        else:
                            raise RuntimeError("Private gateway not ready")
                    async with remote_session("down",endpoint,
                            headers={"Authorization":"Bearer "+owner_token},timeout=40) as session:
                        await verify(session)
                    async with remote_session("view",endpoint,
                            headers={"Authorization":"Bearer "+viewer_token},timeout=10) as session:
                        tools={t.name for t in (await session.session.list_tools()).tools}
                        assert not any(t.startswith("ext_mslearn__") for t in tools)
                        denied=await session.session.call_tool("ext_mslearn__microsoft_docs_search",{"query":QUERY})
                        assert denied.isError
                    print("LIVE_GATEWAY_VIEWER_DENIED_PASS",flush=True)
                finally:
                    process.terminate()
                    try:process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
        print("LIVE_HTTPS_EXTERNAL_MCP_PASS",transport,"frozen" if binary else "source",flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary",type=Path)
    parser.add_argument("--transport",choices=("stdio","gateway"),default="stdio")
    args=parser.parse_args()
    asyncio.run(check(args.binary.resolve(strict=True) if args.binary else None,args.transport))
