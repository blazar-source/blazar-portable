"""Test-only stdio client for an isolated frozen transfer fixture."""
import asyncio
import json
import os
from pathlib import Path
import sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

async def main():
    exe,cfg,root,name,args=sys.argv[1:]
    params=StdioServerParameters(command=exe,args=["--config",cfg,"mcp"],env={"LOCALAPPDATA":root})
    async with stdio_client(params) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await session.initialize()
            if name=="tools/list":result=[t.name for t in (await session.list_tools()).tools]
            else:
                r=await session.call_tool(name,json.loads(args))
                if r.isError:raise RuntimeError("Fixture MCP error")
                result=r.structuredContent or json.loads(r.content[0].text)
            print(json.dumps(result,ensure_ascii=True))

if __name__=="__main__":asyncio.run(main())
