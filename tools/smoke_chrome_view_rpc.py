"""MCP SDK client for a disposable browser fixture; prints metadata, not image bytes."""
import asyncio,base64,hashlib,io,json,sys
from PIL import Image
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client

async def main():
    exe,cfg,root,name,args=sys.argv[1:]
    params=StdioServerParameters(command=exe,args=["--config",cfg,"mcp"],env={"LOCALAPPDATA":root})
    async with stdio_client(params) as (r,w):
        async with ClientSession(r,w) as session:
            await session.initialize()
            if name=="tools/list":
                value=[{"name":t.name,"schema":t.inputSchema,"description":t.description,"output":t.outputSchema} for t in (await session.list_tools()).tools]
            else:
                result=await session.call_tool(name,json.loads(args))
                if result.isError:raise RuntimeError("Fixture MCP error")
                if len(result.content)==1 and result.content[0].type=="image":
                    item=result.content[0];raw=base64.b64decode(item.data,validate=True)
                    assert result.structuredContent is None
                    with Image.open(io.BytesIO(raw)) as im:
                        im.load();rgb=im.convert("RGB");width,height=rgb.size
                        pixels=[rgb.getpixel((round(width*x/960),round(height*250/640))) for x in (100,300,500,700)]
                        value={"ok":True,"type":"image","mime":item.mimeType,"width":width,"height":height,
                               "bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"pixels":pixels}
                else:value=result.structuredContent or json.loads(result.content[0].text)
            print(json.dumps(value,ensure_ascii=True))
if __name__=="__main__":asyncio.run(main())
