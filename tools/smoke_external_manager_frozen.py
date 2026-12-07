"""Private source-vs-frozen acceptance using disposable settings and MCP fixture."""
import argparse
import asyncio
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from portable.external_manager import open_manager
from portable.external_local import descriptor
from portable.external_mcp import local_session
from portable.settings import write,DEFAULTS


async def check(binary):
    with tempfile.TemporaryDirectory() as name:
        root=Path(name).resolve()
        config=root/"settings.json"
        write(config,DEFAULTS)
        script=root/"fixture.py"
        script.write_text(
            "from mcp.server.fastmcp import FastMCP\n"
            "m=FastMCP('frozen-fixture',log_level='ERROR')\n"
            "@m.tool()\ndef echo(value:str)->dict:return {'echo':value}\n"
            "m.run()\n",encoding="utf-8")
        manager=open_manager(config,create=True)
        c=manager.registry.add(alias="fixture",endpoint="",auth="none",transport="stdio",
            **descriptor(sys.executable,[str(script)],str(root),[],[]))
        assert await manager.refresh(c.id)==1
        skill=root/"skill"
        skill.mkdir()
        (skill/"SKILL.md").write_bytes(b"# Original skill\r\n")
        manager.attach_skill(c.id,skill)
        async with local_session("frozen",binary,["--config",str(config),"mcp"],
              cwd=root,env={"BLAZAR_STDIO_ROLE":"operator"},timeout=30) as down:
            tools={t.name:t for t in (await down.session.list_tools()).tools}
            assert {"portable_status","ext_fixture__echo","ext_skill_list","ext_skill_read"}<=tools.keys()
            res=await down.session.call_tool("ext_fixture__echo",{"value":"frozen-pass"})
            assert not res.isError,res
            result=res.structuredContent if res.structuredContent is not None else json.loads(res.content[0].text)
            assert result=={"echo":"frozen-pass"},result
            res=await down.session.call_tool("ext_skill_read",{"alias":"fixture","file":"SKILL.md"})
            assert res.structuredContent["content"]=="# Original skill\r\n",res
            manager.registry.set_enabled(c.id,False)
            assert "ext_fixture__echo" not in {t.name for t in (await down.session.list_tools()).tools}
        print("FROZEN_EXTERNAL_STDIO_CATALOG_CALL_SKILL_DISABLE_PASS")


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--binary",required=True,type=Path)
    args=p.parse_args()
    binary=args.binary.resolve(strict=True)
    subprocess.run([str(binary),"--package-check"],check=True,timeout=60)
    asyncio.run(check(binary))


if __name__=="__main__":
    main()
