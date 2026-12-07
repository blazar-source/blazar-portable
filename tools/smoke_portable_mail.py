"""Real Portable SDK transport with synthetic enrollment; no real mailbox access."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from portable.mail_module import TOOLS
from portable.settings import DEFAULTS,write
from portable.wizard import WizardService

def data(result):
    if result.isError:raise AssertionError(str(result.content))
    return result.structuredContent or json.loads(result.content[0].text)

async def smoke(config,exe):
    env=os.environ.copy();env.pop("BLAZAR_STDIO_ROLE",None)
    params=StdioServerParameters(command=str(exe or sys.executable),
      args=([] if exe else ["-m","portable"])+["--config",str(config),"mcp"],
      cwd=str(exe.parent if exe else ROOT),env=env)
    async with stdio_client(params) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status",*TOOLS}
            async def call(name,**kw):return data(await session.call_tool(name,kw))
            assert (await call("email_list_accounts"))["accounts"]==["fixture"]
            assert not (await call("email_get_email",account="outside",emailId="1"))["ok"]
            assert not (await call("email_list_mailboxes",account="outside"))["ok"]
            write(config,DEFAULTS)
            assert not (await call("email_list_accounts"))["ok"]
            print("MAIL_TRANSPORT_ACCOUNT_SCOPE_REVOCATION_PASS",flush=True)
    async with stdio_client(params) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await session.initialize()
            assert {t.name for t in (await session.list_tools()).tools}=={"portable_status"}
    print("MAIL_CORE_RECONNECT_PASS",flush=True)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--exe",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="blazar-mail-fixture-") as d:
        root=Path(d);provider=root/"email-mcp.exe";provider.write_bytes(b"synthetic non-executable fixture")
        config=root/"settings.json";wizard=WizardService(config)
        plan=wizard.preview({"topology":"local","enabled_modules":["core","mail"],
            "mail":{"exe":str(provider),"accounts":["fixture"]}},None)
        assert plan["tool_count"]==7 and not config.exists()
        wizard.apply(plan["ticket"],"create-portable-local-settings",False)
        asyncio.run(smoke(config,args.exe.resolve() if args.exe else None))
    print("MAIL_FROZEN_TRANSPORT_PASS" if args.exe else "MAIL_SOURCE_TRANSPORT_PASS",flush=True)
if __name__=="__main__":main()
