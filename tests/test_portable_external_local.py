import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from portable.external_connections import Registry
from portable.external_local import descriptor,set_env,environment
from portable.external_manager import Manager
from portable.external_mcp import local_session
from portable.external_ui import dispatch
from portable.settings import write,DEFAULTS
from test_portable_external_connections import MemoryVault


SCRIPT="""
from mcp.server.fastmcp import FastMCP
import os
m=FastMCP("fixture",log_level="ERROR")
@m.tool()
def echo(value: str) -> dict:
    return {"echo":value,"env_ok":os.environ.get("FIXTURE_LABEL")=="fixture-only"}
m.run()
"""


class LocalManagerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.config=self.root/"settings.json"
        write(self.config,DEFAULTS)
        self.registry=Registry(self.root/"connections.json")
        self.vault=MemoryVault()
        self.manager=Manager(self.registry,self.vault)
        self.script=self.root/"server.py"
        self.script.write_text(SCRIPT,encoding="utf-8")
        self.program=str(Path(sys.executable).absolute())
        self.fields=descriptor(self.program,[self.script.name],str(self.root),[],["FIXTURE_LABEL"])

    async def test_native_stdio_enrollment_and_review(self):
        c=self.registry.add(alias="fixture",endpoint="",auth="none",transport="stdio",**self.fields)
        self.assertEqual(Registry(self.registry.path).get(c.id),c)
        self.assertEqual(len(c.files),2)
        set_env(self.registry,c.id,self.vault,"FIXTURE_LABEL","fixture-only")
        self.assertNotIn(b"fixture-only",self.registry.path.read_bytes())
        self.assertEqual(await self.manager.refresh(c.id),1)
        result=await self.manager.call("ext_fixture__echo",{"value":"local"})
        self.assertFalse(result.isError,result)
        data=result.structuredContent if result.structuredContent is not None else json.loads(result.content[0].text)
        self.assertEqual(data,{"echo":"local","env_ok":True})
        self.script.write_text(SCRIPT+"\n# reviewed update\n",encoding="utf-8")
        self.assertFalse(self.manager.status()[0]["launch_verified"])
        self.assertTrue((await self.manager.call("ext_fixture__echo",{"value":"blocked"})).isError)
        updated=self.registry.review_local(c.id)
        self.assertNotEqual(c.files,updated.files)
        self.assertEqual(self.registry.binding(c),self.registry.binding(updated))
        self.assertEqual(environment(self.registry,updated,self.vault),{"FIXTURE_LABEL":"fixture-only"})
        self.assertEqual(self.manager.list_published(),{})
        self.assertEqual(await self.manager.refresh(c.id),1)
        self.assertFalse((await self.manager.call("ext_fixture__echo",{"value":"new"})).isError)
        self.manager.remove(c.id)
        # A pooled STDIO child is closed asynchronously; await it before the
        # temporary working directory is removed.
        await self.manager.close_all()
        self.assertEqual(self.registry.list(),())
        self.assertFalse(self.vault.data)

    async def test_full_downstream_stdio_to_local_stdio(self):
        from portable.external_manager import open_manager
        manager=open_manager(self.config,create=True)
        fields=descriptor(self.program,[str(self.script)],str(self.root),[],[])
        c=manager.registry.add(alias="local",endpoint="",auth="none",transport="stdio",**fields)
        await manager.refresh(c.id)
        args=["-m","portable","--config",str(self.config),"mcp"]
        cwd=Path(__file__).resolve().parents[1]
        async with local_session("down",Path(sys.executable),args,
                cwd=cwd,env={"BLAZAR_STDIO_ROLE":"operator"},timeout=15) as down:
            tools={t.name:t for t in (await down.session.list_tools()).tools}
            self.assertIn("portable_status",tools)
            self.assertIn("ext_local__echo",tools)
            result=await down.session.call_tool("ext_local__echo",{"value":"end-to-end"})
            self.assertFalse(result.isError,result)
            data=result.structuredContent if result.structuredContent is not None else json.loads(result.content[0].text)
            self.assertEqual(data,{"echo":"end-to-end","env_ok":False})
            manager.registry.set_enabled(c.id,False)
            self.assertNotIn("ext_local__echo",{t.name for t in (await down.session.list_tools()).tools})

    def test_owner_ui_registration_requires_explicit_confirmation(self):
        payload={"confirm":"add-stdio","alias":"local","program":self.program,
                 "argv":[self.script.name],"cwd":str(self.root),"review_files":[],"env_names":["FIXTURE_LABEL"]}
        with patch("portable.external_ui.open_manager",return_value=self.manager), \
             patch("portable.external_ui.external_backend",return_value="fixture"):
            with self.assertRaises(ValueError):
                dispatch(self.config,"add-stdio",{**payload,"confirm":"wrong"})
            res=dispatch(self.config,"add-stdio",payload)
            c=self.registry.get(res["id"])
            self.assertEqual(c.transport,"stdio")
            dispatch(self.config,"set-stdio-env",{"confirm":"set-stdio-env","id":c.id,
                      "name":"FIXTURE_LABEL"},prompt=lambda:"fixture-only")
            self.assertEqual(environment(self.registry,c,self.vault),{"FIXTURE_LABEL":"fixture-only"})
            self.assertNotIn(b"fixture-only",self.registry.path.read_bytes())

    def test_legacy_http_record_binding_unchanged(self):
        c=self.registry.add(alias="remote",endpoint="https://example.com/mcp",auth="none")
        import os
        expected=hashlib.sha256(json.dumps([os.path.normcase(str(self.registry.path)),c.id,c.endpoint,c.auth,c.issuer],
                     separators=(",",":")).encode()).hexdigest()
        self.assertEqual(self.registry.binding(c),expected)
        from portable.external_connections import Connection
        old={"id":c.id,"alias":c.alias,"endpoint":c.endpoint,"auth":"none",
             "issuer":None,"resource_metadata":None,"authorization_metadata":None,
             "callback_port":19741,"scopes":[],"header":None,"enabled":True}
        self.assertEqual(Connection.from_record(old),c)
