import asyncio
import copy
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from contextlib import asynccontextmanager

import httpx
import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult, TextContent

from portable.external_manager import open_manager, discover_offer
from portable.external_mcp import local_session, remote_session
from portable.settings import DEFAULTS,write
from portable import gateway_module as gw
from portable.wizard import PortableWizardServer


@asynccontextmanager
async def serving(app):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        sock.listen()
        port=sock.getsockname()[1]
        server=uvicorn.Server(uvicorn.Config(app,log_level="critical",lifespan="on",
                timeout_graceful_shutdown=2))
        task=asyncio.create_task(server.serve(sockets=[sock]))
        try:
            for _ in range(120):
                if server.started: break
                if task.done(): raise RuntimeError("Fixture server stopped")
                await asyncio.sleep(.025)
            if not server.started: raise RuntimeError("Fixture server not ready")
            yield f"http://127.0.0.1:{port}/mcp"
        finally:
            server.should_exit=True
            await asyncio.wait_for(task,timeout=10)


class ManagerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.config=self.root/"settings.json"
        write(self.config,DEFAULTS)
        self.manager=open_manager(self.config,create=True)
        self.up=FastMCP("upstream",json_response=True,stateless_http=True,log_level="ERROR")
        self.calls=[]
        self.app=self.up.streamable_http_app()

        @self.up.tool()
        def echo(value:str)->dict:
            self.calls.append(value)
            return {"echo":value}

    async def test_real_stdio_downstream_schema_skill_disable(self):
        async with serving(self.app) as url:
            c=self.manager.registry.add(alias="fixture",endpoint=url,auth="none")
            self.assertEqual(await self.manager.refresh(c.id),1)
            package=self.root/"skill"
            package.mkdir()
            (package/"references").mkdir()
            (package/"SKILL.md").write_bytes(b"# Original\r\n")
            raw=b"# Complete reference\r\n"
            (package/"references"/"ref.md").write_bytes(raw)
            self.assertEqual(self.manager.attach_skill(c.id,package),2)
            args=["-m","portable","--config",str(self.config),"mcp"]
            cwd=Path(__file__).resolve().parents[1]
            async with local_session("down",Path(sys.executable),args,
                    cwd=cwd,env={"BLAZAR_STDIO_ROLE":"operator"},timeout=15) as down:
                tools={t.name:t for t in (await down.session.list_tools()).tools}
                self.assertIn("portable_status",tools)
                self.assertIn("ext_fixture__echo",tools)
                self.assertIn("ext_skill_read",tools)
                self.assertEqual(tools["ext_fixture__echo"].inputSchema,
                                 self.manager.snapshot(c)["ext_fixture__echo"].inputSchema)
                r=await down.session.call_tool("ext_fixture__echo",{"value":"stdio-e2e"})
                self.assertFalse(r.isError,r)
                data=r.structuredContent if r.structuredContent is not None else json.loads(r.content[0].text)
                self.assertEqual(data,{"echo":"stdio-e2e"})
                self.assertEqual(self.calls,["stdio-e2e"])
                bad=await down.session.call_tool("ext_fixture__echo",{"value":12})
                self.assertTrue(bad.isError)
                self.assertEqual(self.calls,["stdio-e2e"])
                skill=await down.session.call_tool("ext_skill_read",{"alias":"fixture","file":"references/ref.md"})
                self.assertEqual(skill.structuredContent["content"].encode(),raw)
                (package/"references"/"ref.md").write_text("changed")
                changed=await down.session.call_tool("ext_skill_read",{"alias":"fixture","file":"references/ref.md"})
                self.assertTrue(changed.isError)
                self.manager.registry.set_enabled(c.id,False)
                self.assertNotIn("ext_fixture__echo",{t.name for t in (await down.session.list_tools()).tools})
                denied=await down.session.call_tool("ext_fixture__echo",{"value":"disabled"})
                self.assertTrue(denied.isError)
                self.assertEqual(self.calls,["stdio-e2e"])
            self.manager.remove(c.id)
            self.assertEqual(self.manager.registry.list(),())

    async def test_actual_authenticated_gateway_operator_and_viewer(self):
        settings=copy.deepcopy(DEFAULTS)
        settings["enabled_modules"].append("gateway")
        settings["permissions"]["gateway"]={"port":19841,"public_url":""}
        write(self.config,settings)
        op=gw.init(self.config,"owner","operator")
        viewer=gw.change_client(self.config,"viewer",role="viewer")
        op_token=Path(op["credential_file"]).read_text().strip()
        viewer_token=Path(viewer["credential_file"]).read_text().strip()
        async with serving(self.app) as upstream:
            c=self.manager.registry.add(alias="fixture",endpoint=upstream,auth="none")
            await self.manager.refresh(c.id)
            async with serving(gw.app(self.config,settings)) as endpoint:
                async with remote_session("down",endpoint,headers={"Authorization":"Bearer "+op_token},timeout=15) as down:
                    tools={t.name for t in (await down.session.list_tools()).tools}
                    self.assertIn("ext_fixture__echo",tools)
                    r=await down.session.call_tool("ext_fixture__echo",{"value":"gateway-e2e"})
                    self.assertFalse(r.isError,r)
                async with remote_session("view",endpoint,headers={"Authorization":"Bearer "+viewer_token},timeout=15) as down:
                    tools={t.name for t in (await down.session.list_tools()).tools}
                    self.assertNotIn("ext_fixture__echo",tools)
                    r=await down.session.call_tool("ext_fixture__echo",{"value":"viewer"})
                    self.assertTrue(r.isError)
                self.assertEqual(self.calls,["gateway-e2e"])
                # Live schema change does not cause a stale call to execute.
                self.up.remove_tool("echo")
                @self.up.tool(name="echo")
                def changed(other:int)->dict:
                    self.calls.append("unexpected")
                    return {"other":other}
                async with remote_session("down",endpoint,headers={"Authorization":"Bearer "+op_token},timeout=15) as down:
                    r=await down.session.call_tool("ext_fixture__echo",{"value":"stale"})
                    self.assertTrue(r.isError)
                self.assertEqual(self.calls,["gateway-e2e"])
                self.assertEqual(await self.manager.refresh(c.id),1)
                async with remote_session("down",endpoint,headers={"Authorization":"Bearer "+op_token},timeout=15) as down:
                    tools={t.name:t for t in (await down.session.list_tools()).tools}
                    self.assertIn("other",tools["ext_fixture__echo"].inputSchema["properties"])

    async def test_durable_invocation_actual_stdio_http_and_restart(self):
        from pydantic import BaseModel
        class ProviderTask(BaseModel):
            task_id: str
        @self.up.tool()
        def create(value:str)->ProviderTask:
            self.calls.append(value)
            return ProviderTask(task_id="fixture-task-42")
        settings=copy.deepcopy(DEFAULTS)
        settings["enabled_modules"].append("gateway")
        settings["permissions"]["gateway"]={"port":19841,"public_url":""}
        write(self.config,settings)
        op=gw.init(self.config,"owner","operator")
        viewer=gw.change_client(self.config,"viewer",role="viewer")
        op_token=Path(op["credential_file"]).read_text().strip()
        viewer_token=Path(viewer["credential_file"]).read_text().strip()
        jid="a"*32
        request={"job_id":jid,"name":"ext_fixture__create","arguments":{"value":"one-paid-fixture"},"task_id_field":"task_id"}
        async with serving(self.app) as upstream:
            c=self.manager.registry.add(alias="fixture",endpoint=upstream,auth="none")
            self.assertEqual(await self.manager.refresh(c.id),2)
            argv=["-m","portable","--config",str(self.config),"mcp"]
            cwd=Path(__file__).resolve().parents[1]
            async with local_session("down",Path(sys.executable),argv,cwd=cwd,
                    env={"BLAZAR_STDIO_ROLE":"operator"},timeout=15) as down:
                published={t.name:t for t in (await down.session.list_tools()).tools}
                self.assertTrue({"ext_job_submit","ext_job_status","ext_job_list"}<=published.keys())
                self.assertEqual(published["ext_fixture__create"].inputSchema,self.manager.snapshot(c)["ext_fixture__create"].inputSchema)
                r=await down.session.call_tool("ext_job_submit",request)
                self.assertFalse(r.isError,r)
                self.assertEqual(r.structuredContent["receipt"]["provider_task_id"],"fixture-task-42")
                self.assertIsNone(r.structuredContent["receipt"]["provider_task_complete"])
            # The first actual STDIO process has exited. A new gateway worker
            # reads its durable record rather than replaying provider creation.
            async with serving(gw.app(self.config,settings)) as endpoint:
                async with remote_session("down",endpoint,headers={"Authorization":"Bearer "+op_token},timeout=15) as down:
                    r=await down.session.call_tool("ext_job_status",{"job_id":jid})
                    self.assertFalse(r.isError,r)
                    self.assertEqual(r.structuredContent["provider_task_id"],"fixture-task-42")
                    dup=await down.session.call_tool("ext_job_submit",request)
                    self.assertFalse(dup.isError,dup)
                    self.assertTrue(dup.structuredContent["duplicate"])
                    rows=await down.session.call_tool("ext_job_list",{})
                    self.assertEqual(len(rows.structuredContent["jobs"]),1)
                    self.assertEqual(self.calls,["one-paid-fixture"])
                    ordinary=await down.session.call_tool("ext_fixture__echo",{"value":"unchanged"})
                    self.assertFalse(ordinary.isError,ordinary)
                    data=ordinary.structuredContent if ordinary.structuredContent is not None else json.loads(ordinary.content[0].text)
                    self.assertEqual(data,{"echo":"unchanged"})
                    self.manager.registry.set_enabled(c.id,False)
                    names={t.name for t in (await down.session.list_tools()).tools}
                    self.assertIn("ext_job_status",names)
                    self.assertNotIn("ext_job_submit",names)
                    self.assertFalse((await down.session.call_tool("ext_job_status",{"job_id":jid})).isError)
                async with remote_session("view",endpoint,headers={"Authorization":"Bearer "+viewer_token},timeout=15) as down:
                    self.assertFalse({t.name for t in (await down.session.list_tools()).tools}&{"ext_job_submit","ext_job_status","ext_job_list"})
                    for name,args in [("ext_job_submit",request),("ext_job_status",{"job_id":jid}),("ext_job_list",{})]:
                        self.assertTrue((await down.session.call_tool(name,args)).isError)
            self.assertEqual(self.calls,["one-paid-fixture","unchanged"])

    async def test_real_requester_crash_preserves_unknown_and_does_not_replay(self):
        from pydantic import BaseModel
        from agents.windows.tunnel_process import OwnedProcess
        from portable.external_jobs import Journal, submit
        class ProviderTask(BaseModel):
            task_id: str
        received=asyncio.Event();release=asyncio.Event()
        @self.up.tool()
        async def create(value:str)->ProviderTask:
            self.calls.append(value);received.set()
            await release.wait()
            return ProviderTask(task_id="fixture-lost-response")
        jid="b"*32;name="ext_fixture__create";args={"value":"once-before-crash"}
        async with serving(self.app) as upstream:
            c=self.manager.registry.add(alias="fixture",endpoint=upstream,auth="none")
            await self.manager.refresh(c.id)
            code=("import asyncio,sys,json\n"
                  "from pathlib import Path\n"
                  "from portable.external_manager import open_manager\n"
                  "from portable.external_jobs import submit\n"
                  "m=open_manager(Path(sys.argv[1]))\n"
                  "asyncio.run(submit(m,sys.argv[2],sys.argv[3],json.loads(sys.argv[4]),'task_id'))\n")
            cwd=Path(__file__).resolve().parents[1]
            child=OwnedProcess([sys.executable,"-c",code,str(self.config),jid,name,json.dumps(args)],cwd=str(cwd))
            try:
                await asyncio.wait_for(received.wait(),12)
                j=Journal(self.manager.registry.path.parent,jid)
                self.assertEqual(j.read()[1]["state"],"dispatching")
                # Only this disposable requester tree is killed; the local
                # upstream remains alive and has received exactly one call.
                child.terminate()
                if os.name=="nt":self.assertEqual(child.active_count(),0)
                release.set()
                result=await submit(open_manager(self.config),jid,name,args,"task_id")
                self.assertTrue(result.isError)
                self.assertEqual(result.structuredContent["receipt"]["state"],"outcome_unknown")
                self.assertTrue(result.structuredContent["duplicate"])
                self.assertEqual(self.calls,["once-before-crash"])
            finally:
                release.set();child.close()

    async def test_real_wizard_owner_api(self):
        server=PortableWizardServer(self.config,0)
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.05},daemon=True)
        thread.start()
        base=f"http://127.0.0.1:{server.server_port}"
        try:
            async with serving(self.app) as upstream:
                async with httpx.AsyncClient(base_url=base,timeout=15) as http:
                    page=await http.get("/external")
                    self.assertEqual(page.status_code,200)
                    self.assertIn("ext-add",page.text)
                    self.assertEqual((await http.get("/external.js")).status_code,200)
                    state=(await http.get("/api/external/state")).json()
                    self.assertTrue(state["configured"])
                    self.assertEqual(state["connections"],[])
                    payload={"confirm":"add","alias":"fixture","endpoint":upstream,"auth":"none"}
                    self.assertEqual((await http.post("/api/external/add",json=payload)).status_code,403)
                    headers={"Origin":base,"X-Blazar-CSRF":state["csrf"]}
                    result=await http.post("/api/external/add",json=payload,headers=headers)
                    self.assertEqual(result.status_code,200,result.text)
                    identity=result.json()["id"]
                    result=await http.post("/api/external/refresh",json={"confirm":"refresh","id":identity},headers=headers)
                    self.assertEqual(result.status_code,200,result.text)
                    self.assertEqual(result.json()["tool_count"],1)
                    state=(await http.get("/api/external/state")).json()
                    self.assertEqual(len(state["connections"][0]["tools"]),1)
                    result=await http.post("/api/external/remove",json={"confirm":"remove","id":identity},headers=headers)
                    self.assertEqual(result.status_code,200,result.text)
                    self.assertEqual((await http.get("/api/external/state")).json()["connections"],[])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)

    async def test_wizard_oauth_link_reload_callback_and_cancel(self):
        from test_portable_external_oauth import Fixture,RESOURCE,ISSUER,PRM,ASM
        from test_portable_external_connections import MemoryVault
        from portable.external_manager import Manager
        from urllib.parse import parse_qs,urlsplit,urlencode
        fixture=Fixture()
        manager=Manager(self.manager.registry,MemoryVault())
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        c=manager.registry.add(alias="oauth-fixture",endpoint=RESOURCE,auth="oauth",issuer=ISSUER,
                resource_metadata=PRM,authorization_metadata=ASM,callback_port=port,
                scopes=("asset:read","task:read"))
        server=PortableWizardServer(self.config,0)
        server.external_flows.transport=httpx.MockTransport(fixture.request)
        server.external_flows.timeout=6
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.05},daemon=True)
        thread.start()
        base=f"http://127.0.0.1:{server.server_port}"
        try:
            with patch("portable.external_flow.external_backend",return_value="fixture"), \
                 patch("portable.external_flow.open_manager",return_value=manager), \
                 patch("portable.external_ui.open_manager",return_value=manager):
                async with httpx.AsyncClient(base_url=base,timeout=10) as http:
                    initial=(await http.get("/api/external/state")).json()
                    headers={"Origin":base,"X-Blazar-CSRF":initial["csrf"]}
                    async def action(name):
                        res=await http.post("/api/external/"+name,
                            json={"id":c.id,"confirm":name},headers=headers)
                        self.assertEqual(res.status_code,200,res.text)
                        return res.json()
                    async def wait_state(state):
                        for _ in range(120):
                            data=(await http.get("/api/external/state")).json()
                            flow=data["flows"].get(c.id,{})
                            if flow.get("state")==state:return flow
                            if flow.get("state")=="failed":self.fail(str(flow.get("error")))
                            await asyncio.sleep(.05)
                        self.fail("Flow did not reach "+state)
                    first=await action("authorize-start")
                    link=await wait_state("browser")
                    repeated=await action("authorize-start")
                    self.assertEqual(first["flow"],repeated["flow"])
                    # Reload page during consent; same link/flow survives.
                    self.assertEqual((await http.get("/external")).status_code,200)
                    self.assertEqual((await wait_state("browser"))["url"],link["url"])
                    fixture.params=parse_qs(urlsplit(link["url"]).query)
                    redirect=fixture.params["redirect_uri"][0]
                    params=urlencode({"state":fixture.params["state"][0],"code":"fixture-code"})
                    async with httpx.AsyncClient(timeout=5) as callback:
                        self.assertEqual((await callback.get(redirect+"?"+params)).status_code,200)
                    done=await wait_state("authorized")
                    self.assertIsNone(done["url"])
                    self.assertTrue(manager.oauth.status(c.id)["token_present"])
                    await action("authorize-start")
                    await wait_state("browser")
                    await action("authorize-cancel")
                    await wait_state("cancelled")
                    self.assertTrue(manager.oauth.status(c.id)["token_present"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)
