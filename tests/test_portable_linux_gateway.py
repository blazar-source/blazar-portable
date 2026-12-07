"""Disposable signed peer and authenticated HTTP tests. Never contact AM02."""
from __future__ import annotations
import asyncio
import copy
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import tempfile
import threading
from urllib.parse import urlsplit,parse_qs
import unittest
from bridge.server.agent_channel import AgentChannel,ChannelError,PROTOCOL,read_request_body,send_json
from installers.safe_files import private_new_file,InstallError
from portable import linux_module as linux,gateway_module as gw
from portable.settings import DEFAULTS,write,read
from portable.server import build
from portable.wizard import WizardService,WizardError
from starlette.testclient import TestClient

class FixturePeer:
    def __init__(self,secret):
        self.auth=AgentChannel(secret)
        self.peer="blazar-linux-agent";self.files={};self.jobs={};self.calls=[]
        fixture=self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*a):pass
            def do_GET(self):self.dispatch("GET")
            def do_POST(self):self.dispatch("POST")
            def dispatch(self,method):
                try:
                    self._channel_context=fixture.auth.authorize(method,self.path,self.headers)
                    raw=read_request_body(self)
                    fixture.auth.verify_body(self._channel_context,raw)
                except ChannelError:
                    self.send_error(401);return
                u=urlsplit(self.path);target=u.path
                fixture.calls.append((method,target))
                args=json.loads(raw) if raw else {}
                if target=="/health":
                    result={"ok":True,"agent":fixture.peer,"channel":{"protocol":PROTOCOL,"epoch":fixture.auth.epoch}}
                elif target=="/host/status":result={"ok":True,"fixture":True}
                elif target=="/fs/write":
                    fixture.files[args["path"]]=args["content"];result={"ok":True}
                elif target in ("/fs/read","/fs/info"):
                    result={"ok":True,"content":fixture.files.get(parse_qs(u.query)["path"][0],"")}
                elif target=="/fs/list":result={"ok":True,"items":list(fixture.files)}
                elif target=="/job/start":
                    jid=args["job_id"];prior=jid in fixture.jobs;fixture.jobs.setdefault(jid,args)
                    result={"ok":True,"job_id":jid,"idempotent":prior}
                elif target.startswith("/job/"):
                    jid=target.split("/")[2];result={"ok":jid in fixture.jobs,"job":{"state":"finished","id":jid}}
                else:result={"ok":False}
                send_json(self,fixture.auth,200,result)
        self.server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
    def close(self):
        self.server.shutdown();self.server.server_close();self.thread.join(3)
    @property
    def port(self):return self.server.server_port

class LinuxGatewayTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.config=self.root/"settings.json"
        write(self.config,DEFAULTS)
        self.secret=secrets.token_urlsafe(48)
        source=self.root/"synthetic.token";private_new_file(source,(self.secret+"\n").encode())
        linux.import_pairing(self.config,source)
        self.peer=FixturePeer(self.secret);self.addCleanup(self.peer.close)
        self.selection={"topology":"local","enabled_modules":["core","linux-agent"],
            "linux-agent":{"port":self.peer.port,"roots":["/home/test/project"],"allow_commands":True}}

    def configure(self,selection):
        wizard=WizardService(self.config)
        plan=wizard.preview(selection,wizard.state()["revision"])
        wizard.apply(plan["ticket"],"create-portable-local-settings",True)
        return read(self.config)

    def test_linux_hmac_identity_scope_jobs_and_revocation(self):
        chosen=self.configure(self.selection)
        self.assertEqual({t.name for t in asyncio.run(build(chosen).list_tools())},{"portable_status",*linux.TOOLS})
        rt=linux.Runtime(self.config,chosen)
        f="/home/test/project/fixture.txt"
        self.assertTrue(rt.call("status")["fixture"])
        self.assertTrue(rt.call("write",path=f,content="fixture")["ok"])
        self.assertEqual(rt.call("read",path=f)["content"],"fixture")
        self.assertTrue(rt.call("info",path=f)["ok"])
        self.assertTrue(rt.call("list",path="/home/test/project")["ok"])
        n=len(self.peer.calls)
        self.assertFalse(rt.call("read",path="/etc/passwd")["ok"])
        self.assertFalse(rt.call("write",path="/home/test/project/../outside",content="x")["ok"])
        self.assertEqual(len(self.peer.calls),n)
        args={"job_id":"test-job","command":"printf fixture","cwd":"/home/test/project","timeout_s":10}
        first=rt.call("start",**args);again=rt.call("start",**args)
        self.assertTrue(first["ok"],first)
        self.assertTrue(again["idempotent"])
        self.assertEqual(len(self.peer.jobs),1)
        self.assertNotEqual(first["job_id"],"test-job")
        self.assertTrue(rt.call("job_status",job_id="test-job")["ok"])
        self.assertTrue(rt.call("logs",job_id="test-job")["ok"])
        self.peer.peer="blazar-windows-agent"
        n=len(self.peer.calls)
        self.assertFalse(rt.call("status")["ok"])
        self.assertEqual(self.peer.calls[n:],[("GET","/health")])
        write(self.config,DEFAULTS)
        n=len(self.peer.calls)
        self.assertFalse(rt.call("read",path=f)["ok"])
        self.assertEqual(len(self.peer.calls),n)
        self.assertEqual(self.peer.files[f],"fixture")

    def test_gateway_real_http_role_and_revocation(self):
        gw.init(self.config,"viewer","viewer")
        gw.change_client(self.config,"operator","operator")
        tokens={x:(gw.root_path(self.config)/(x+".token")).read_text().strip() for x in ("viewer","operator")}
        self.selection["enabled_modules"]+=["gateway","diagnostics"]
        self.selection["gateway"]={"port":8766,"public_url":"https://bridge.example.com/mcp"}
        chosen=self.configure(self.selection)
        with TestClient(gw.app(self.config,chosen),base_url="https://bridge.example.com") as client:
            def rpc(method,params,role=None,host="bridge.example.com"):
                headers={"Accept":"application/json, text/event-stream","Host":host}
                if role:headers["Authorization"]="Bearer "+tokens[role]
                return client.post("/mcp",headers=headers,json={"jsonrpc":"2.0","id":1,"method":method,"params":params})
            self.assertEqual(rpc("tools/list",{}).status_code,401)
            response=rpc("tools/list",{},"viewer")
            self.assertEqual(response.status_code,200,response.text)
            names={x["name"] for x in response.json()["result"]["tools"]}
            self.assertEqual(names,{"portable_status","portable_diagnostics","gateway_status",*linux.TOOLS})
            self.assertNotEqual(rpc("tools/list",{},"viewer","evil.example").status_code,200)
            args={"name":"linux_file_write","arguments":{"path":"/home/test/project/gateway.txt","content":"fixture"}}
            denied=rpc("tools/call",args,"viewer")
            self.assertTrue(denied.json()["result"]["isError"],denied.text)
            self.assertFalse(self.peer.files)
            allowed=rpc("tools/call",args,"operator")
            self.assertFalse(allowed.json()["result"].get("isError",False),allowed.text)
            self.assertEqual(self.peer.files["/home/test/project/gateway.txt"],"fixture")
            gw.change_client(self.config,"operator")
            self.assertEqual(rpc("tools/list",{},"operator").status_code,401)
            write(self.config,DEFAULTS)
            self.assertEqual(rpc("tools/list",{},"viewer").status_code,503)
        audit=(gw.root_path(self.config)/"audit.jsonl").read_text()
        self.assertNotIn(tokens["viewer"],audit)
        self.assertNotIn(tokens["operator"],audit)
        self.assertNotIn("gateway.txt",audit)
        self.assertIn('"decision": "deny"',audit)
        self.assertIn('"decision": "allow"',audit)

    def test_invalid_pairing_and_command_scope(self):
        with self.assertRaises((InstallError,ValueError)):
            linux.import_pairing(self.config,self.root/"synthetic.token")
        self.selection["linux-agent"]["allow_commands"]=False
        chosen=self.configure(self.selection)
        rt=linux.Runtime(self.config,chosen)
        self.assertFalse(rt.call("start",job_id="a",command="printf x",cwd="/home/test/project",timeout_s=2)["ok"])
        self.assertFalse(rt.call("job_status",job_id="a")["ok"])
        self.assertFalse(self.peer.calls)
        with self.assertRaises(ValueError):gw.validate_config({"port":8766,"public_url":"http://public.example/mcp"})
