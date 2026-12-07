"""Secure MCP Tunnel onboarding acceptance: no keys, services or cloud side effects."""
import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from portable.chatgpt_tunnel import prepare_chatgpt_tunnel, TunnelPreparationError
from portable.settings import DEFAULTS
from portable.wizard import PortableWizardServer, WizardError, WizardService

ID = "tunnel_0123456789abcdef0123456789abcdef"
CORE = {"topology": "local", "enabled_modules": ["core"]}

class TunnelPlanTests(unittest.TestCase):
    def launch(self, kind="bundled"):
        return {"kind":kind,"command":r"C:\Portable Test\BLAZAR-Portable.exe","args_prefix":[],"cwd":r"C:\Portable Test"}

    def test_existing_tunnel_plan_and_runtime_key_never_in_output(self):
        plan = prepare_chatgpt_tunnel(
            DEFAULTS, Path(r"C:\Portable Test\settings.json"), self.launch(), ID,
            system="Windows",client_on_path=True
        )
        self.assertEqual(plan["local_tool_call"],"PASS")
        self.assertEqual(plan["model_e2e"],"NOT_RUN")
        self.assertFalse(plan["chatgpt_connected"])
        self.assertFalse(plan["tunnel_connected"])
        self.assertEqual(plan["next_action"],"CONFIGURE_TUNNEL")
        self.assertEqual(plan["tunnel_id"],ID)
        self.assertIn("Plugins",plan["plugin_path"])
        self.assertIn("tunnel-client",plan["profile_commands"]["init"])
        self.assertIn("sample_mcp_stdio_local",plan["profile_commands"]["init"])
        self.assertIn("mcp",plan["profile_commands"]["init"])
        self.assertIn("--explain",plan["profile_commands"]["doctor"])
        self.assertIn("CONTROL_PLANE_API_KEY",plan["secret_handling"])
        result = json.dumps(plan,ensure_ascii=False)
        self.assertNotIn("sk-proj-",result)
        self.assertNotIn("Bearer sk-",result)
        self.assertNotIn("OPENAI_ADMIN_KEY",result)

    def test_not_frozen_and_binary_missing_are_not_claimed_connected(self):
        a=prepare_chatgpt_tunnel(DEFAULTS,Path("settings.json"),self.launch("source"),ID,system="Windows",client_on_path=True)
        self.assertEqual(a["next_action"],"INSTALL_PORTABLE")
        self.assertIsNone(a["profile_commands"])
        b=prepare_chatgpt_tunnel(DEFAULTS,Path("settings.json"),self.launch(),ID,system="Linux",client_on_path=False)
        self.assertEqual(b["next_action"],"INSTALL_TUNNEL_CLIENT")
        self.assertIn("doctor --profile",b["profile_commands"]["doctor"])
        self.assertNotIn("'& ",b["profile_commands"]["init"])

    def test_rejects_bad_ids_and_permissions(self):
        for value in (None,False,{}, "", "http://localhost:7000", "tunnel_1",
                      "tunnel_"+"x"*200, ID+"; rm -rf /", ID+"\nsecond",
                      "sk-proj-examplesecretAAAAAAA", "tunnel_abc/defgh12345678"):
            with self.subTest(value=str(value)[:40]):
                with self.assertRaises(TunnelPreparationError):
                    prepare_chatgpt_tunnel(DEFAULTS,Path("settings.json"),self.launch(),value,system="Windows",client_on_path=True)
        with self.assertRaises(TunnelPreparationError):
            prepare_chatgpt_tunnel({"enabled_modules":[]},Path("settings.json"),self.launch(),ID,system="Windows",client_on_path=True)

    def test_wizard_requires_revision_and_saved_settings(self):
        with tempfile.TemporaryDirectory() as d:
            config=Path(d)/"settings.json"
            service=WizardService(config)
            with self.assertRaises(WizardError):
                service.prepare_chatgpt(None,ID)
            plan=service.preview(CORE,None)
            installed=service.apply(plan["ticket"],"create-portable-local-settings",False)
            with self.assertRaises(WizardError):
                service.prepare_chatgpt(None,ID)
            with patch("portable.wizard.client_launch",return_value=self.launch()):
                result=service.prepare_chatgpt(installed["revision"],ID)
            self.assertEqual(result["local_tool_call"],"PASS")
            self.assertFalse(result["chatgpt_connected"])
            self.assertEqual(result["model_e2e"],"NOT_RUN")
            self.assertEqual(service.verify()["tool_count"],1)

class TunnelHTTPTests(unittest.TestCase):
    def test_http_does_not_accept_credentials_and_requires_csrf(self):
        with tempfile.TemporaryDirectory() as d:
            server=PortableWizardServer(Path(d)/"config.json")
            worker=threading.Thread(target=server.serve_forever,daemon=True)
            worker.start()
            try:
                port=server.server_address[1]
                def call(payload, origin=True, csrf=True):
                    c=http.client.HTTPConnection("127.0.0.1",port,timeout=10)
                    headers={"Content-Type":"application/json"}
                    if origin:headers["Origin"]=f"http://127.0.0.1:{port}"
                    if csrf:headers["X-Blazar-CSRF"]=server.csrf
                    c.request("POST","/api/chatgpt-prepare",body=json.dumps(payload),headers=headers)
                    r=c.getresponse();data=json.loads(r.read());status=r.status;c.close()
                    return status,data
                self.assertEqual(call({"revision":None,"tunnel_id":ID},csrf=False)[0],403)
                self.assertEqual(call({"revision":None,"tunnel_id":ID},origin=False)[0],403)
                self.assertEqual(call({"revision":None,"tunnel_id":ID})[0],409)
                obj={"revision":None,"tunnel_id":ID,"CONTROL_PLANE_API_KEY":"fake"}
                self.assertEqual(call(obj)[0],409)
                self.assertFalse(Path(d,"config.json").exists())
            finally:
                server.shutdown();server.server_close();worker.join(timeout=3)

if __name__=="__main__":
    unittest.main()
