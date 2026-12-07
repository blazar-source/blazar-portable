"""Wizard HTTP key vault: no secret in HTTP, CSRF and consent only."""
import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from portable.wizard import PortableWizardServer, WizardService
from portable import tunnel_runtime_key as vault

class RuntimeVaultHTTPTests(unittest.TestCase):
    def test_exact_input_contract_and_native_prompt_only(self):
        with tempfile.TemporaryDirectory() as d:
            config=Path(d)/"settings.json"
            svc=WizardService(config)
            plan=svc.preview({"topology":"local","enabled_modules":["core"]},None)
            saved=svc.apply(plan["ticket"],"create-portable-local-settings",False)
            original=config.read_bytes()
            server=PortableWizardServer(config)
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            port=server.server_address[1]
            def rpc(route,payload,*,csrf=True,origin=True):
                connection=http.client.HTTPConnection("127.0.0.1",port,timeout=10)
                headers={"Content-Type":"application/json"}
                if csrf:headers["X-Blazar-CSRF"]=server.csrf
                if origin:headers["Origin"]=f"http://127.0.0.1:{port}"
                connection.request("POST",route,body=json.dumps(payload),headers=headers)
                reply=connection.getresponse();code=reply.status
                data=json.loads(reply.read());connection.close()
                return code,data
            try:
                revision=saved["revision"]
                status=rpc("/api/tunnel-key-status",{"revision":revision})
                self.assertEqual(status[0],200)
                if os.name == "nt":
                    self.assertEqual(status[1]["backend"],"Windows DPAPI")
                else:
                    self.assertIn(status[1]["backend"],(None,"Linux Secret Service"))
                self.assertFalse(status[1]["enrolled"])
                self.assertNotIn("key",str(status[1].get("value","")))
                self.assertEqual(rpc("/api/tunnel-key-status",{"revision":revision},csrf=False)[0],403)
                self.assertEqual(rpc("/api/tunnel-key-status",{"revision":revision},origin=False)[0],403)
                self.assertEqual(rpc("/api/tunnel-key-status",{"revision":"stale"})[0],409)
                for bad in (
                    {"revision":revision,"confirmation":vault.CONFIRM_ENROLL,"secret":"fake"},
                    {"revision":revision,"confirmation":vault.CONFIRM_ENROLL,"OPENAI_API_KEY":"fake"},
                    {"revision":revision,"confirmation":vault.CONFIRM_ENROLL,"path":"C:/anything"},
                ):
                    self.assertEqual(rpc("/api/tunnel-key-enroll",bad)[0],409)
                with patch.object(vault,"enroll_from_native_prompt",return_value={
                    "stored":False,"cancelled":True
                }) as ask:
                    code,res=rpc("/api/tunnel-key-enroll",{
                        "revision":revision,"confirmation":vault.CONFIRM_ENROLL})
                    self.assertEqual(code,200)
                    self.assertTrue(res["cancelled"])
                    ask.assert_called_once_with(config,vault.CONFIRM_ENROLL)
                with patch.object(vault,"revoke",return_value={"revoked":True}) as delete:
                    code,res=rpc("/api/tunnel-key-revoke",{
                        "revision":revision,"confirmation":vault.CONFIRM_REVOKE})
                    self.assertEqual(code,200)
                    self.assertTrue(res["revoked"])
                    delete.assert_called_once_with(config,vault.CONFIRM_REVOKE)
                self.assertEqual(config.read_bytes(),original)
                self.assertFalse(vault._storage_path(config).exists())
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)

if __name__=="__main__":
    unittest.main()
