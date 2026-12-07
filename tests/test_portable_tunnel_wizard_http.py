"""HTTP acceptance: explicit tunnel-client install, no secrets and no real UAC."""
import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from portable.wizard import PortableWizardServer, WizardService
from portable import tunnel_client_install as t
from portable import system_tunnel_uac as uac

class TunnelWizardHTTPTests(unittest.TestCase):
    def test_exact_contract_reuses_config_and_never_asks_for_secret(self):
        with tempfile.TemporaryDirectory() as d:
            config=Path(d)/"settings.json"
            service=WizardService(config)
            plan=service.preview({"topology":"local","enabled_modules":["core"]},None)
            installed=service.apply(plan["ticket"],"create-portable-local-settings",False)
            original=config.read_bytes()
            server=PortableWizardServer(config)
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            port=server.server_address[1]
            def rpc(endpoint,payload,*,csrf=True,origin=True):
                con=http.client.HTTPConnection("127.0.0.1",port,timeout=12)
                headers={"Content-Type":"application/json"}
                if csrf:headers["X-Blazar-CSRF"]=server.csrf
                if origin:headers["Origin"]=f"http://127.0.0.1:{port}"
                con.request("POST",endpoint,body=json.dumps(payload),headers=headers)
                answer=con.getresponse();data=json.loads(answer.read());code=answer.status
                con.close();return code,data
            try:
                revision=installed["revision"]
                status,data=rpc("/api/tunnel-client-status",{"revision":revision})
                self.assertEqual(status,200)
                self.assertIn(data["state"],("MISSING","PATH","MANAGED","UNSUPPORTED"))
                self.assertEqual(rpc("/api/tunnel-client-status",{"revision":revision},csrf=False)[0],403)
                self.assertEqual(rpc("/api/tunnel-client-status",{"revision":revision},origin=False)[0],403)
                self.assertEqual(rpc("/api/tunnel-client-status",{"revision":"stale"})[0],409)
                self.assertEqual(rpc("/api/tunnel-client-install",{
                    "revision":revision,"scope":"user","confirmation":t.CONFIRM_INSTALL,
                    "CONTROL_PLANE_API_KEY":"fake-and-should-be-rejected"})[0],409)
                self.assertEqual(rpc("/api/tunnel-client-install",{
                    "revision":revision,"scope":"admin-shell","confirmation":t.CONFIRM_INSTALL})[0],409)
                self.assertEqual(rpc("/api/tunnel-client-install",{
                    "revision":"stale","scope":"user","confirmation":t.CONFIRM_INSTALL})[0],409)
                expected={"state":"MANAGED","installed":True,"scope":"user",
                          "version":"v0.0.21","changed":True}
                with patch.object(t,"install_tunnel_client",return_value=expected) as mock:
                    code,res=rpc("/api/tunnel-client-install",{
                        "revision":revision,"scope":"user","confirmation":t.CONFIRM_INSTALL})
                    self.assertEqual(code,200)
                    self.assertEqual(res["state"],"MANAGED")
                    mock.assert_called_once_with(config,t.CONFIRM_INSTALL)
                with patch.object(t,"install_tunnel_client",side_effect=PermissionError("access denied")):
                    code,denied=rpc("/api/tunnel-client-install",{
                        "revision":revision,"scope":"user","confirmation":t.CONFIRM_INSTALL})
                    self.assertEqual(code,200)
                    self.assertEqual(denied["state"],"admin_required")
                    self.assertTrue(denied["needs_uac"])
                    self.assertFalse(denied["installed"])
                # The browser cannot supply arbitrary admin commands/paths.
                system={"state":"cancelled","ok":False,"scope":"system","admin_required":True}
                with patch.object(uac,"request_system_install",return_value=system) as mock:
                    code,res=rpc("/api/tunnel-client-install",{
                        "revision":revision,"scope":"system","confirmation":uac.CONFIRM_SYSTEM})
                    self.assertEqual(code,200)
                    self.assertEqual(res["state"],"cancelled")
                    mock.assert_called_once()
                self.assertEqual(config.read_bytes(),original)
            finally:
                server.shutdown();server.server_close();thread.join(timeout=3)

if __name__=="__main__":unittest.main()
