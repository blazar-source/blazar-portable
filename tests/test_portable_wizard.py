"""Portable GUI acceptance: real local HTTP, preview, consent and settings only."""

from __future__ import annotations

import http.client
import os
from unittest.mock import patch
import json
from pathlib import Path
import tempfile
import threading
import unittest

from portable.settings import read
from portable.wizard import PortableWizardServer, WizardError, WizardService


CORE = {"topology": "local", "enabled_modules": ["core"]}
WITH_DIAGNOSTICS = {"topology": "local", "enabled_modules": ["core", "diagnostics"]}
CONFIRM = "create-portable-local-settings"


class WizardServiceTests(unittest.TestCase):
    def test_existing_install_resumes_without_writing_settings_or_vault(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "portable" / "settings.json"
            service = WizardService(config)
            self.assertIsNone(service.state()["existing_install"])
            plan = service.preview(CORE, None)
            service.apply(plan["ticket"], CONFIRM, False)
            saved = config.read_bytes()
            # Simulate closing the wizard and reopening with the same config.
            reopened = WizardService(config)
            result = reopened.state()
            existing = result["existing_install"]
            self.assertTrue(result["configured"])
            self.assertTrue(existing["installed"])
            self.assertTrue(existing["unchanged"])
            self.assertEqual(existing["modules"], ["core"])
            self.assertEqual(existing["tools"], ["portable_status"])
            self.assertEqual(existing["config_path"], str(config))
            self.assertEqual(existing["model_e2e"], "NOT_RUN")
            self.assertNotIn("api_key", json.dumps(existing).lower())
            self.assertIsNone(reopened.pending)
            self.assertEqual(config.read_bytes(), saved, "viewing must not save settings")
            self.assertEqual(sorted(config.parent.iterdir()), [config], "no profile or vault files on read")

    def test_resume_restores_only_owner_authenticated_tunnel_id(self):
        from portable import tunnel_lifecycle as life
        tid="tunnel_0123456789abcdef0123456789abcdef"
        with tempfile.TemporaryDirectory() as temp:
            config=Path(temp)/"portable"/"settings.json"
            service=WizardService(config)
            first=service.preview(CORE,None)
            service.apply(first["ticket"],CONFIRM,False)
            self.assertIsNone(service.state()["saved_tunnel_id"])
            original=config.read_bytes()
            root=life.profile_directory(config).parent
            life._ensure_root(root)
            life._write(root,"profile.json",{"binding":{
                "config":str(config.absolute()),"tunnel_id":tid}})
            resumed=WizardService(config).state()
            self.assertTrue(resumed["existing_install"]["installed"])
            self.assertEqual(resumed["saved_tunnel_id"],tid)
            self.assertEqual(original,config.read_bytes())
            self.assertNotIn("receipt.key",json.dumps(resumed))
            # Failing HMAC or a foreign profile does not make the wizard fail.
            receipt=root/"profile.json"
            data=json.loads(receipt.read_text())
            data["data"]["binding"]["tunnel_id"]="tunnel_broken_not_authorized"
            receipt.write_text(json.dumps(data))
            after=WizardService(config).state()
            self.assertIsNone(after["saved_tunnel_id"])
            self.assertEqual(original,config.read_bytes())

    def test_first_install_and_optional_module_change(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "portable" / "settings.json"
            service = WizardService(config)
            state = service.state()
            self.assertFalse(state["configured"])
            before = service.preview(CORE, None)
            self.assertFalse(config.exists(), "preview must not create files")
            self.assertEqual(before["tools"], ["portable_status"])
            with self.assertRaises(WizardError):
                service.apply(before["ticket"], "no-consent", False)
            self.assertFalse(config.exists())
            approved = service.preview(CORE, None)
            applied = service.apply(approved["ticket"], CONFIRM, False)
            self.assertTrue(applied["installed"])
            self.assertEqual(read(config)["enabled_modules"], ["core"])
            self.assertEqual(service.verify()["tool_count"], 1)
            current = service.state()
            next_plan = service.preview(WITH_DIAGNOSTICS, current["revision"])
            self.assertTrue(next_plan["replaces_settings"])
            with self.assertRaises(WizardError):
                service.apply(next_plan["ticket"], CONFIRM, False)
            self.assertEqual(read(config)["enabled_modules"], ["core"])
            next_plan = service.preview(WITH_DIAGNOSTICS, service.state()["revision"])
            self.assertEqual(service.apply(next_plan["ticket"], CONFIRM, True)["tools"],
                             ["portable_diagnostics", "portable_status"])
            self.assertEqual(service.verify()["tool_count"], 2)

    def test_rejected_modules_stale_revision_and_ticket(self):
        with tempfile.TemporaryDirectory() as temp:
            service = WizardService(Path(temp) / "settings.json")
            for invalid in ({"topology": "vps", "enabled_modules": ["core"]},
                            {"topology": "local", "enabled_modules": ["core", "telegram"]},
                            {"topology": "local", "enabled_modules": ["diagnostics"]}):
                with self.assertRaises(WizardError):
                    service.preview(invalid, None)
            initial = service.preview(CORE, None)
            with self.assertRaises(WizardError):
                service.apply("wrong-ticket", CONFIRM, False)
            with self.assertRaises(WizardError):
                service.apply(initial["ticket"], CONFIRM, False)
            initial = service.preview(CORE, None)
            service.apply(initial["ticket"], CONFIRM, False)
            with self.assertRaises(WizardError):
                service.preview(WITH_DIAGNOSTICS, None)

    @unittest.skipUnless(os.name == "nt", "Windows Chrome enrollment")
    def test_chrome_enrollment_is_explicit_and_revision_bound(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "settings.json"
            service = WizardService(config)
            self.assertFalse(service.state()["configured"])
            self.assertFalse(config.exists())
            with patch("portable.chrome_native.setup", return_value={"ok": True, "extension_folder": "fixture"}) as setup:
                with self.assertRaises(WizardError):
                    service.connect_chrome(None)
                core = service.preview(CORE, None)
                applied = service.apply(core["ticket"], CONFIRM, False)
                with self.assertRaises(WizardError):
                    service.connect_chrome(applied["revision"])
                chrome = service.preview({"topology":"local","enabled_modules":["core","chrome"]}, applied["revision"])
                accepted = service.apply(chrome["ticket"], CONFIRM, True)
                setup.assert_not_called()
                with self.assertRaises(WizardError):
                    service.connect_chrome(applied["revision"])
                self.assertEqual(service.connect_chrome(accepted["revision"])["extension_folder"], "fixture")
                setup.assert_called_once_with(service.path)
                with patch("portable.chrome_native.default_root", return_value=Path(temp)/"fixture"), patch("portable.chrome_native.call", return_value={"ok":True,"connected":True,"version":"0.3.3"}) as call:
                    self.assertEqual(service.check_chrome(accepted["revision"]), {"connected":True,"version":"0.3.3"})
                    call.assert_called_once_with(Path(temp)/"fixture",service.path,"status")

    def test_existing_unrelated_file_is_preserved(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "settings.json"
            original = b"NOT A PORTABLE CONFIGURATION\n"
            config.write_bytes(original)
            service = WizardService(config)
            with self.assertRaises(WizardError):
                service.preview(CORE, None)
            self.assertEqual(config.read_bytes(), original)

    def test_symlink_target_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "important.json"
            target.write_text("leave alone", encoding="utf-8")
            link = Path(temp) / "portable.json"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("Platform restricts symlink creation")
            service = WizardService(link)
            with self.assertRaises(WizardError):
                service.preview(CORE, None)
            self.assertEqual(target.read_text(encoding="utf-8"), "leave alone")


class WizardHttpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.config = Path(self.temp.name) / "test" / "portable.json"
        self.server = PortableWizardServer(self.config)
        self.port = self.server.server_address[1]
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join(timeout=3)
        self.temp.cleanup()

    def call(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        encoded = json.dumps(body).encode() if body is not None else None
        connection.request(method, path, body=encoded, headers=headers or {})
        response = connection.getresponse()
        data = response.read()
        status, headers = response.status, dict(response.getheaders())
        connection.close()
        return status, headers, data

    def headers(self):
        return {"Content-Type": "application/json", "X-Blazar-CSRF": self.server.csrf,
                "Origin": f"http://127.0.0.1:{self.port}"}

    def test_serves_actual_ui_and_protects_apply(self):
        status, headers, body = self.call("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"/app.js", body)
        self.assertIn("DENY", headers["X-Frame-Options"])
        self.assertIn("'self'", headers["Content-Security-Policy"])
        for path in ("/app.js", "/style.css", "/api/state"):
            self.assertEqual(self.call("GET", path)[0], 200)
        self.assertEqual(self.call("GET", "/secret-file")[0], 404)
        self.assertEqual(self.call("GET", "/", headers={"Host": "attacker.invalid"})[0], 403)
        malicious = {"selection": CORE, "revision": None}
        self.assertEqual(self.call("POST", "/api/preview", malicious)[0], 403)
        spoofed = {**self.headers(), "Origin": "https://attacker.invalid"}
        self.assertEqual(self.call("POST", "/api/preview", malicious, spoofed)[0], 403)
        invalid_origin = {**self.headers(), "Origin": "http://127.0.0.1:not-a-port"}
        self.assertEqual(self.call("POST", "/api/preview", malicious, invalid_origin)[0], 403)
        for endpoint in ("/api/chrome-connect","/api/chrome-check"):
            self.assertEqual(self.call("POST",endpoint,{"revision":None})[0],403)
            self.assertEqual(self.call("POST",endpoint,{"revision":None},self.headers())[0],409)
        self.assertFalse(self.config.exists())

    def test_real_http_preview_apply_verify(self):
        state = json.loads(self.call("GET", "/api/state")[2])
        status, _, body = self.call("POST", "/api/preview",
                                    {"selection": WITH_DIAGNOSTICS, "revision": state["revision"]},
                                    self.headers())
        self.assertEqual(status, 200, body)
        preview = json.loads(body)
        self.assertEqual(preview["tool_count"], 2)
        self.assertFalse(self.config.exists())
        status, _, body = self.call("POST", "/api/apply",
                                    {"ticket": preview["ticket"], "confirmation": CONFIRM,
                                     "replace_existing": False}, self.headers())
        self.assertEqual(status, 200, body)
        self.assertTrue(json.loads(body)["installed"])
        self.assertEqual(read(self.config)["enabled_modules"], ["core", "diagnostics"])
        status, _, body = self.call("POST", "/api/verify", {}, self.headers())
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)["tool_count"], 2)


if __name__ == "__main__":
    unittest.main()
