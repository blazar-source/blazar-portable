"""Runtime key vault acceptance: synthetic inputs, no live secrets or UAC."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess

from portable import tunnel_runtime_key as vault
from portable.tunnel_profile_check import inspect_official_profile
from portable.telegram_session import entropy as telegram_entropy

SYNTHETIC = "sk-proj-TEST_ONLY_NO_REAL_CREDENTIAL_0123456789abcdef"

class VaultTests(unittest.TestCase):
    def test_bad_key_or_no_consent_does_not_open_prompt(self):
        for v in ("", "123", "Bearer "+SYNTHETIC, "sk-proj-test\nother", "x"*6000):
            with self.subTest(v=v[:12]):
                with self.assertRaises(vault.RuntimeKeyError):
                    vault._require_secret(v)
        with tempfile.TemporaryDirectory() as d:
            config=Path(d)/"settings.json"
            with patch.object(vault,"_native_windows_secret_dialog",side_effect=AssertionError("Prompt must not run")):
                with self.assertRaises(vault.RuntimeKeyError):
                    vault.enroll_from_native_prompt(config,None)

    def test_owner_consent_cancel_has_no_file(self):
        with tempfile.TemporaryDirectory() as d:
            config=Path(d)/"settings.json"
            with patch.object(vault,"status",return_value={
                "available":True,"enrolled":False,"backend":"Windows DPAPI",
                "next_action":"ENROLL_RUNTIME_KEY"}):
                result=vault.enroll_from_native_prompt(config,vault.CONFIRM_ENROLL,
                    system="Windows",prompt=lambda:None)
            self.assertTrue(result["cancelled"])
            self.assertFalse(vault._storage_path(config).exists())

    @unittest.skipUnless(os.name=="nt","Windows DPAPI only")
    def test_real_native_dpapi_closed_acl_and_no_overwrite(self):
        with tempfile.TemporaryDirectory(prefix="blazar-vault-test-") as d:
            config=Path(d)/"settings.json"
            config.write_text('{"configured":true}',encoding="ascii")
            self.assertFalse(vault.status(config)["enrolled"])
            result=vault.enroll_from_native_prompt(config,vault.CONFIRM_ENROLL,
                prompt=lambda:SYNTHETIC)
            self.assertEqual(result["backend"],"Windows DPAPI")
            path=vault._storage_path(config)
            self.assertTrue(path.is_file())
            data=path.read_bytes()
            self.assertNotIn(SYNTHETIC.encode(),data)
            self.assertEqual(vault.lookup(config),SYNTHETIC)
            self.assertTrue(vault.status(config)["enrolled"])
            self.assertEqual(vault.enroll_from_native_prompt(config,vault.CONFIRM_ENROLL,
                prompt=lambda: (_ for _ in ()).throw(AssertionError("Never re-prompt")))["unchanged"],True)
            with self.assertRaises(vault.RuntimeKeyError):
                vault.enroll(config,SYNTHETIC)
            other=Path(d)/"other-settings.json"
            vault._storage_path(other).write_bytes(data)
            self.assertEqual(vault.status(other)["next_action"],"REPAIR_VAULT")
            with self.assertRaises(vault.RuntimeKeyError):
                vault.lookup(other)
            self.assertNotEqual(vault._identity(config),telegram_entropy(config))
            with self.assertRaises(vault.RuntimeKeyError):
                vault.revoke(config,"wrong")
            self.assertEqual(vault.lookup(config),SYNTHETIC)
            self.assertTrue(vault.revoke(config,vault.CONFIRM_REVOKE)["revoked"])
            self.assertFalse(path.exists())
            self.assertFalse(vault.status(config)["enrolled"])

    def test_linux_key_through_secret_tool_only_not_argv(self):
        with tempfile.TemporaryDirectory() as d:
            config=Path(d)/"settings.json"
            saved={"key":None,"calls":[]}
            class Done:
                def __init__(self,code=0,output=""):self.returncode=code;self.stdout=output;self.stderr=""
            def fake_tool(args,*,secret=None):
                saved["calls"].append((args,secret))
                if args[0]=="lookup":return Done(0,(saved["key"] or "")+"\n")
                if args[0]=="store":
                    saved["key"]=secret
                    return Done()
                if args[0]=="clear":
                    saved["key"]=None
                    return Done()
                raise AssertionError(args)
            with patch.object(vault,"_secret_tool",side_effect=fake_tool):
                self.assertEqual(vault.lookup(config,system="Linux"),None)
                self.assertEqual(vault.enroll(config,SYNTHETIC,system="Linux")["backend"],
                                 "Linux Secret Service")
                self.assertEqual(vault.lookup(config,system="Linux"),SYNTHETIC)
                self.assertEqual(vault.revoke(config,vault.CONFIRM_REVOKE,
                                               system="Linux")["revoked"],True)
            stores=[p for p in saved["calls"] if p[0][0]=="store"]
            self.assertEqual(len(stores),1)
            self.assertNotIn(SYNTHETIC,repr(stores[0][0]))
            self.assertEqual(stores[0][1],SYNTHETIC)
            self.assertTrue(all("config-sha256" in str(x[0]) for x in saved["calls"]))

    def test_doctor_scrubs_ambient_owner_api_key(self):
        seen=[]
        def runner(args,**kw):
            env=kw["env"]
            seen.append(env.copy())
            assert "sk-proj-OWNER_MUST_NOT_LEAK" not in repr(args)
            if args[1:3]==["profiles","list"]:
                return subprocess.CompletedProcess(args,0,json.dumps([{"name":"blazar-safe"}]),"")
            return subprocess.CompletedProcess(args,2,json.dumps({
                "result":"fail","failed_checks":["control_plane_api_key"]}),"")
        with patch.dict(os.environ,{
            "CONTROL_PLANE_API_KEY":"sk-proj-OWNER_MUST_NOT_LEAK",
            "OPENAI_API_KEY":"sk-proj-ALSO_OWNER",
            "OPENAI_ADMIN_KEY":"sk-admin-PRIVATE"
        }):
            with tempfile.TemporaryDirectory() as d:
                exe=Path(d)/"tunnel-client.exe";exe.write_bytes(b"fixture")
                result=inspect_official_profile(str(exe),"blazar-safe",runner=runner)
                self.assertEqual(result["state"],"NEEDS_RUNTIME_KEY")
                self.assertEqual(len(seen),2)
                for env in seen:
                    self.assertNotIn("CONTROL_PLANE_API_KEY",env)
                    self.assertNotIn("OPENAI_API_KEY",env)
                    self.assertNotIn("OPENAI_ADMIN_KEY",env)
                seen.clear()
                inspect_official_profile(str(exe),"blazar-safe",runner=runner,
                                         runtime_key=SYNTHETIC)
                self.assertNotIn("CONTROL_PLANE_API_KEY",seen[0])
                self.assertEqual(seen[1]["CONTROL_PLANE_API_KEY"],SYNTHETIC)
                self.assertNotIn("OPENAI_API_KEY",seen[1])

if __name__=="__main__":unittest.main()
