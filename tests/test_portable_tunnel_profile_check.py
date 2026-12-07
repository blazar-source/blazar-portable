"""Profile lookup/doctor and Windows shellwords compatibility.

Every process response is synthetic. No real user profile, tunnel process,
runtime token or endpoint is inspected by this unit test.
"""
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from portable.chatgpt_tunnel import _launch_line, prepare_chatgpt_tunnel
from portable.tunnel_profile_check import inspect_official_profile
from portable.settings import DEFAULTS

EXPECTED="blazar-123456789abc"
TID="tunnel_0123456789abcdef0123456789abcdef"

class FakeRunner:
    def __init__(self,names,doctor=None,*,exit_code=0):
        self.names=names
        self.doctor=doctor
        self.exit_code=exit_code
        self.calls=[]
    def __call__(self,args,**kwargs):
        self.calls.append(args)
        assert kwargs["capture_output"] and kwargs["text"] and kwargs["timeout"]<=25
        if args[1:3]==["profiles","list"]:
            return subprocess.CompletedProcess(args,0,json.dumps(
                [{"name":n,"path":"C:/PRIVATE/secrets/hidden.yaml"} for n in self.names]),"SECRET_STDERR")
        if args[1:3]==["doctor","--profile"]:
            return subprocess.CompletedProcess(args,self.exit_code,
                json.dumps(self.doctor) if self.doctor is not None else "not json","SECRET_STDERR")
        raise AssertionError("Unexpected CLI invocation")

class TunnelProfileTests(unittest.TestCase):
    def exe(self):return str(Path(sys.executable).resolve())

    def test_windows_command_is_safe_for_official_posix_shellwords(self):
        launcher={"command":r"C:\Portable with spaces\BLAZAR-Portable.exe",
                  "args_prefix":[]}
        command=_launch_line(launcher,Path(r"C:\Portable with spaces\settings\config.json"),"Windows")
        self.assertEqual(shlex.split(command),[
            "C:/Portable with spaces/BLAZAR-Portable.exe",
            "--config","C:/Portable with spaces/settings/config.json","mcp"])
        self.assertNotIn(chr(92),command)
        self.assertNotIn("sk-proj-",command)

    def test_missing_and_other_profiles_are_not_reused(self):
        f=FakeRunner(["unrelated-test-profile"])
        data=inspect_official_profile(self.exe(),EXPECTED,runner=f)
        self.assertEqual(data["state"],"PROFILE_MISSING")
        self.assertEqual(data["other_profile_count"],1)
        self.assertFalse(data["found"])
        self.assertEqual(len(f.calls),1)
        self.assertNotIn("unrelated-test-profile",json.dumps(data))

    def test_needs_key_without_leaking_doctor_output(self):
        secret="sk-proj-TEST_ONLY_SYNTHETIC_0123456789abcdef"
        f=FakeRunner([EXPECTED],doctor={
            "result":"fail","failed_checks":["control_plane_api_key"],
            "checks":[{"id":"control_plane_api_key","summary":secret,
                       "evidence":[secret], "next":[secret]}]},exit_code=2)
        data=inspect_official_profile(self.exe(),EXPECTED,runner=f)
        self.assertEqual(data["state"],"NEEDS_RUNTIME_KEY")
        self.assertTrue(data["needs_runtime_key"])
        self.assertTrue(data["found"])
        self.assertFalse(data["doctor_pass"])
        self.assertFalse(data["chatgpt_connected"])
        self.assertEqual(data["failed_checks"],["control_plane_api_key"])
        self.assertNotIn(secret,json.dumps(data,ensure_ascii=False))
        self.assertEqual(len(f.calls),2)
        self.assertIn("--explain",f.calls[1])

    def test_clean_doctor_is_only_local_pass_not_chatgpt(self):
        f=FakeRunner([EXPECTED],doctor={"result":"pass","failed_checks":[]})
        data=inspect_official_profile(self.exe(),EXPECTED,runner=f)
        self.assertEqual(data["state"],"DOCTOR_PASS")
        self.assertTrue(data["doctor_pass"])
        self.assertFalse(data["tunnel_id_verified"])
        self.assertEqual(data["model_e2e"],"NOT_RUN")
        self.assertFalse(data["chatgpt_connected"])

    def test_official_v0021_checks_schema_pass_and_fail_closed(self):
        required = [
            {"id":"config_source","status":"PASS"},
            {"id":"profile_load","status":"PASS"},
            {"id":"control_plane_api_key","status":"PASS"},
            {"id":"optional_proxy","status":"SKIP"},
        ]
        doctor={"result":"ok","checks":required,
                "next":"synthetic-private-diagnostic-must-not-leak"}
        good=inspect_official_profile(self.exe(),EXPECTED,
                                      runner=FakeRunner([EXPECTED],doctor=doctor))
        self.assertEqual(good["state"],"DOCTOR_PASS")
        self.assertTrue(good["doctor_pass"])
        self.assertEqual(good["failed_checks"],[])
        self.assertFalse(good["chatgpt_connected"])
        self.assertNotIn("synthetic-private-diagnostic",json.dumps(good))

        missing_key={"result":"fail","checks":[
            {**x,"status":"FAIL"} if x["id"]=="control_plane_api_key" else x
            for x in required]}
        bad=inspect_official_profile(self.exe(),EXPECTED,
                                     runner=FakeRunner([EXPECTED],doctor=missing_key,exit_code=2))
        self.assertEqual(bad["state"],"NEEDS_RUNTIME_KEY")
        self.assertEqual(bad["failed_checks"],["control_plane_api_key"])

        for checks in (
            [x for x in required if x["id"]!="profile_load"],
            [{**x,"status":"SKIP"} if x["id"]=="control_plane_api_key" else x
             for x in required],
            required+[{"id":"unknown_new_check","status":"FAIL"}],
            required+[required[0]],
        ):
            with self.subTest(checks_count=len(checks)):
                d=inspect_official_profile(self.exe(),EXPECTED,
                    runner=FakeRunner([EXPECTED],doctor={"result":"ok","checks":checks}))
                self.assertNotEqual(d["state"],"DOCTOR_PASS")

    def test_unparseable_list_duplicate_and_long_output_fail_closed(self):
        for names in ([EXPECTED,EXPECTED],["../../secret"],[""]):
            with self.subTest(names=names):
                d=inspect_official_profile(self.exe(),EXPECTED,runner=FakeRunner(names))
                self.assertEqual(d["state"],"DISCOVERY_FAILED")
        f=FakeRunner([EXPECTED])
        self.assertEqual(inspect_official_profile(self.exe(),EXPECTED,runner=f)["state"],"DOCTOR_UNAVAILABLE")

    def test_exception_and_timeout_sanitize_errors(self):
        def fails(*args,**kwargs):
            raise subprocess.TimeoutExpired(args,timeout=kwargs["timeout"],
               output="sk-proj-TEST_ONLY_SYNTHETIC_0123456789abcdef")
        data=inspect_official_profile(self.exe(),EXPECTED,runner=fails)
        self.assertEqual(data["state"],"DISCOVERY_FAILED")
        self.assertNotIn("sk-proj",json.dumps(data))

    def test_existing_profile_disables_destructive_init_in_wizard_plan(self):
        settings=dict(DEFAULTS)
        config=Path("profile.json")
        launcher={"kind":"bundled","command":r"C:\BLAZAR\BLAZAR-Portable.exe",
                  "args_prefix":[]}
        detected={"installed":True,"client_path":self.exe(),
                  "source":"official_github_verified"}
        verified={"state":"NEEDS_RUNTIME_KEY","profile":EXPECTED,"found":True,
                  "doctor_checked":True,"doctor_pass":False,"needs_runtime_key":True,
                  "tunnel_id_verified":False}
        with patch("portable.tunnel_client_install.tunnel_client_status",return_value=detected), \
             patch("portable.tunnel_profile_check.inspect_official_profile",return_value=verified):
            result=prepare_chatgpt_tunnel(settings,config,launcher,TID,system="Windows")
        self.assertEqual(result["next_action"],"PROVIDE_RUNTIME_KEY")
        self.assertIsNone(result["profile_commands"]["init"])
        self.assertIn("doctor",result["profile_commands"])
        self.assertFalse(result["chatgpt_connected"])

if __name__=="__main__":
    unittest.main()
