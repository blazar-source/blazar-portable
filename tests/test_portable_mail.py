import asyncio
import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from portable import mail_module as mail
from portable.settings import DEFAULTS,write,read
from portable.server import build
from portable.wizard import WizardService,WizardError

@unittest.skipUnless(os.name=="nt","Windows native provider")
class MailTests(unittest.TestCase):
    def test_fixture_permissions_and_read_flags(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);exe=root/"email-mcp.exe";exe.write_bytes(b"synthetic")
            config=root/"settings.json";calls=[]
            async def rpc(value,tool,args):
                calls.append((tool,args))
                return {"ok":True,"result":{"fixture":True}}
            wizard=WizardService(config)
            selection={"topology":"local","enabled_modules":["core","mail"],
                       "mail":{"exe":str(exe),"accounts":["fixture"]}}
            plan=wizard.preview(selection,None)
            self.assertEqual(plan["tool_count"],7)
            self.assertFalse(config.exists())
            with self.assertRaises(WizardError):
                wizard.apply(plan["ticket"],"wrong",False)
            plan=wizard.preview(selection,None)
            wizard.apply(plan["ticket"],"create-portable-local-settings",False)
            chosen=read(config)
            self.assertEqual({t.name for t in asyncio.run(build(chosen).list_tools())},{"portable_status",*mail.TOOLS})
            runtime=mail.Runtime(config,chosen,rpc=rpc)
            self.assertEqual(runtime.call("list_accounts",{})["accounts"],["fixture"])
            self.assertFalse(runtime.call("get_email",{"account":"other","emailId":"1"})["ok"])
            self.assertFalse(runtime.call("send_email",{"account":"fixture"})["ok"])
            self.assertEqual(calls,[])
            self.assertTrue(runtime.call("get_email",{"account":"fixture","emailId":"1","markRead":True,"maxLength":0})["ok"])
            self.assertEqual(calls[-1][1]["markRead"],False)
            self.assertEqual(calls[-1][1]["maxLength"],1)
            self.assertTrue(runtime.call("list_emails",{"account":"fixture","pageSize":100})["ok"])
            self.assertEqual(calls[-1][1]["pageSize"],20)
            exe.write_bytes(b"changed")
            self.assertFalse(runtime.call("list_accounts",{})["ok"])
            write(config,DEFAULTS)
            self.assertFalse(runtime.call("list_accounts",{})["ok"])

    def test_config_rejects_unknown_fields_and_duplicate_aliases(self):
        for value in ({"exe":r"C:\mail\email-mcp.exe","accounts":["a","a"]},
                      {"exe":r"C:\mail\email-mcp.exe","accounts":["a"],"password":"x"},
                      {"exe":r"C:\Windows\cmd.exe","accounts":["a"]}):
            with self.assertRaises(ValueError):mail.validate_config(value)


    def test_nested_actual_sdk_transport_with_synthetic_provider(self):
        import sys
        from mcp import StdioServerParameters
        root=Path(__file__).resolve().parents[1]
        parameters=StdioServerParameters(command=sys.executable,args=[str(root/"tools/mail_fixture_provider.py")],cwd=str(root))
        value={"exe":str(Path(sys.executable)),"accounts":["fixture"]}
        result=asyncio.run(mail.invoke(value,"get_email",{"account":"fixture","emailId":"1","markRead":False,"format":"text"},params_override=parameters))
        self.assertTrue(result["ok"],result)
        self.assertTrue(result["result"]["fixture"])
        result=asyncio.run(mail.invoke(value,"get_email",{"account":"fixture","emailId":"1","markRead":True},params_override=parameters))
        self.assertFalse(result["ok"],result)
