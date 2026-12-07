import asyncio
import copy
import os
from pathlib import Path
import sys
import tempfile
import unittest
from portable.files_terminal import Runtime, TOOLS, executable_hash, policy
from portable.settings import DEFAULTS, write
from portable.wizard import WizardService
from portable.server import build

@unittest.skipUnless(os.name=="nt","Windows acceptance")
class FileModuleTests(unittest.TestCase):
    def test_wizard_scope_and_runtime(self):
        with tempfile.TemporaryDirectory(prefix="blazar-files-fixture-", dir=Path.home()) as tmp:
            base=Path(tmp);work=base/"work";work.mkdir()
            config=base/"cfg"/"settings.json"
            wizard=WizardService(config)
            selection={"topology":"local","enabled_modules":["core","files-terminal"],"allowed_roots":[str(work)]}
            plan=wizard.preview(selection,None)
            self.assertEqual(plan["tool_count"],1+len(TOOLS))
            self.assertFalse(config.exists())
            wizard.apply(plan["ticket"],"create-portable-local-settings",False)
            from portable.settings import read
            settings=read(config)
            self.assertEqual(set(t.name for t in asyncio.run(build(settings).list_tools())),{"portable_status",*TOOLS})
            runtime=Runtime(config,settings)
            f=work/"a.txt"
            self.assertTrue(runtime.call("write",str(f),"hello",max_bytes=100)["ok"])
            self.assertEqual(runtime.call("read",str(f),max_bytes=100)["content"],"hello")
            self.assertTrue(runtime.call("patch",str(f),"hello","world",max_read_bytes=100,max_write_bytes=100)["ok"])
            self.assertEqual(f.read_text(),"world")
            self.assertFalse(runtime.call("read",str(config),max_bytes=100)["ok"])
            self.assertFalse(runtime.call("write",str(work/".env"),"x",max_bytes=100)["ok"])
            self.assertFalse(runtime.terminal("not-approved",10)["ok"])
            write(config,DEFAULTS)
            self.assertFalse(runtime.call("read",str(f),max_bytes=100)["ok"])
            self.assertEqual(f.read_text(),"world")

    def test_exact_command_and_revoke(self):
        with tempfile.TemporaryDirectory(prefix="blazar-files-fixture-", dir=Path.home()) as tmp:
            base=Path(tmp);work=base/"work";work.mkdir()
            config=base/"cfg"/"settings.json"
            chosen=copy.deepcopy(DEFAULTS)
            chosen["enabled_modules"].append("files-terminal")
            chosen["permissions"]["allowed_roots"]=[str(work)]
            exe=str(Path(sys.executable).resolve())
            chosen["permissions"]["terminal_commands"]=[{"id":"fixture","argv":[exe,"-c","import time;time.sleep(.3);print('portable_fixture')"],"cwd":str(work),"sha256":executable_hash(exe)}]
            write(config,chosen)
            r=Runtime(config,chosen)
            result=r.terminal("fixture",10)
            self.assertTrue(result["ok"],result)
            self.assertIn("portable_fixture",result["stdout"])
            self.assertFalse(r.terminal("unapproved",10)["ok"])
            revoked=copy.deepcopy(chosen);revoked["permissions"]["terminal_commands"]=[]
            write(config,revoked)
            self.assertFalse(r.terminal("fixture",10)["ok"])

    def test_no_broad_roots(self):
        with tempfile.TemporaryDirectory(prefix="blazar-files-fixture-", dir=Path.home()) as tmp:
            config=Path(tmp)/"settings.json"
            with self.assertRaises(ValueError):policy(config,[str(Path(tmp))])
            with self.assertRaises(ValueError):policy(config,[str(Path.home())])
