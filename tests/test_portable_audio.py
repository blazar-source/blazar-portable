import asyncio
import copy
import os
from pathlib import Path
import tempfile
import unittest
from portable import reaper_module as reaper,sfx_module as sfx
from portable.settings import DEFAULTS,write
from portable.server import build
from portable.wizard import WizardService,WizardError

@unittest.skipUnless(os.name=="nt","Windows audio modules")
class AudioTests(unittest.TestCase):
    def test_registry_and_revocation(self):
        settings=copy.deepcopy(DEFAULTS);settings["enabled_modules"]+=["reaper","sfx"]
        self.assertEqual({x.name for x in asyncio.run(build(settings).list_tools())},{"portable_status",*reaper.TOOLS,*sfx.TOOLS})
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"settings.json";write(path,DEFAULTS)
            self.assertFalse(reaper.Runtime(path,settings).call("status")["ok"])
            self.assertFalse(sfx.Runtime(path,settings).call("status")["ok"])
            wizard=WizardService(path)
            with self.assertRaises(WizardError):wizard.preview({"topology":"local","enabled_modules":["core","reaper"]},wizard.state()["revision"])
    def test_config_rejects_wrong_executables(self):
        with self.assertRaises(ValueError):reaper.validate_config({"python":r"C:\Windows\cmd.exe","server":r"C:\x\run_mcp_server.py"})
        with self.assertRaises(ValueError):sfx.validate_config({"exe":r"C:\Windows\cmd.exe","root":r"C:\test"})
    def test_procedural_output_and_bounds(self):
        import wave
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"fixture.wav"
            sfx.synthesize(path,"wind",.5,42)
            with wave.open(str(path),"rb") as f:self.assertEqual(f.getnframes(),12000)
            with self.assertRaises(FileExistsError):sfx.synthesize(path,"wind",.5,42)
            with self.assertRaises(ValueError):sfx.synthesize(Path(d)/"bad.wav","impact",99,42)
