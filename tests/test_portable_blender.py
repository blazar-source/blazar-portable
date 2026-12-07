import asyncio
import copy
import os
from pathlib import Path
import tempfile
import unittest
from portable.blender_module import TOOLS, Runtime, validate_config
from portable.settings import DEFAULTS,write
from portable.server import build
from portable.wizard import WizardService,WizardError

@unittest.skipUnless(os.name=="nt","Windows Blender module")
class BlenderTests(unittest.TestCase):
    def test_registry_and_disabled(self):
        chosen=copy.deepcopy(DEFAULTS);chosen["enabled_modules"].append("blender")
        self.assertEqual({x.name for x in asyncio.run(build(chosen).list_tools())},{"portable_status",*TOOLS})
        with tempfile.TemporaryDirectory() as d:
            config=Path(d)/"settings.json"
            write(config,DEFAULTS)
            self.assertFalse(Runtime(config,chosen).call("status")["ok"])
            with self.assertRaises(WizardError):
                WizardService(config).preview({"topology":"local","enabled_modules":["core","blender"]},
                    WizardService(config).state()["revision"])

    def test_exact_executable_and_workspace(self):
        with self.assertRaises(ValueError):validate_config({"exe":"blender.exe","root":"project"})
        with self.assertRaises(ValueError):validate_config({"exe":r"C:\Windows\cmd.exe","root":r"C:\project"})

    def test_bounded_scene_and_animation(self):
        from portable.blender_module import scene_spec,animation_spec
        row={"name":"Test","kind":"sphere","location":[0,0,0],"rotation":[0,0,0],"scale":[1,1,1],"color":[0,.5,1]}
        self.assertEqual(scene_spec([row]),[row])
        for bad in ({**row,"scale":[0,1,1]},{**row,"color":[0,float("nan"),1]},{**row,"kind":"script"},{**row,"name":""}):
            with self.assertRaises(ValueError):scene_spec([bad])
        with self.assertRaises(ValueError):scene_spec([row,row])
        frame={"frame":1,"location":[0,0,0],"rotation":[0,0,0]}
        self.assertEqual(len(animation_spec("Test",[frame,{**frame,"frame":12}],24)),2)
        with self.assertRaises(ValueError):animation_spec("Test",[frame,frame],24)
        with self.assertRaises(ValueError):validate_config({"exe":r"C:\blender.exe","root":r"C:\test","allow_gpu":"yes"})

    def test_gpu_requires_explicit_permission_before_process(self):
        from unittest.mock import patch
        from portable.blender_module import Runtime
        with tempfile.TemporaryDirectory(prefix="blazar-blender-denial-",dir=Path.home()) as d:
            root=Path(d);work=root/"work";work.mkdir();config=root/"cfg"/"settings.json"
            exe=root/"blender.exe";exe.write_bytes(b"fixture only")
            project=work/"fixture.blend";project.write_bytes(b"fixture only")
            chosen=copy.deepcopy(DEFAULTS)
            chosen["enabled_modules"].append("blender")
            chosen["permissions"]["blender"]={"exe":str(exe),"root":str(work)}
            write(config,chosen)
            with patch("portable.blender_module.execute") as execute:
                result=Runtime(config,chosen).call("render",project=str(project),size=64,device="CUDA")
                self.assertFalse(result["ok"])
                self.assertIn("GPU",result["error"])
                execute.assert_not_called()
