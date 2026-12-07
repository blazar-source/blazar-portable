import asyncio
import copy
import io
import os
from pathlib import Path
import tempfile
import unittest
from portable import computer_use as gui
from portable.settings import DEFAULTS, write
from portable.server import build
from portable.wizard import WizardService, WizardError

@unittest.skipUnless(os.name=="nt","Windows GUI")
class ComputerUseTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.config=Path(self.temp.name)/"settings.json"
        self.app=Path(os.environ["SystemRoot"])/"System32/notepad.exe"
        self.settings=copy.deepcopy(DEFAULTS)
        self.settings["enabled_modules"].append("computer-use")
        self.settings["permissions"]["gui_apps"]=[str(self.app)]

    def test_registry_and_local_consent(self):
        self.assertEqual({t.name for t in asyncio.run(build(self.settings).list_tools())},{"portable_status",*gui.TOOLS})
        wizard=WizardService(self.config)
        selection={"topology":"local","enabled_modules":["core","computer-use"],"gui_apps":[str(self.app)]}
        plan=wizard.preview(selection,None)
        self.assertFalse(self.config.exists())
        with self.assertRaises(WizardError):wizard.apply(plan["ticket"],"no",False)
        plan=wizard.preview(selection,None)
        wizard.apply(plan["ticket"],"create-portable-local-settings",False)
        runtime=gui.Runtime(self.config,self.settings)
        self.assertTrue(runtime.call("status")["ok"])
        write(self.config,DEFAULTS)
        self.assertFalse(runtime.call("status")["ok"])

    def test_enrollment_validation(self):
        with self.assertRaises(ValueError):gui.validate_apps([str(self.app.with_name("chrome.exe"))])
        with self.assertRaises(ValueError):gui.validate_apps(["notepad.exe"])

    def test_simulated_foreground_approval_and_revocation(self):
        from PIL import Image
        from agents.windows.gui_executor import GUIError
        permitted=[True]
        target={"hwnd":123,"pid":10,"process":"notepad.exe","process_path":str(self.app),
                "process_created":1234,"title":"Fixture","minimized":False,"active":True,
                "rect":{"left":0,"top":0,"right":400,"bottom":300}}
        other={**target,"hwnd":456,"process_path":str(self.app.parent/"other"/"notepad.exe")}
        class Backend:
            approved=False
            executed=[]
            def window(self,hwnd):return target.copy() if hwnd==123 else other.copy()
            def windows(self):return [target.copy(),other.copy()]
            def desktop_unlocked(self):return True
            def modifiers_released(self):return True
            def approve(self,*args):return self.approved
            def execute(self,*args):self.executed.append(args)
            def image(self,*args):
                stream=io.BytesIO();Image.new("RGB",(400,300),"white").save(stream,format="PNG");return stream.getvalue()
        backend=Backend()
        ex=gui.make_executor(self.config,[str(self.app)],lambda:permitted[0],backend)
        self.assertEqual(ex.windows()["count"],1)
        with self.assertRaises(GUIError):ex.prepare(456,"click",x=20,y=20)
        with self.assertRaises(GUIError):ex.view(123)
        action=ex.prepare(123,"click",x=20,y=20)
        self.assertFalse(ex.commit(action["approval_id"])["ok"])
        self.assertFalse(backend.executed)
        backend.approved=True
        ex._last_confirmation=0
        action=ex.prepare(123,"click",x=20,y=20)
        self.assertTrue(ex.commit(action["approval_id"])["ok"])
        self.assertEqual(len(backend.executed),1)
        self.assertFalse(ex.commit(action["approval_id"])["ok"])
        self.assertIsNotNone(ex.view(123))
        permitted[0]=False
        with self.assertRaises(GUIError):ex.view(123)

    def test_extended_actions_scope_partial_and_one_use(self):
        from agents.windows.gui_executor import GUIError
        target={"hwnd":123,"pid":10,"process":"notepad.exe","process_path":str(self.app),
                "process_created":1234,"title":"Fixture","minimized":False,"active":True,
                "rect":{"left":100,"top":200,"right":500,"bottom":500}}
        permitted=[True]
        class Backend:
            def __init__(self):
                self.executed=[];self.prompts=[];self.block=False;self.partial=False;self.revoke=False
            def window(self,hwnd):return target.copy() if hwnd==123 else None
            def desktop_unlocked(self):return True
            def modifiers_released(self):return True
            def check_pointer(self,hwnd,x,y):
                if self.block:raise GUIError("covered")
            def approve(self,app,action,hwnd):
                self.prompts.append(action.copy())
                if self.revoke:permitted[0]=False
                return True
            def execute(self,action,rect,hwnd):
                self.executed.append(action.copy())
                if self.partial:raise GUIError("partial native input")
                return True
        backend=Backend()
        ex=gui.make_executor(self.config,[str(self.app)],lambda:permitted[0],backend)
        for kind,kwargs in (
            ("right_click",{"x":20,"y":20}),("double_click",{"x":30,"y":40}),
            ("scroll",{"x":25,"y":30,"key":"DOWN"}),
            ("drag",{"x":20,"y":20,"end_x":80,"end_y":90,"duration_ms":250}),
            ("key",{"key":"CTRL+Z"}),("type",{"text":"fixture"})):
            ex._last_confirmation=0
            plan=ex.prepare(123,kind,**kwargs)
            self.assertTrue(plan["requires_local_consent"])
            self.assertNotIn("text",plan["action"])
            self.assertTrue(ex.commit(plan["approval_id"])["ok"])
            self.assertFalse(ex.commit(plan["approval_id"])["ok"])
            self.assertEqual(backend.executed[-1]["kind"],kind)
        self.assertEqual(len(backend.executed),6)
        self.assertEqual(backend.prompts,backend.executed)
        for kind,kwargs in (
            ("drag",{"x":20,"y":20,"end_x":400,"end_y":20}),
            ("drag",{"x":20,"y":20,"end_x":40,"end_y":40,"duration_ms":5000}),
            ("scroll",{"x":20,"y":20,"key":"BAD"}),
            ("key",{"key":"ALT+F4"}),("type",{"text":"x"*161}),
            ("click",{"x":True,"y":20})):
            with self.assertRaises(GUIError):ex.prepare(123,kind,**kwargs)
        backend.block=True
        with self.assertRaises(GUIError):ex.prepare(123,"click",x=20,y=20)
        backend.block=False;backend.partial=True
        ex._last_confirmation=0
        plan=ex.prepare(123,"drag",x=20,y=20,end_x=50,end_y=50)
        result=ex.commit(plan["approval_id"])
        self.assertTrue(result["outcome_unknown"])
        self.assertIsNone(result["executed"])
        self.assertFalse(result["retry_safe"])
        self.assertFalse(ex.commit(plan["approval_id"])["ok"])
        backend.partial=False;backend.revoke=True
        ex._last_confirmation=0
        plan=ex.prepare(123,"click",x=20,y=20)
        count=len(backend.executed)
        result=ex.commit(plan["approval_id"])
        self.assertFalse(result["executed"])
        self.assertEqual(len(backend.executed),count)

    def test_native_pointer_hook_without_sending_input(self):
        from agents.windows.gui_input import Win32InputBackend
        from agents.windows.gui_executor import GUIError
        import ctypes
        class User32:
            def SetCursorPos(self,*args):raise AssertionError("Covered point must not move cursor")
        class Stub(Win32InputBackend):
            def __init__(self):self.user32=User32()
            def desktop_unlocked(self):return True
            def foreground(self):return 123
            def modifiers_released(self):return True
            def check_pointer(self,hwnd,x,y):
                self.coords=(hwnd,x,y)
                raise GUIError("covered")
        stub=Stub()
        with self.assertRaises(GUIError):
            stub.execute({"kind":"right_click","x":20,"y":30},{"left":100,"top":200},123)
        self.assertEqual(stub.coords,(123,120,230))
