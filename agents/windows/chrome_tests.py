"""Chrome policy/input regressions; all desktop operations are fake."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import chrome_support as support
import gui_executor as gui
import gui_input as input_api
import gui_remote as remote


EXE = r"C:\Program Files\Google\Chrome\Application\chrome.exe"


class FakeBackend:
    def __init__(self):
        self.item = {"hwnd":101, "pid":202, "process":"chrome.exe",
            "process_path":EXE,"process_created":123456,"title":"BLAZAR test",
            "active":True,"minimized":False,
            "rect":{"left":0,"top":0,"right":1000,"bottom":700}}
        self.executed=[]
        self.unlocked=True
        self.modifiers=True
    def geometry(self): return {"x":0,"y":0,"width":1920,"height":1080}
    def foreground(self): return self.item["hwnd"] if self.item["active"] else 9
    def window(self, hwnd): return copy.deepcopy(self.item) if hwnd==101 else None
    def windows(self): return [copy.deepcopy(self.item)]
    def desktop_unlocked(self): return self.unlocked
    def modifiers_released(self): return self.modifiers
    def focus_window(self, hwnd): self.item["active"]=True; return True
    def execute(self, action, rect, hwnd): self.executed.append(copy.deepcopy(action)); return True


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.policy=self.root/"gui_apps.json"
        self.patch=patch.object(support,"POLICY_FILE",self.policy)
        self.patch.start()
        self.write_policy()
        self.backend=FakeBackend()
        self.executor=remote.GUIExecutorRemote(self.root/"captures",backend=self.backend)
    def tearDown(self): self.patch.stop(); self.tmp.cleanup()
    def write_policy(self, data=None):
        self.policy.write_text(json.dumps(data or {"version":1,"chrome":{"enabled":True,"executable_paths":[EXE]}}),encoding="utf-8")
    def start(self):
        result=self.executor.remote_begin(5)
        self.assertTrue(result["ok"])
        return result["session_id"]
    def test_explicit_chrome_eligible(self):
        self.assertTrue(self.executor.windows()["windows"][0]["eligible"])
    def test_missing_policy_fails_closed(self):
        self.policy.unlink()
        self.assertFalse(gui.allowed_window(self.backend.item))
    def test_corrupt_policy_fails_closed(self):
        self.policy.write_text("[",encoding="utf-8")
        self.assertFalse(gui.allowed_window(self.backend.item))
    def test_wrong_json_type_fails_closed(self):
        self.policy.write_text("[]",encoding="utf-8")
        self.assertFalse(gui.allowed_window(self.backend.item))
    def test_disabled_policy(self):
        self.write_policy({"version":1,"chrome":{"enabled":False,"executable_paths":[EXE]}})
        self.assertFalse(gui.allowed_window(self.backend.item))
    def test_same_basename_wrong_directory_denied(self):
        self.backend.item["process_path"]=r"C:\Temp\chrome.exe"
        self.assertFalse(gui.allowed_window(self.backend.item))
    def test_missing_process_created_denied(self):
        self.backend.item["process_created"]=None
        self.assertFalse(gui.allowed_window(self.backend.item))
    def test_boolean_process_created_denied(self):
        self.backend.item["process_created"]=True
        self.assertFalse(gui.allowed_window(self.backend.item))
    def test_policy_case_insensitive(self):
        self.backend.item["process_path"]=EXE.upper()
        self.assertTrue(gui.allowed_window(self.backend.item))
    def test_unc_path_denied(self):
        self.assertEqual(support.canonical_exe(r"\\server\share\chrome.exe"),"")
    def test_relative_path_denied(self):
        self.assertEqual(support.canonical_exe("chrome.exe"),"")
    def test_yandex_not_implicitly_granted(self):
        self.backend.item["process"]="browser.exe"
        self.assertFalse(gui.allowed_window(self.backend.item))
    def test_edge_not_implicitly_granted(self):
        self.backend.item["process"]="msedge.exe"
        self.assertFalse(gui.allowed_window(self.backend.item))
    def test_sensitive_title_still_denied(self):
        self.backend.item["title"]="Google Password Manager"
        self.assertFalse(gui.allowed_window(self.backend.item))
    def test_existing_notepad_retained(self):
        self.backend.item["process"]="notepad.exe"
        self.assertTrue(gui.allowed_window(self.backend.item))
    def test_titles_and_identity_not_disclosed(self):
        row=self.executor.windows()["windows"][0]
        self.assertEqual(row["title"],"[redacted]")
        self.assertNotIn("process_path",row)
        self.assertNotIn("process_created",row)
    def test_expanded_chrome_keys(self):
        sid=self.start()
        for key in support.CHROME_KEYS:
            self.assertTrue(self.executor.remote_action(sid,101,"key",key=key)["ok"],key)
    def test_extended_key_denied_for_other_app(self):
        sid=self.start()
        self.backend.item["process"]="notepad.exe"
        self.assertFalse(self.executor.remote_action(sid,101,"key",key="CTRL+W")["ok"])
    def test_unknown_keyboard_combo_denied(self):
        sid=self.start()
        self.assertFalse(self.executor.remote_action(sid,101,"key",key="WIN+R")["ok"])
    def test_extended_mouse_actions(self):
        sid=self.start()
        for kind in ("right_click","double_click"):
            self.assertTrue(self.executor.remote_action(sid,101,kind,x=200,y=200)["ok"])
        for key in support.SCROLL_DIRECTIONS:
            self.assertTrue(self.executor.remote_action(sid,101,"scroll",x=200,y=200,key=key)["ok"])
    def test_bad_scroll_direction(self):
        sid=self.start()
        self.assertFalse(self.executor.remote_action(sid,101,"scroll",x=200,y=200,key="EVERYWHERE")["ok"])
    def test_bounded_drag(self):
        sid=self.start()
        self.assertTrue(self.executor.remote_action(sid,101,"drag",x=100,y=150,end_x=300,end_y=350,duration_ms=300)["ok"])
        self.assertEqual(self.backend.executed[-1]["end_x"],300)
    def test_drag_destination_outside_denied(self):
        sid=self.start()
        self.assertFalse(self.executor.remote_action(sid,101,"drag",x=100,y=150,end_x=1300,end_y=350)["ok"])
    def test_drag_duration_bounded(self):
        sid=self.start()
        for value in (0,49,1501,True,"200"):
            self.assertFalse(self.executor.remote_action(sid,101,"drag",x=100,y=150,end_x=300,end_y=350,duration_ms=value)["ok"])
    def test_drag_missing_endpoints_denied(self):
        sid=self.start()
        self.assertFalse(self.executor.remote_action(sid,101,"drag",x=100,y=150)["ok"])
    def test_drag_not_granted_to_notepad(self):
        sid=self.start();self.backend.item["process"]="notepad.exe"
        self.assertFalse(self.executor.remote_action(sid,101,"drag",x=100,y=150,end_x=300,end_y=350)["ok"])
    def test_pointer_outside_window_denied(self):
        sid=self.start()
        self.assertFalse(self.executor.remote_action(sid,101,"scroll",x=1200,y=200,key="DOWN")["ok"])
    def test_revoke_policy_blocks_active_session(self):
        sid=self.start()
        self.policy.unlink()
        self.assertFalse(self.executor.remote_action(sid,101,"key",key="CTRL+L")["ok"])
        self.assertFalse(self.executor.remote_focus(sid,101)["ok"])
    def test_expired_session_denied(self):
        sid=self.start()
        self.executor._remote_sessions[sid]["expires_at"]=0
        self.assertFalse(self.executor.remote_action(sid,101,"key",key="ENTER")["ok"])
    def test_locked_desktop_denied(self):
        sid=self.start(); self.backend.unlocked=False
        self.assertFalse(self.executor.remote_action(sid,101,"key",key="ENTER")["ok"])
    def test_held_modifier_denied(self):
        sid=self.start(); self.backend.modifiers=False
        self.assertFalse(self.executor.remote_action(sid,101,"key",key="ENTER")["ok"])
    def test_process_reuse_detected(self):
        result=self.executor.prepare(101,"key",key="ENTER")
        plan=self.executor._pending[result["approval_id"]]
        self.backend.item["process_created"] += 1
        with self.assertRaises(gui.GUIError): self.executor._verify_unchanged(plan)
    def test_binary_path_change_detected(self):
        result=self.executor.prepare(101,"key",key="ENTER")
        plan=self.executor._pending[result["approval_id"]]
        self.backend.item["process_path"]=r"C:\Temp\chrome.exe"
        with self.assertRaises(gui.GUIError): self.executor._verify_unchanged(plan)
    def test_second_window_focus_denied_if_not_allowed(self):
        sid=self.start(); self.backend.item["process"]="browser.exe"
        self.assertFalse(self.executor.remote_focus(sid,101)["ok"])
    def test_no_real_input_from_tests(self):
        sid=self.start()
        self.executor.remote_action(sid,101,"key",key="ENTER")
        self.assertEqual(self.backend.executed[-1]["key"],"ENTER")


class SendInputTests(unittest.TestCase):
    def backend(self):
        obj=object.__new__(input_api.Win32InputBackend)
        obj.desktop_unlocked=lambda:True
        obj.foreground=lambda:101
        obj.modifiers_released=lambda:True
        obj.window=lambda hwnd:copy.deepcopy(FakeBackend().item)
        obj.sent=[]
        obj._send=lambda events:obj.sent.append(events)
        obj.user32=type("U",(),{"SetCursorPos":staticmethod(lambda x,y:True)})()
        return obj
    def test_chord_releases_modifiers(self):
        b=self.backend()
        self.assertTrue(b.execute({"kind":"key","key":"CTRL+SHIFT+TAB"},{},101))
        keys=[event.data.ki.wVk for event in b.sent[0]]
        self.assertEqual(keys,[0x11,0x10,0x09,0x09,0x10,0x11])
        self.assertTrue(all(e.data.ki.dwFlags & input_api.KEYEVENTF_KEYUP for e in b.sent[-1]))
    def test_partial_input_still_releases_modifiers(self):
        b=self.backend()
        def fail_first(events):
            b.sent.append(events)
            if len(b.sent)==1: raise gui.GUIError("simulated partial send")
        b._send=fail_first
        with self.assertRaises(gui.GUIError): b.execute({"kind":"key","key":"CTRL+L"},{},101)
        self.assertEqual(len(b.sent),2)
        self.assertTrue(b.sent[1][0].data.ki.dwFlags & input_api.KEYEVENTF_KEYUP)
    def test_scroll_direction_and_bounds(self):
        b=self.backend()
        b.execute({"kind":"scroll","key":"DOWN","x":10,"y":20},{"left":0,"top":0},101)
        event=b.sent[0][0]
        self.assertEqual(event.data.mi.dwFlags,0x0800)
        self.assertEqual(event.data.mi.mouseData,(-360)&0xFFFFFFFF)
    def test_double_click_has_balanced_buttons(self):
        b=self.backend()
        b.execute({"kind":"double_click","x":10,"y":20},{"left":0,"top":0},101)
        self.assertEqual([e.data.mi.dwFlags for e in b.sent[0]],[2,4,2,4])
    def test_drag_always_releases_mouse(self):
        b=self.backend()
        with patch("gui_input.time.sleep"):
            b.execute({"kind":"drag","x":10,"y":20,"end_x":80,"end_y":120,"duration_ms":300},{"left":0,"top":0},101)
        self.assertEqual(b.sent[0][0].data.mi.dwFlags,2)
        self.assertEqual(b.sent[-1][0].data.mi.dwFlags,4)
    def test_drag_focus_loss_releases_mouse(self):
        b=self.backend()
        count=[0]
        def foreground():
            count[0]+=1
            return 101 if count[0]<4 else 999
        b.foreground=foreground
        with patch("gui_input.time.sleep"),self.assertRaises(gui.GUIError):
            b.execute({"kind":"drag","x":10,"y":20,"end_x":80,"end_y":120,"duration_ms":300},{"left":0,"top":0},101)
        self.assertEqual(b.sent[-1][0].data.mi.dwFlags,4)


if __name__=="__main__": unittest.main(verbosity=2)
