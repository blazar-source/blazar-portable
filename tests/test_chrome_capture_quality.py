"""Chrome-only HWND fallback; no real desktop capture in unit fixtures."""
import io
import os
from pathlib import Path
import sys
import unittest
import tempfile
from unittest.mock import patch, Mock
if os.name != "nt":
    raise unittest.SkipTest("Windows Chrome capture")
from PIL import Image, ImageDraw

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"agents/windows"))
from gui_executor import GUIError, Win32Backend
from gui_remote import GUIExecutorRemote
from image_transport import preview_gui

def frame(color="gray",detail=False,size=(400,300)):
    image=Image.new("RGB",size,color)
    if detail:ImageDraw.Draw(image).rectangle((130,90,270,220), fill="blue")
    return image

def png(image):
    out=io.BytesIO();image.save(out,format="PNG");return out.getvalue()

class ChromeCapture(unittest.TestCase):
    def setUp(self):
        self.item={"hwnd":42,"pid":123,"process":"chrome.exe","process_path":"fixture.exe","process_created":1,
                   "title":"Fixture","active":True,"minimized":False,"rect":{"left":100,"top":100,"right":500,"bottom":400}}
        self.backend=Win32Backend.__new__(Win32Backend)
        self.backend.window=Mock(return_value=self.item.copy())
        self.backend.image=Mock(return_value=png(frame(detail=True)))
        self.allowed=patch("gui_executor.allowed_window",return_value=True)
        self.allowed.start();self.addCleanup(self.allowed.stop)

    def test_exact_hwnd_capture_preferred(self):
        with patch("gui_executor.ImageGrab.grab",return_value=frame(detail=True)) as grab:
            data,method=self.backend.capture_chrome(self.item)
        grab.assert_called_once_with(window=42)
        self.backend.image.assert_not_called()
        self.assertEqual(method,"chrome_hwnd")
        self.assertEqual(self.backend._chrome_frame_quality(data,(400,300)),"nonuniform")

    def test_blank_or_wrong_geometry_falls_back_to_rect(self):
        for image in (frame(),frame(detail=True,size=(401,300))):
            with patch("gui_executor.ImageGrab.grab",return_value=image):
                _,method=self.backend.capture_chrome(self.item)
                self.assertEqual(method,"visible_rect")

    def test_both_blank_refused_and_foreground_change_aborts(self):
        self.backend.image.return_value=png(frame())
        with patch("gui_executor.ImageGrab.grab",return_value=frame()):
            with self.assertRaisesRegex(GUIError,"visual content unverified"):
                self.backend.capture_chrome(self.item)
        self.backend.image.reset_mock()
        self.backend.window.side_effect=[self.item.copy(),{**self.item,"active":False}]
        with patch("gui_executor.ImageGrab.grab",return_value=frame(detail=True)):
            with self.assertRaisesRegex(GUIError,"window changed"):
                self.backend.capture_chrome(self.item)
        self.backend.image.assert_not_called()

    def test_locked_desktop_refuses_before_grabbing(self):
        self.backend.desktop_unlocked=Mock(return_value=False)
        with patch("gui_executor.ImageGrab.grab") as grab:
            with self.assertRaisesRegex(GUIError,"desktop unavailable or locked"):
                self.backend.capture_chrome(self.item)
        grab.assert_not_called()
        self.backend.image.assert_not_called()

    def test_lock_transition_aborts_without_fallback(self):
        self.backend.desktop_unlocked=Mock(side_effect=[True,False])
        with patch("gui_executor.ImageGrab.grab",return_value=frame(detail=True)):
            with self.assertRaisesRegex(GUIError,"desktop unavailable or locked"):
                self.backend.capture_chrome(self.item)
        self.backend.image.assert_not_called()

    def test_remote_inherited_capture_and_inline_view(self):
        self.backend.desktop_unlocked=Mock(return_value=True)
        self.backend.geometry=Mock(return_value={"x":0,"y":0,"width":800,"height":600})
        self.backend.foreground=Mock(return_value=42)
        with tempfile.TemporaryDirectory() as d:
            remote=GUIExecutorRemote(d,backend=self.backend)
            with patch("gui_executor.ImageGrab.grab",return_value=frame(detail=True)):
                result=remote.capture(42)
                self.assertEqual(result["capture_method"],"chrome_hwnd")
                self.assertEqual(result["sha256"],__import__("hashlib").sha256(Path(result["path"]).read_bytes()).hexdigest())
                self.assertEqual(remote.status()["chrome_capture_revision"],"0.3.3-capture.1")
                view=preview_gui(remote,42,capture_root=d,max_width=1280)
                self.assertTrue(view["ok"])
            self.backend.desktop_unlocked.return_value=False
            before=set(Path(d).iterdir())
            with patch("gui_executor.ImageGrab.grab") as grab:
                with self.assertRaisesRegex(GUIError,"desktop unavailable or locked"):
                    preview_gui(remote,42,capture_root=d,max_width=1280)
                grab.assert_not_called()
            self.assertEqual(set(Path(d).iterdir()),before)

if __name__=="__main__":unittest.main()
