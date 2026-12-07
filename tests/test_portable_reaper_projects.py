"""Offline validation of the controlled native RPP writer and project settings."""
import math
import unittest
from portable.reaper_projects import normalize_track,rpp,filter_graph,validate_editor
from portable.reaper_module import validate_config

class ProjectTests(unittest.TestCase):
    def test_track_and_timeline_bounds(self):
        info={"duration_s":2,"sample_rate":48000,"channels":1}
        track=normalize_track({"name":"Test","offset_s":.5,"length_s":1,"position_s":.25,
                               "gain_db":-6,"pan":-1,"fade_in_s":.1},info)
        self.assertEqual(track["length_s"],1)
        text=rpp([track]).decode("utf-8")
        self.assertIn('FILE "track-01.wav"',text)
        self.assertIn("POSITION 0.250000000",text)
        self.assertIn("SOFFS 0.500000000",text)
        self.assertIn("atrim=start=0.500000000:duration=1.000000000",filter_graph([track]))
        self.assertIn("adelay=12000S",filter_graph([track]))
        for invalid in ({"name":'bad"\\nname'},{"pan":2},{"gain_db":float("nan")},
                        {"offset_s":3},{"length_s":3},{"fade_in_s":2,"fade_out_s":1},
                        {"position_s":60},{"mute":1},{"fx":"arbitrary"}):
            with self.assertRaises(ValueError):normalize_track(invalid,info)
    def test_config_modes(self):
        editor={"exe":r"C:\REAPER\reaper.exe","root":r"C:\projects","ffmpeg":r"C:\ffmpeg\ffmpeg.exe"}
        import os
        if os.name!="nt":self.skipTest("Windows paths")
        validate_config({"editor":editor})
        validate_config({"editor":editor,"python":r"C:\runtime\python.exe","server":r"C:\reaper-mcp\run_mcp_server.py"})
        with self.assertRaises(ValueError):validate_config({"editor":editor,"python":r"C:\runtime\python.exe"})
        with self.assertRaises(ValueError):validate_editor({**editor,"ffmpeg":r"C:\Windows\cmd.exe"})
