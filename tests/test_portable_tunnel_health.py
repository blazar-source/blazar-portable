"""The 'READY' UI requires the official health CLI's control-plane poll proof."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from portable import tunnel_lifecycle as life


class HealthGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "settings.json.tunnel"
        self.root.mkdir()
        (self.root / "health.url").write_text("http://127.0.0.1:49152")
        self.exe = str(Path(self.temp.name) / "tunnel-client.exe")
        self.identity = {"pid": 40123, "image": os.path.normcase(self.exe),
                         "started": "123", "boot": "windows-filetime"}

    def probe(self, report, *, rc=0):
        called = []
        def run(args, **kw):
            called.append((args, kw))
            return subprocess.CompletedProcess(args, rc, json.dumps(report), "")
        with patch.object(life, "process_identity", return_value=self.identity), \
             patch.object(life, "_verified", return_value=self.exe), \
             patch.object(life.subprocess, "run", side_effect=run), \
             patch.dict(os.environ, {"CONTROL_PLANE_API_KEY": "owner-secret",
                                     "OPENAI_ADMIN_KEY": "owner-admin"}):
            result = life._ready(self.root, self.identity)
        return result, called

    def test_require_control_plane_poll_and_explicit_pid(self):
        report = {"result": "pass", "readyz": {"ok": True},
                  "control_plane_poll": {"ok": True}}
        ready, called = self.probe(report)
        self.assertTrue(ready)
        self.assertEqual(len(called), 1)
        args, kw = called[0]
        self.assertIn("--require-control-plane-poll", args)
        self.assertEqual(args[args.index("--pid")+1], "40123")
        self.assertEqual(args[args.index("--url")+1], "http://127.0.0.1:49152")
        self.assertFalse(kw["shell"])
        self.assertNotIn("CONTROL_PLANE_API_KEY", kw["env"])
        self.assertNotIn("OPENAI_ADMIN_KEY", kw["env"])

    def test_official_ok_schema(self):
        report={"result":"ok","readyz":{"ok":True},"control_plane_poll":{"ok":True}}
        self.assertTrue(self.probe(report)[0])
        report["control_plane_poll"]["ok"]=False
        self.assertFalse(self.probe(report)[0])

    def test_readyz_alone_does_not_count(self):
        for report in (
            {"result": "pass", "readyz": {"ok": True}},
            {"result": "fail", "readyz": {"ok": True},
             "control_plane_poll": {"ok": False}},
            {"result": "pass", "readyz": {"ok": False},
             "control_plane_poll": {"ok": True}},
        ):
            with self.subTest(report=report):
                ready, _ = self.probe(report)
                self.assertFalse(ready)

    def test_invalid_health_url_never_invokes_official_cli(self):
        (self.root / "health.url").write_text("http://evil.example:49152")
        ready, called = self.probe({"result": "pass"})
        self.assertFalse(ready)
        self.assertEqual(called, [])


if __name__ == "__main__":
    unittest.main()
