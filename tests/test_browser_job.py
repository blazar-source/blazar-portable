"""Native Windows tests of isolated browser worker lifetime.

Only ephemeral Python fixture processes are used. No Chrome, no BLAZAR
production Agent, and no user browser profiles are touched.
"""
from __future__ import annotations
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "agents" / "windows"))
from browser_job import OwnedBrowserWorkerJob


@unittest.skipUnless(os.name == "nt", "native Windows Job Object required")
class BrowserWorkerJobTests(unittest.TestCase):
    def test_close_job_terminates_exact_owned_child(self):
        job = OwnedBrowserWorkerJob()
        p = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            job.assign_new_child(p)
            self.assertIsNone(p.poll())
            job.close()
            p.wait(timeout=8)
            self.assertIsNotNone(p.returncode)
        finally:
            job.close()
            if p.poll() is None:
                p.kill()
            p.wait(timeout=8)

    def test_worker_job_closed_when_owner_crashes(self):
        # Spawn an isolated owner process which spawns a child writer and calls
        # os._exit(0). The fixture writer must be reaped by JobObject handle close.
        with tempfile.TemporaryDirectory(prefix="blazar-native-job-") as d:
            marker = Path(d) / "should-not-appear.txt"
            code = """
import os, subprocess, sys
from browser_job import OwnedBrowserWorkerJob
job=OwnedBrowserWorkerJob()
child=subprocess.Popen([sys.executable, '-c',
 'import time, pathlib;time.sleep(3);pathlib.Path(sys.argv[1]).write_text("LEAK")',
 sys.argv[1]],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
 stderr=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW)
try:
 job.assign_new_child(child)
except BaseException:
 child.kill()
 child.wait()
 raise
os._exit(0)
"""
            p = subprocess.Popen([sys.executable, "-c", code, str(marker)],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
                                 env={**os.environ, 'PYTHONPATH': str(ROOT / 'agents' / 'windows')})
            self.assertEqual(p.wait(timeout=12), 0)
            time.sleep(4)
            self.assertFalse(marker.exists(), "orphan fixture child survived Agent owner death")


if __name__ == "__main__":
    unittest.main(verbosity=2)
