import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from installers.safe_files import InstallError, private_new_file
from portable.external_lock import external_lock, MARKER
from portable.external_connections import Registry


class LockTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.path=self.root/"test.lock"

    def test_same_process_and_normal_reopen(self):
        with external_lock(self.path):
            with self.assertRaises(InstallError) as rejected:
                with external_lock(self.path):
                    self.fail("double owner")
            self.assertEqual(rejected.exception.code,"LOCKED")
        self.assertEqual(self.path.read_bytes(),MARKER)
        with external_lock(self.path):
            pass

    def test_legacy_marker_not_removed(self):
        private_new_file(self.path,b"")
        with self.assertRaises(InstallError) as rejected:
            with external_lock(self.path):
                self.fail("legacy lock claimed")
        self.assertEqual(rejected.exception.code,"EXTERNAL_LEGACY_LOCK")
        self.assertEqual(self.path.read_bytes(),b"")

    def test_real_process_crash_releases_registry_and_connection(self):
        r=Registry(self.root/"connections.json")
        c=r.add(alias="fixture",endpoint="https://example.com/mcp",auth="none")
        ready=self.root/"ready"
        code=(
            "from pathlib import Path\n"
            "import sys,time\n"
            "from portable.external_connections import Registry\n"
            "from portable.external_lock import external_lock\n"
            "r=Registry(Path(sys.argv[1]))\n"
            "with r.lease(sys.argv[2]), external_lock(r.path.with_suffix('.lock')):\n"
            "    Path(sys.argv[3]).write_text('ready')\n"
            "    time.sleep(60)\n"
        )
        # A Windows virtualenv launcher can spawn a child interpreter. Kill
        # only this disposable fixture's retained process tree, not its PID
        # or unrelated Python processes. Do not remove the lock marker.
        from agents.windows.tunnel_process import OwnedProcess
        child=OwnedProcess([sys.executable,"-c",code,str(r.path),c.id,str(ready)],
            cwd=str(Path(__file__).resolve().parents[1]),stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL)
        try:
            deadline=time.monotonic()+12
            while not ready.exists() and child.poll() is None and time.monotonic()<deadline:
                time.sleep(.05)
            self.assertTrue(ready.exists(),"fixture did not acquire locks")
            with self.assertRaises(InstallError) as e:
                r.set_enabled(c.id,False)
            self.assertEqual(e.exception.code,"LOCKED")
            with self.assertRaises(InstallError):
                r.add(alias="other",endpoint="https://example.org/mcp",auth="none")
        finally:
            child.close()  # Exact owned fixture tree; releases native lock.
        # Windows releases native file locks asynchronously after process exit.
        # Observe both locks without mutating registry state, then perform the
        # requested fixture operations once. Never remove the marker or retry
        # a provider call. A lock still held after the bounded wait is a failure.
        deadline=time.monotonic()+5
        while True:
            try:
                with r.lease(c.id), external_lock(r.path.with_suffix('.lock')):
                    pass
                break
            except InstallError as exc:
                if exc.code!="LOCKED" or time.monotonic()>=deadline:
                    raise
                time.sleep(.025)
        self.assertFalse(r.set_enabled(c.id,False).enabled)
        self.assertEqual(r.add(alias="other",endpoint="https://example.org/mcp",auth="none").alias,"other")

    @unittest.skipIf(os.name=="nt","Linux file mode test")
    def test_shared_marker_refused(self):
        private_new_file(self.path,MARKER)
        self.path.chmod(0o644)
        with self.assertRaises(InstallError) as e:
            with external_lock(self.path):
                self.fail("shared marker accepted")
        self.assertEqual(e.exception.code,"EXTERNAL_LOCK_NOT_PRIVATE")
