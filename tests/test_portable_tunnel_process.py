"""Native synthetic child on this OS; mocked Linux /proc and pidfd contracts."""
from contextlib import contextmanager
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from portable import tunnel_process as proc


class ProcessOwnershipTests(unittest.TestCase):
    def test_actual_synthetic_child_identity_and_stop(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as temp:
            child = subprocess.Popen([sys.executable, '-B', '-c', 'import time; time.sleep(30)'],
                cwd=temp, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                identity = proc.process_identity(child.pid)
                self.assertEqual(identity['image'], os.path.normcase(str(Path(sys.executable).resolve())))
                with self.assertRaises(proc.OwnershipError):
                    proc.terminate_owned({**identity, 'started': 'wrong'})
                self.assertIsNone(child.poll())
                proc.terminate_owned(identity)
                child.wait(timeout=5)
                self.assertIsNotNone(child.returncode)
            finally:
                if child.poll() is None:
                    child.terminate(); child.wait(timeout=5)

    def test_linux_proc_start_time_and_boot(self):
        stat = '123 (name with ) spaces) ' + ' '.join(['S'] + ['0'] * 18 + ['98765'] + ['0'] * 4)
        with patch.object(Path, 'read_text', side_effect=[stat, 'boot-uuid\n', stat]), \
             patch.object(proc.os, 'readlink', return_value='/owned/tunnel-client'):
            value = proc._linux_identity(123)
        self.assertEqual(value, {'pid': 123, 'image': '/owned/tunnel-client', 'started': '98765', 'boot': 'boot-uuid'})

    def test_linux_pidfd_mismatch_does_not_signal(self):
        with patch.object(proc.os, 'name', 'posix'), \
             patch.object(proc.os, 'pidfd_open', create=True, return_value=9), \
             patch.object(proc.signal, 'pidfd_send_signal', create=True) as send, \
             patch.object(proc.os, 'close') as close, \
             patch.object(proc, 'process_identity', return_value={'pid': 22, 'started': 'new'}):
            with self.assertRaises(proc.OwnershipError):
                proc.terminate_owned({'pid': 22, 'started': 'old'})
            send.assert_not_called(); close.assert_called_once_with(9)

    def test_windows_termination_uses_same_verified_handle(self):
        kernel = Mock()
        kernel.TerminateProcess.return_value = 1
        kernel.WaitForSingleObject.return_value = 0
        @contextmanager
        def handle(*args, **kwargs):
            yield kernel, 456
        identity = {'pid': 123, 'image': 'owned', 'started': 'time'}
        with patch.object(proc.os, 'name', 'nt'), patch.object(proc, '_windows_handle', handle), \
             patch.object(proc, '_windows_identity', return_value=identity) as query:
            proc.terminate_owned(identity)
            query.assert_called_once_with(kernel, 456, 123)
            kernel.TerminateProcess.assert_called_once_with(456, 0)


if __name__ == '__main__':
    unittest.main()
