"""Synthetic private state and scheduler only; never run the installed helper."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import Mock, MagicMock, patch

from portable import recovery_entry
from portable import tunnel_lifecycle as life
from portable.tunnel_startup import WindowsProvider, QUIET_RECHECK_START, QUIET_RECHECK_INTERVAL, QUIET_RECHECK_DURATION
from portable.tunnel_process import OwnershipError


class UninstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path.cwd())
        self.addCleanup(self.temp.cleanup)
        self.local = Path(self.temp.name)
        self.install = self.local / 'Programs' / 'BLAZAR-MCP-Portable'
        self.install.mkdir(parents=True)
        (self.install / '.blazar-portable-gui.owner').write_bytes(
            b'BLAZAR-MCP-PORTABLE-USER-INSTALL-v1\r\n')
        self.exe = self.install / 'BLAZAR-Portable-Recovery.exe'
        pe = bytearray(256)
        pe[:2] = b'MZ'
        struct.pack_into('<I', pe, 0x3c, 0x80)
        pe[0x80:0x84] = b'PE\0\0'
        struct.pack_into('<H', pe, 0x80 + 24 + 68, 2)
        self.exe.write_bytes(pe)
        (self.install / 'portable-recovery-package.json').write_text(json.dumps({
            'entrypoint': 'portable.recovery_entry', 'sha256': hashlib.sha256(pe).hexdigest()}))
        self.config = self.local / 'Blazar' / 'Portable' / 'settings.json'
        self.config.parent.mkdir(parents=True)
        self.config.write_text('{"synthetic":true}')
        self.root = life.profile_directory(self.config).parent
        life._ensure_root(self.root)
        self.service = MagicMock()
        self.folder = self.service.GetFolder.return_value
        self.tasks = []
        self.folder.GetTasks.side_effect = lambda _: list(self.tasks)
        self.folder.DeleteTask.side_effect = lambda name, flags: self.tasks.clear()
        self.sid = 'S-1-5-21-synthetic'
        provider = WindowsProvider(self.config, {'command': str(self.exe)}, user=self.sid)
        self.spec = provider.spec()
        self.definition = MagicMock()
        d = self.definition
        d.RegistrationInfo.Description = json.dumps(self.spec, sort_keys=True)
        d.Principal.UserId, d.Principal.LogonType, d.Principal.RunLevel = self.sid, 3, 0
        d.Actions.Count = 1
        d.Triggers.Count = 2
        d.Settings.MultipleInstances = 2
        a = d.Actions.Item.return_value
        a.Type, a.Path, a.Arguments, a.WorkingDirectory = 0, str(self.exe), self.spec['arguments'], ''
        logon = MagicMock(Type=9)
        logon.UserId = self.sid
        daily = MagicMock(Type=2)
        daily.StartBoundary = QUIET_RECHECK_START
        daily.DaysInterval = 1
        daily.Repetition.Interval = QUIET_RECHECK_INTERVAL
        daily.Repetition.Duration = QUIET_RECHECK_DURATION
        daily.Enabled = True
        d.Triggers.Item.side_effect = lambda n: logon if n == 1 else daily
        self.task = Mock(Name=self.spec['name'], Definition=d, State=3)
        self.task.GetInstances.return_value.Count = 0
        self.tasks.append(self.task)
        self.state = {'enabled': True, 'enrolled': True, 'paused': False, 'startup': self.spec}
        life._write(self.root, 'recovery.json', self.state)

    def cleanup(self):
        from portable.tunnel_uninstall import _cleanup
        return _cleanup(self.exe, self.local, self.sid, scheduler=lambda: self.service)

    def test_exact_owned_is_off_before_stop_and_preserves_user_files(self):
        original_key = (self.root / 'receipt.key').read_bytes()
        self.task.GetInstances.return_value.Count = 1
        self.task.State = 4
        def stop(flags):
            self.task.GetInstances.return_value.Count = 0
            self.task.State = 3
            data = life._read(self.root, 'recovery.json')
            self.assertFalse(data['enabled'])
            self.assertTrue(data['paused'])
            self.assertFalse(self.task.Enabled)
            self.assertEqual(flags, 0)
        self.task.Stop.side_effect = stop
        self.cleanup()
        self.assertFalse(self.tasks)
        self.assertEqual(self.config.read_text(), '{"synthetic":true}')
        self.assertEqual((self.root / 'receipt.key').read_bytes(), original_key)
        self.assertEqual(life._read(self.root, 'recovery.json')['state'], 'OFF')
        self.assertFalse(life._read(self.root, 'recovery.json')['enrolled'])

    def test_registered_but_not_running_task_uninstalls_without_stop(self):
        # Task Scheduler Stop() raises 0x8004130B for an idle registered task.
        self.task.GetInstances.return_value.Count = 0
        self.task.State = 3
        self.task.Stop.side_effect = RuntimeError('ERROR_TASK_NOT_RUNNING')
        self.cleanup()
        self.task.Stop.assert_not_called()
        self.assertFalse(self.tasks)
        state = life._read(self.root, 'recovery.json')
        self.assertFalse(state['enabled'])
        self.assertFalse(state['enrolled'])

    def test_absent_task_disables_retained_intent(self):
        self.tasks.clear()
        self.cleanup()
        self.assertFalse(life._read(self.root, 'recovery.json')['enabled'])
        self.task.Stop.assert_not_called()

    @unittest.skipUnless(os.name == 'nt', 'Windows-specific installer marker/guard')
    def test_cleaned_intent_cannot_be_reenabled_by_stale_wizard(self):
        from portable.tunnel_recovery import configure
        self.cleanup()
        provider = Mock()
        provider.preview.return_value = {'available': False, 'reason': 'WINDOWED_LAUNCHER_REQUIRED'}
        result = configure(self.config, {}, hashlib.sha256(self.config.read_bytes()).hexdigest(),
                           True, provider=provider)
        self.assertEqual(result['state'], 'ERROR')
        self.assertFalse(life._read(self.root, 'recovery.json')['enabled'])
        provider.preview.assert_not_called()

    def test_foreign_or_malformed_task_refused_without_mutation(self):
        mutations = [
            (self.definition.RegistrationInfo, 'Description', 'invalid'),
            (self.definition.Principal, 'UserId', 'S-1-5-18'),
            (self.definition.Actions.Item(1), 'Path', str(self.local / 'foreign.exe')),
            (self.definition.Actions.Item(1), 'Arguments', '--config arbitrary uninstall-cleanup'),
            (self.task, 'Name', 'foreign-collision'),
        ]
        for obj, field, value in mutations:
            with self.subTest(field=field):
                previous = getattr(obj, field)
                setattr(obj, field, value)
                with self.assertRaises(Exception):
                    self.cleanup()
                setattr(obj, field, previous)
                self.assertEqual(life._read(self.root, 'recovery.json'), self.state)
                self.task.Stop.assert_not_called()
                self.folder.DeleteTask.assert_not_called()

    def test_periodic_trigger_faster_or_foreign_refused_on_uninstall(self):
        periodic = self.definition.Triggers.Item(2)
        periodic.Repetition.Interval = 'PT1M'
        with self.assertRaises(Exception):
            self.cleanup()
        self.assertEqual(life._read(self.root, 'recovery.json'), self.state)
        self.task.Stop.assert_not_called()
        self.folder.DeleteTask.assert_not_called()
        periodic.Repetition.Interval = QUIET_RECHECK_INTERVAL

    def test_tampered_signed_state_refused(self):
        path = self.root / 'recovery.json'
        data = json.loads(path.read_bytes())
        data['data']['paused'] = True
        path.write_text(json.dumps(data))
        with self.assertRaises(Exception):
            self.cleanup()
        self.task.Stop.assert_not_called()

    def test_stop_failure_keeps_off_and_registration_for_retry(self):
        self.task.GetInstances.return_value.Count = 1
        self.task.State = 4
        self.task.Stop.side_effect = RuntimeError('synthetic stop failure')
        with self.assertRaises(Exception):
            self.cleanup()
        self.assertFalse(life._read(self.root, 'recovery.json')['enabled'])
        self.assertEqual(len(self.tasks), 1)
        self.folder.DeleteTask.assert_not_called()

    def test_running_worker_blocks_delete_and_leaves_off(self):
        self.task.GetInstances.return_value.Count = 1
        self.task.State = 4
        with patch('portable.tunnel_uninstall.time.monotonic', side_effect=[0, 11]):
            with self.assertRaisesRegex(OwnershipError, 'STOP_NOT_CONFIRMED'):
                self.cleanup()
        self.folder.DeleteTask.assert_not_called()
        self.assertFalse(life._read(self.root, 'recovery.json')['enabled'])

    def test_task_replaced_during_stop_is_not_deleted(self):
        self.task.GetInstances.return_value.Count = 1
        self.task.State = 4
        def stop(_):
            self.definition.RegistrationInfo.Description = 'foreign'
            self.task.GetInstances.return_value.Count = 0
            self.task.State = 3
        self.task.Stop.side_effect = stop
        with self.assertRaisesRegex(OwnershipError, 'FOREIGN_STARTUP_OBJECT'):
            self.cleanup()
        self.folder.DeleteTask.assert_not_called()
        self.assertFalse(life._read(self.root, 'recovery.json')['enabled'])

    def test_delete_failure_can_be_retried_without_reenabling(self):
        self.folder.DeleteTask.side_effect = RuntimeError('synthetic deletion failure')
        with self.assertRaises(RuntimeError):
            self.cleanup()
        self.assertFalse(life._read(self.root, 'recovery.json')['enabled'])
        self.folder.DeleteTask.side_effect = lambda *_: self.tasks.clear()
        self.cleanup()
        self.assertFalse(self.tasks)

    def test_unrelated_task_is_never_stopped(self):
        foreign = Mock(Name='Other program', Definition=MagicMock())
        foreign.Definition.Actions.Count = 0
        foreign.Definition.RegistrationInfo.Description = 'Other program'
        self.tasks[:] = [foreign]
        self.cleanup()
        self.assertEqual(self.tasks, [foreign])
        foreign.Stop.assert_not_called()
        self.folder.DeleteTask.assert_not_called()

    def test_missing_signed_state_never_adopts_task(self):
        (self.root / 'recovery.json').unlink()
        with self.assertRaisesRegex(OwnershipError, 'SIGNED_RECOVERY_REQUIRED'):
            self.cleanup()
        self.task.Stop.assert_not_called()

    def test_no_enrollment_needs_no_state_creation(self):
        self.tasks.clear()
        (self.root / 'recovery.json').unlink()
        self.cleanup()
        self.assertFalse((self.root / 'recovery.json').exists())

    def test_install_identity_and_receipt_fail_before_scheduler(self):
        from portable.tunnel_uninstall import _cleanup
        scheduler = Mock()
        with self.assertRaises(OwnershipError):
            _cleanup(self.local / self.exe.name, self.local, self.sid, scheduler=scheduler)
        self.exe.write_bytes(b'changed package')
        with self.assertRaises(Exception):
            _cleanup(self.exe, self.local, self.sid, scheduler=scheduler)
        scheduler.assert_not_called()

    def test_source_entry_refuses_without_accessing_scheduler(self):
        from portable.tunnel_uninstall import run
        with patch('portable.tunnel_uninstall.sys.frozen', False, create=True), \
             patch('portable.tunnel_uninstall._cleanup') as cleanup:
            self.assertEqual(run(), 7)
            cleanup.assert_not_called()

    def test_junction_or_symlink_state_refused(self):
        from portable.tunnel_uninstall import _cleanup
        alias = self.local / 'alias'
        try:
            alias.symlink_to(self.local / 'Programs', target_is_directory=True)
        except OSError:
            self.skipTest('Symlink creation unavailable')
        with self.assertRaises(Exception):
            _cleanup(alias / 'BLAZAR-MCP-Portable' / self.exe.name,
                     self.local, self.sid, scheduler=lambda: self.service)
        self.task.Stop.assert_not_called()

    def test_user_action_lock_refuses_cleanup_without_rollback(self):
        with life._lock(self.config):
            with self.assertRaises(Exception):
                self.cleanup()
        self.assertEqual(life._read(self.root, 'recovery.json'), self.state)
        self.task.Stop.assert_not_called()

    def test_fixed_command_routes_and_rejects_config_override(self):
        with patch('portable.tunnel_uninstall.run', return_value=0) as cleanup:
            self.assertEqual(recovery_entry.main(['uninstall-cleanup']), 0)
            cleanup.assert_called_once_with()
            with self.assertRaises(SystemExit), patch('sys.stderr', new_callable=io.StringIO):
                recovery_entry.main(['--config', str(self.config), 'uninstall-cleanup'])
            self.assertEqual(cleanup.call_count, 1)
        with patch.object(recovery_entry, 'run', return_value=0) as worker:
            self.assertEqual(recovery_entry.main(['--config', str(self.config), 'tunnel-recovery-run']), 0)
            worker.assert_called_once_with(self.config)

    def test_nsis_cleanup_failure_gate_precedes_manifest_deletion(self):
        script = Path('packaging/windows/portable-installer.nsi').read_text(encoding='utf-8')
        section = script.split('Section "Uninstall"', 1)[1]
        execute = section.index('ExecWait')
        delete = section.index('uninstall-files.nsh')
        gate = section[execute:delete]
        self.assertIn('uninstall-cleanup', gate)
        self.assertIn('IfErrors', gate)
        self.assertIn('$0 != 0', gate)
        self.assertIn('Abort', gate)
        self.assertIn('SetErrorLevel', gate)
        self.assertIn('uninstall_helper_retry:', gate)
        self.assertIn('Sleep 500', gate)
        self.assertIn('>= 30', gate)
        self.assertIn('IfFileExists', gate)


if __name__ == '__main__':
    unittest.main()
