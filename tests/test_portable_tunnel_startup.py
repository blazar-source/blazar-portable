"""No native enrollment: all Task Scheduler / systemctl calls are mocks."""
import json
import os
import threading
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, MagicMock, patch, call

from installers.safe_files import private_new_file
from portable.tunnel_startup import LinuxProvider, WindowsProvider, _same_windows_account
from portable import tunnel_startup as startup
from portable.tunnel_process import OwnershipError


class StartupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path.cwd())
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / 'settings.json'
        self.config.write_text('{}')
        self.exe = self.root / 'Portable executable'
        self.exe.write_bytes(b'fake')
        self.launch = {'kind':'bundled', 'command':str(self.exe), 'args_prefix':[]}

    def test_linux_exact_unit_idempotent_foreign_and_disable(self):
        command = Mock(return_value=b'')
        provider = LinuxProvider(self.config, self.launch, directory=self.root / 'units', command=command)
        self.assertTrue(provider.preview()['available'])
        self.assertFalse((self.root / 'units').exists(), 'preview must not write')
        spec = provider.spec()
        self.assertIn('KillMode=process', spec['content'])
        self.assertIn(f'"{self.exe.as_posix()}" --config "{self.config.as_posix()}" tunnel-recovery-run', spec['content'])
        self.assertFalse(provider.check(spec, owned=False))
        provider.enable(spec)
        self.assertTrue(provider.check(spec, owned=True))
        with self.assertRaises(OwnershipError):
            provider.check(spec, owned=False)
        provider.enable(spec)
        target = self.root / 'units' / spec['name']
        self.assertEqual(target.read_text(), spec['content'])
        target.write_text('foreign')
        count = command.call_count
        for action in (provider.enable, provider.disable):
            with self.assertRaises(OwnershipError):
                action(spec)
        self.assertEqual(command.call_count, count)
        target.write_bytes(spec['content'].encode())
        provider.disable(spec)
        provider.disable(spec)
        self.assertFalse(target.exists())
        for call in command.call_args_list:
            self.assertEqual(call.args[0][:2], ['systemctl', '--user'])
            self.assertNotIn('linger', str(call))

    def test_linux_foreign_enable_link_rejected(self):
        directory = self.root / 'units'
        wants = directory / 'default.target.wants'
        wants.mkdir(parents=True)
        command = Mock(return_value=b'')
        provider = LinuxProvider(self.config, self.launch, directory=directory, command=command)
        spec = provider.spec()
        (wants / spec['name']).write_text('foreign')
        with self.assertRaises(OwnershipError):
            provider.enable(spec)
        command.assert_not_called()

    def test_windows_gate_no_scheduler_without_windowed_package(self):
        scheduler = Mock()
        provider = WindowsProvider(self.config, self.launch, scheduler=scheduler, user='S-1-5-21-test')
        self.assertEqual(provider.preview(), {'available':False, 'reason':'WINDOWED_LAUNCHER_REQUIRED'})
        scheduler.assert_not_called()

    def test_windows_native_definition_collision_and_owner_scope(self):
        service = MagicMock()
        folder = service.GetFolder.return_value
        folder.GetTasks.return_value = []
        definition = service.NewTask.return_value
        logon = MagicMock(Type=9)
        daily = MagicMock(Type=2)
        definition.Triggers.Create.side_effect = [logon, daily]
        provider = WindowsProvider(self.config, self.launch, scheduler=lambda: service, user='S-1-5-21-test')
        with patch.object(provider, '_launcher', return_value=self.exe):
            spec = provider.spec()
        self.assertFalse(provider.check(spec, owned=False))
        provider.enable(spec)
        self.assertEqual(definition.Principal.LogonType, 3)
        self.assertEqual(definition.Principal.RunLevel, 0)
        self.assertEqual(definition.Principal.UserId, 'S-1-5-21-test')
        self.assertEqual(definition.Settings.MultipleInstances, 2)
        self.assertTrue(definition.Settings.StartWhenAvailable)
        self.assertEqual(folder.RegisterTaskDefinition.call_args.args[2], 2, 'CREATE, never UPDATE')
        self.assertEqual(definition.Triggers.Create.call_args_list, [call(9), call(2)])
        self.assertEqual(daily.StartBoundary, startup.QUIET_RECHECK_START)
        self.assertEqual(daily.Repetition.Interval, startup.QUIET_RECHECK_INTERVAL)
        self.assertEqual(daily.Repetition.Duration, startup.QUIET_RECHECK_DURATION)
        self.assertEqual(daily.DaysInterval, 1)
        task = Mock(Name=spec['name'], Definition=definition)
        folder.GetTasks.return_value = [task]
        definition.Actions.Count = 1
        definition.Triggers.Count = 2
        action = definition.Actions.Item.return_value
        action.Type, action.Path, action.Arguments, action.WorkingDirectory = 0, spec['command'], spec['arguments'], ''
        definition.Triggers.Item.side_effect = lambda n: logon if n == 1 else daily
        trigger = logon
        trigger.UserId = spec['user']
        self.assertTrue(provider.check(spec, owned=True))
        with self.assertRaises(OwnershipError):
            provider.check(spec, owned=False)
        provider.enable(spec)
        folder.RegisterTaskDefinition.assert_called_once()
        action.Path = 'foreign'
        for op in (provider.enable, provider.disable):
            with self.assertRaises(OwnershipError):
                op(spec)
        folder.DeleteTask.assert_not_called()
        action.Path = spec['command']
        daily.Repetition.Interval = 'PT1M'
        with self.assertRaises(OwnershipError):
            provider.disable(spec)
        daily.Repetition.Interval = startup.QUIET_RECHECK_INTERVAL
        # Task Scheduler rewrites SID to local NAME and DOMAIN\\NAME, and
        # stores an empty WorkingDirectory as NULL. These must still be owned.
        definition.Principal.UserId = 'synthetic-user'
        trigger.UserId = 'SYNTHETIC\\synthetic-user'
        action.WorkingDirectory = None
        def resolved(value, expected):
            return expected == spec['user'] and value in {'synthetic-user', 'SYNTHETIC\\synthetic-user'}
        with patch('portable.tunnel_startup._same_windows_account', side_effect=resolved):
            self.assertTrue(provider.check(spec, owned=True))
        definition.Principal.UserId = spec['user']
        trigger.UserId = spec['user']
        provider.disable(spec)
        folder.DeleteTask.assert_called_once_with(spec['name'], 0)
        task.Stop.assert_not_called()

    @unittest.skipUnless(os.name == 'nt', 'Windows account lookup only')
    def test_real_windows_name_and_sid_are_equivalent(self):
        import win32security
        from installers.safe_files import _current_sid
        current_sid = _current_sid()
        sid_obj = win32security.ConvertStringSidToSid(current_sid)
        account, domain, _ = win32security.LookupAccountSid(None, sid_obj)
        self.assertTrue(_same_windows_account(current_sid, current_sid))
        self.assertTrue(_same_windows_account(account, current_sid))
        self.assertTrue(_same_windows_account(domain + '\\' + account, current_sid))
        self.assertFalse(_same_windows_account('S-1-5-18', current_sid))
        self.assertFalse(_same_windows_account('', current_sid))

    @unittest.skipUnless(os.name == "nt", "Windows COM thread only")
    def test_windows_com_initialized_and_balanced_per_request_thread(self):
        # ThreadingHTTPServer uses a distinct worker thread per button click.
        # The old implementation reused pythoncom imported by the first
        # worker, but did not call CoInitialize on the second worker.
        service = MagicMock()
        errors = []
        with patch.object(startup, "_scheduler", return_value=service) as scheduler, \
             patch("pythoncom.CoInitialize") as enter, \
             patch("pythoncom.CoUninitialize") as leave:
            provider = WindowsProvider(self.config, self.launch, user="S-1-5-21-test")
            with patch.object(provider, "_existing", return_value=(service.GetFolder.return_value, None)):
                def request():
                    try:
                        provider.check({"name":"qa-only"}, owned=False)
                    except Exception as exc:
                        errors.append(str(exc))
                for _ in range(2):
                    thread = threading.Thread(target=request)
                    thread.start()
                    thread.join(timeout=5)
                    self.assertFalse(thread.is_alive())
        self.assertFalse(errors)
        self.assertEqual(scheduler.call_count, 2)
        self.assertEqual(enter.call_count, 2)
        self.assertEqual(leave.call_count, 2)

    def test_unsupported_execution_paths(self):
        provider = LinuxProvider(self.config.with_name('bad%name'), self.launch)
        with self.assertRaises(OwnershipError):
            provider.spec()

    def test_uninstall_stop_requires_exact_definition_and_confirmed_exit(self):
        from portable.tunnel_uninstall import _stop_remove
        provider = WindowsProvider(self.config, self.launch, scheduler=Mock(), user='S-1-5-21-test')
        with patch.object(provider, '_launcher', return_value=self.exe):
            spec = provider.spec()
        service = MagicMock()
        task = Mock(Name=spec['name'], Definition=MagicMock())
        task.Definition.RegistrationInfo.Description = 'foreign'
        service.GetFolder.return_value.GetTasks.return_value = [task]
        with self.assertRaisesRegex(OwnershipError, 'FOREIGN_STARTUP_OBJECT'):
            _stop_remove(provider, service, spec)
        task.Stop.assert_not_called()
        service.GetFolder.return_value.DeleteTask.assert_not_called()

    def test_uninstall_gate_blocks_new_enrollment_and_start(self):
        provider = WindowsProvider(self.config, self.launch, scheduler=Mock(), user='S-1-5-21-test')
        marker = self.exe.parent / '.blazar-portable-uninstall'
        marker.write_bytes(b'BLAZAR-PORTABLE-UNINSTALL-v1\n')
        for operation in (provider.enable, provider.start):
            with self.subTest(operation=operation.__name__):
                with self.assertRaisesRegex(OwnershipError, 'UNINSTALL_IN_PROGRESS'):
                    operation({'command': str(self.exe)})
        provider.scheduler.assert_not_called()
