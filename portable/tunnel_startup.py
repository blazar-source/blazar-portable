"""Current-user startup providers; enrollment is explicit and commands mockable.

Windows release gate: a separate PE GUI launcher plus its package receipt is
required. The existing console executable / reverse-SSH supervisor is never used.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess

from installers.safe_files import no_links, private_new_file, read_regular
from .tunnel_lifecycle import _lock, profile_name, sanitized_environment
from .tunnel_process import OwnershipError


# Deterministic daily anchor lets any user session reconstruct and verify the
# exact task definition without an extra mutable credential or daemon.
# A 30-minute fallback checks for a crashed supervisor, never every minute.
QUIET_RECHECK_START = '2026-01-01T00:00:00'
QUIET_RECHECK_INTERVAL = 'PT30M'
QUIET_RECHECK_DURATION = 'P1D'


def _path(value):
    path = Path(value)
    if not path.is_absolute() or any(c in str(path) for c in '\r\n\x00%$"'):
        raise OwnershipError('UNSUPPORTED_STARTUP_PATH')
    if str(path).startswith(('\\\\', '//')):
        raise OwnershipError('UNSUPPORTED_STARTUP_PATH')
    no_links(path)
    return path


def _command(args):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                            shell=False, timeout=20, check=False,
                            env=sanitized_environment())
    if result.returncode:
        raise OwnershipError('STARTUP_PROVIDER_FAILED')
    return result.stdout


class LinuxProvider:
    def __init__(self, config, launch, *, directory=None, command=None):
        self.config, self.launch = config, launch
        self.directory = directory or Path(os.environ.get('XDG_CONFIG_HOME', str(Path.home() / '.config'))) / 'systemd/user'
        self.command = command or _command

    def preview(self):
        if self.launch.get('kind') != 'bundled' or self.launch.get('args_prefix') != []:
            return {'available': False, 'reason': 'BUNDLED_LAUNCH_REQUIRED'}
        _path(self.config)
        exe = _path(self.launch['command'])
        read_regular(exe, limit=512 * 1024 * 1024)
        return {'available': True, 'reason': ''}

    def spec(self):
        config, exe = _path(self.config), _path(self.launch['command'])
        # Reject backslash too on POSIX: systemd has its own escaping grammar.
        if os.name != 'nt' and '\\' in str(config) + str(exe):
            raise OwnershipError('UNSUPPORTED_STARTUP_PATH')
        name = profile_name(config) + '-portable-recovery.service'
        content = (f'# BLAZAR Portable recovery {name}\n[Unit]\nDescription=BLAZAR Portable recovery\n'
                   '[Service]\nType=simple\n'
                   f'ExecStart="{exe.as_posix()}" --config "{config.as_posix()}" tunnel-recovery-run\n'
                   'Restart=on-failure\nRestartSec=30\nUMask=0077\nKillMode=process\n'
                   '[Install]\nWantedBy=default.target\n')
        return {'provider': 'systemd-user', 'name': name, 'content': content,
                'directory': str(self.directory)}

    def _target(self, spec):
        if (spec.get('provider') != 'systemd-user' or
            spec.get('name') != profile_name(self.config) + '-portable-recovery.service' or
            spec.get('directory') != str(self.directory)):
            raise OwnershipError('FOREIGN_STARTUP_OBJECT')
        target = self.directory / spec['name']
        no_links(target)
        return target

    def check(self, spec, *, owned=False):
        """Reject foreign or altered units before enrollment changes anything."""
        target = self._target(spec)
        self._check_wants(spec, target)
        if not target.exists():
            return False
        if read_regular(target, private=True) != spec['content'].encode() or not owned:
            raise OwnershipError('FOREIGN_STARTUP_OBJECT')
        return True

    def enable(self, spec):
        target = self._target(spec)
        self._check_wants(spec, target)
        if target.exists():
            if read_regular(target, private=True) != spec['content'].encode():
                raise OwnershipError('FOREIGN_STARTUP_OBJECT')
        else:
            fragment = self.command(['systemctl', '--user', 'show', spec['name'], '--property=FragmentPath', '--value'])
            if fragment and fragment.decode().strip() not in {'', str(target)}:
                raise OwnershipError('FOREIGN_STARTUP_OBJECT')
            no_links(self.directory)
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            private_new_file(target, spec['content'].encode())
        self.command(['systemctl', '--user', 'daemon-reload'])
        # No --now: intent becomes enabled only after provider success. Start at
        # next user login; source CLI may run it explicitly for current session.
        self.command(['systemctl', '--user', 'enable', spec['name']])

    def disable(self, spec):
        if not spec:
            return
        target = self._target(spec)
        self._check_wants(spec, target)
        if not target.exists():
            return
        if read_regular(target, private=True) != spec['content'].encode():
            raise OwnershipError('FOREIGN_STARTUP_OBJECT')
        self.command(['systemctl', '--user', 'disable', '--now', spec['name']])
        target.unlink()
        self.command(['systemctl', '--user', 'daemon-reload'])

    def _check_wants(self, spec, target):
        directory = self.directory / 'default.target.wants'
        no_links(directory)
        link = directory / spec['name']
        if link.is_symlink():
            if link.resolve() != target.absolute():
                raise OwnershipError('FOREIGN_STARTUP_OBJECT')
        elif link.exists():
            raise OwnershipError('FOREIGN_STARTUP_OBJECT')

    def start(self, spec):
        self._target(spec)
        self.command(['systemctl', '--user', 'start', spec['name']])


def _same_windows_account(value, expected_sid):
    """Task Scheduler may round-trip SID to NAME or MACHINE\\NAME.

    Compare identities through the operating system, not textual spellings.
    Deny unresolved names rather than adopting a foreign logon principal.
    """
    if not isinstance(value, str) or not isinstance(expected_sid, str) or not value:
        return False
    if value.casefold() == expected_sid.casefold():
        return True
    if not expected_sid.startswith('S-1-'):
        return False
    try:
        import win32security
        sid, _, _ = win32security.LookupAccountName(None, value)
        return win32security.ConvertSidToStringSid(sid).casefold() == expected_sid.casefold()
    except Exception:
        # pywintypes.error is not reliably an OSError subclass; fail closed.
        return False



def _same_windows_logon_trigger(value, expected_sid):
    """Match an old local-computer prefix after Windows Task Scheduler reboot.

    A task registered for OLDHOST\\username can survive machine renaming:
    Windows still launches it by SID but no longer resolves OLDHOST as an
    account domain. Use this alias fallback ONLY after the _matches method
    has verified an exact registered spec, principal SID and action fields.
    """
    if _same_windows_account(value, expected_sid):
        return True
    if not isinstance(value, str) or value.count('\\') != 1:
        return False
    previous_host, account = value.split('\\', 1)
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,14}', previous_host):
        return False
    if previous_host.casefold() in {'builtin', 'ntservice', 'azuread'}:
        return False
    try:
        import win32security
        sid, _, kind = win32security.LookupAccountName(None, account)
        name, domain, resolved_kind = win32security.LookupAccountSid(None, sid)
        return (kind == 1 and resolved_kind == 1 and name.casefold() == account.casefold()
                and domain.casefold() == os.environ.get('COMPUTERNAME', '').casefold()
                and win32security.ConvertSidToStringSid(sid).casefold() == expected_sid.casefold())
    except Exception:
        return False


def _periodic_matches(trigger):
    """Only one 30-minute local-user recovery heartbeat; no arbitrary schedules."""
    return (trigger.Type == 2 and trigger.StartBoundary == QUIET_RECHECK_START
            and trigger.DaysInterval == 1 and bool(trigger.Enabled)
            and trigger.Repetition.Interval == QUIET_RECHECK_INTERVAL
            and trigger.Repetition.Duration == QUIET_RECHECK_DURATION)


def _scheduler():
    # Optional dependency of a future windowed Windows recovery package.
    import win32com.client
    service = win32com.client.Dispatch('Schedule.Service')
    service.Connect()
    return service


@contextmanager
def _enrollment_guard(executable, *, uninstall=False):
    """Serialize uninstall discovery with enrollment, including new configs.

    The persistent marker bridges the helper-exit/NSIS-deletion window. Failed
    uninstall keeps it; offline repair clears it after restoring the payload.
    """
    executable = _path(executable)
    marker = executable.parent / '.blazar-portable-uninstall'
    no_links(marker)
    with _lock(executable.parent / '.blazar-portable-startup'):
        no_links(marker)
        if marker.exists():
            if not uninstall:
                raise OwnershipError('UNINSTALL_IN_PROGRESS')
            if read_regular(marker, private=True) != b'BLAZAR-PORTABLE-UNINSTALL-v1\n':
                raise OwnershipError('FOREIGN_UNINSTALL_MARKER')
        elif uninstall:
            private_new_file(marker, b'BLAZAR-PORTABLE-UNINSTALL-v1\n')
        # A stale wizard must not enroll after NSIS removes the marker last.
        read_regular(executable, limit=512 * 1024 * 1024)
        yield


class WindowsProvider:
    def __init__(self, config, launch, *, scheduler=None, user=None):
        self.config, self.launch = config, launch
        self.scheduler = scheduler or _scheduler
        self.user = user

    @contextmanager
    def _service(self):
        """Initialize COM in the actual HTTP request thread, then release it.

        Each ThreadingHTTPServer request has a different Python thread. A
        successful first call must not rely on import-time COM initialization
        in that previous thread.
        """
        native = os.name == 'nt' and self.scheduler is _scheduler
        if native:
            import pythoncom
            pythoncom.CoInitialize()
        try:
            yield self.scheduler()
        finally:
            if native:
                pythoncom.CoUninitialize()

    def _launcher(self):
        exe = _path(self.launch['command'])
        launcher = exe.with_name('BLAZAR-Portable-Recovery.exe')
        # Merely renaming a console EXE must not open the release gate.
        receipt = json.loads(read_regular(exe.with_name('portable-recovery-package.json')))
        data = read_regular(launcher, limit=512 * 1024 * 1024)
        offset = struct.unpack_from('<I', data, 0x3c)[0]
        if (data[:2] != b'MZ' or data[offset:offset+4] != b'PE\x00\x00' or
            struct.unpack_from('<H', data, offset + 24 + 68)[0] != 2 or
            receipt != {'entrypoint': 'portable.recovery_entry',
                        'sha256': hashlib.sha256(data).hexdigest()}):
            raise OwnershipError('WINDOWED_LAUNCHER_REQUIRED')
        return launcher

    def preview(self):
        if self.launch.get('kind') != 'bundled' or self.launch.get('args_prefix') != []:
            return {'available': False, 'reason': 'WINDOWED_LAUNCHER_REQUIRED'}
        try:
            self._launcher()
        except (OSError, ValueError, KeyError, struct.error):
            return {'available': False, 'reason': 'WINDOWED_LAUNCHER_REQUIRED'}
        return {'available': True, 'reason': ''}

    def spec(self):
        from installers.safe_files import _current_sid
        user = self.user or _current_sid()
        name = profile_name(self.config) + '-portable-recovery-' + hashlib.sha256(user.encode()).hexdigest()[:8]
        return {'provider': 'task-scheduler', 'name': name, 'user': user,
                'command': str(self._launcher()),
                'arguments': subprocess.list2cmdline(['--config', str(_path(self.config)), 'tunnel-recovery-run'])}

    @staticmethod
    def _matches(definition, spec):
        return (definition.RegistrationInfo.Description == json.dumps(spec, sort_keys=True) and
                _same_windows_account(definition.Principal.UserId, spec['user']) and
                definition.Principal.LogonType == 3 and definition.Principal.RunLevel == 0 and
                definition.Actions.Count == 1 and definition.Triggers.Count == 2 and
                definition.Settings.MultipleInstances == 2 and
                definition.Actions.Item(1).Type == 0 and
                definition.Actions.Item(1).Path == spec['command'] and
                definition.Actions.Item(1).Arguments == spec['arguments'] and
                definition.Actions.Item(1).WorkingDirectory in ('', None) and
                definition.Triggers.Item(1).Type == 9 and
                _same_windows_logon_trigger(definition.Triggers.Item(1).UserId, spec['user']) and
                _periodic_matches(definition.Triggers.Item(2)))

    def _existing(self, service, spec):
        # Enumeration distinguishes absent objects from access/provider errors.
        folder = service.GetFolder('\\')
        for task in folder.GetTasks(1):
            if task.Name.casefold() == spec['name'].casefold():
                if not self._matches(task.Definition, spec):
                    raise OwnershipError('FOREIGN_STARTUP_OBJECT')
                return folder, task
        return folder, None

    def check(self, spec, *, owned=False):
        """Inspect an exact user task; do not adopt without signed prior intent."""
        with self._service() as service:
            _, existing = self._existing(service, spec)
            if existing and not owned:
                raise OwnershipError('FOREIGN_STARTUP_OBJECT')
            return existing is not None

    def enable(self, spec):
        with _enrollment_guard(self.launch['command']), self._service() as service:
            folder, existing = self._existing(service, spec)
            if existing:
                return
            definition = service.NewTask(0)
            definition.RegistrationInfo.Description = json.dumps(spec, sort_keys=True)
            definition.Principal.UserId = spec['user']
            definition.Principal.LogonType = 3  # InteractiveToken; never S4U.
            definition.Principal.RunLevel = 0  # Least privilege, current user.
            trigger = definition.Triggers.Create(9)  # TASK_TRIGGER_LOGON
            trigger.UserId = spec['user']
            # Same user-owned task, not a second watchdog/daemon. IgnoreNew
            # prevents duplicate processes while the first worker is alive.
            # Windows RestartOnFailure alone did not restart a crashed onefile
            # worker in native Sandbox; this rare fallback is independently
            # verified and covers a missed restart after sleep as well.
            fallback = definition.Triggers.Create(2)  # TASK_TRIGGER_DAILY
            fallback.StartBoundary = QUIET_RECHECK_START
            fallback.DaysInterval = 1
            fallback.Repetition.Interval = QUIET_RECHECK_INTERVAL
            fallback.Repetition.Duration = QUIET_RECHECK_DURATION
            fallback.Enabled = True
            action = definition.Actions.Create(0)
            action.Path, action.Arguments = spec['command'], spec['arguments']
            definition.Settings.MultipleInstances = 2  # IgnoreNew
            definition.Settings.StartWhenAvailable = True  # missed trigger after sleep
            definition.Settings.ExecutionTimeLimit = 'PT0S'
            definition.Settings.DisallowStartIfOnBatteries = False
            definition.Settings.StopIfGoingOnBatteries = False
            definition.Settings.RestartCount = 3
            definition.Settings.RestartInterval = 'PT1M'
            # CREATE only: never replace an object that raced the enumeration.
            folder.RegisterTaskDefinition(spec['name'], definition, 2, spec['user'], None, 3)

    def disable(self, spec):
        if not spec:
            return
        from installers.safe_files import _current_sid
        user = self.user or _current_sid()
        expected = profile_name(self.config) + '-portable-recovery-' + hashlib.sha256(user.encode()).hexdigest()[:8]
        if spec.get('name') != expected or spec.get('user') != user:
            raise OwnershipError('FOREIGN_STARTUP_OBJECT')
        with self._service() as service:
            folder, existing = self._existing(service, spec)
            if existing:
                # Deleting enrollment does not stop the tunnel or kill a task process.
                # Its worker reads OFF on the next bounded tick and exits.
                folder.DeleteTask(spec['name'], 0)

    def start(self, spec):
        with _enrollment_guard(self.launch['command']), self._service() as service:
            _, existing = self._existing(service, spec)
            if existing:
                existing.Run(None)


def provider_for(config, launch):
    return WindowsProvider(config, launch) if platform.system() == 'Windows' else LinuxProvider(config, launch)
