"""Fixed current-user installer maintenance for the default Portable profile.

Only a verified installed Recovery package, exact scheduler registration and
HMAC-authenticated prior intent authorize a pause. Never stop arbitrary PIDs
or modify credentials, settings, tunnel ownership or Personal Bridge.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
from pathlib import Path
import sys
import subprocess
import time

from installers.safe_files import absolute_path, no_links, private_new_file, read_regular
from . import tunnel_lifecycle as life
from .tunnel_process import OwnershipError
from .tunnel_startup import WindowsProvider, _path

MARKER = b'BLAZAR-PORTABLE-UPGRADE-v1\n'
UNINSTALL_MARKER = b'BLAZAR-PORTABLE-UNINSTALL-v1\n'
JOURNAL = 'upgrade.json'
LEGACY_WAIT_SECONDS = 330


def _paused(previous):
    return {**previous, 'enabled': False, 'paused': True, 'state': 'OFF',
            'reason': '', 'next_attempt': 0}


def _marker_value(marker):
    no_links(marker)
    return read_regular(marker, private=True) if marker.exists() else None


def _digest(config):
    return hashlib.sha256(read_regular(config)).hexdigest()


def _installation(executable, local, user, scheduler):
    local = absolute_path(local)
    expected = local / 'Programs' / 'BLAZAR-MCP-Portable' / 'BLAZAR-Portable-Recovery.exe'
    if absolute_path(executable) != expected or not user.startswith('S-1-'):
        raise OwnershipError('INSTALLED_GUI_REQUIRED')
    if read_regular(expected.parent / '.blazar-portable-gui.owner') != b'BLAZAR-MCP-PORTABLE-USER-INSTALL-v1\r\n':
        raise OwnershipError('INSTALLER_OWNER_REQUIRED')
    return WindowsProvider(local / 'Blazar' / 'Portable' / 'settings.json',
                           {'command': str(expected)}, scheduler=scheduler, user=user)


def _owned_task(provider, service, executable, user):
    # Derive only the default identity, without executing the old image.
    # This permits repairing a partially extracted package if the signed
    # journal proves the old task was already paused.
    spec = {'provider': 'task-scheduler',
            'name': life.profile_name(provider.config) + '-portable-recovery-' + hashlib.sha256(user.encode()).hexdigest()[:8],
            'user': user, 'command': str(executable),
            'arguments': subprocess.list2cmdline(['--config', str(_path(provider.config)), 'tunnel-recovery-run'])}
    found = None
    for task in service.GetFolder('\\').GetTasks(1):
        definition = task.Definition
        actions = definition.Actions
        uses_exe = any(os.path.normcase(str(actions.Item(i).Path)) == os.path.normcase(str(executable))
                       for i in range(1, actions.Count + 1) if actions.Item(i).Type == 0)
        try:
            recorded = json.loads(definition.RegistrationInfo.Description)
        except (ValueError, TypeError):
            recorded = None
        claims_exe = isinstance(recorded, dict) and os.path.normcase(str(recorded.get('command', ''))) == os.path.normcase(str(executable))
        if not (uses_exe or claims_exe or task.Name.casefold() == spec['name'].casefold()):
            continue
        if found is not None or task.Name != spec['name'] or not provider._matches(definition, spec):
            raise OwnershipError('FOREIGN_OR_CUSTOM_RECOVERY_TASK')
        found = task
    return spec, found


def _validate_journal(journal, state, spec, config):
    if (not isinstance(journal, dict) or set(journal) !=
            {'version', 'previous', 'task_enabled', 'revision', 'spec'} or
            journal['version'] != 1 or journal['spec'] != spec or
            type(journal['task_enabled']) is not bool or
            journal['revision'] != _digest(config)):
        raise OwnershipError('UPGRADE_JOURNAL_MISMATCH')
    previous = journal['previous']
    if (not isinstance(previous, dict) or previous.get('startup') != spec or
            type(previous.get('enabled')) is not bool or
            type(previous.get('enrolled')) is not bool or
            state not in (previous, _paused(previous))):
        raise OwnershipError('UPGRADE_JOURNAL_MISMATCH')
    return previous


def _prepare(executable, local, user, *, scheduler=None):
    provider = _installation(executable, local, user, scheduler)
    config = provider.config
    root = life.profile_directory(config).parent
    marker = executable.parent / '.blazar-portable-uninstall'
    with life._lock(executable.parent / '.blazar-portable-startup'), provider._service() as service:
        value = _marker_value(marker)
        if value not in (None, MARKER, UNINSTALL_MARKER):
            raise OwnershipError('FOREIGN_INSTALL_MARKER')
        spec, task = _owned_task(provider, service, executable, user)
        if not root.exists():
            if task is not None or value == MARKER:
                raise OwnershipError('SIGNED_RECOVERY_REQUIRED')
            return False
        with life._lock(config):
            state = life._read(root, 'recovery.json')
            journal = life._read(root, JOURNAL)
            if task is None:
                if journal is not None or value == MARKER or (state and state.get('enrolled')):
                    raise OwnershipError('RECOVERY_TASK_MISSING')
                return False
            if value == UNINSTALL_MARKER:
                raise OwnershipError('UNINSTALL_IN_PROGRESS')
            if not isinstance(state, dict) or state.get('startup') != spec:
                raise OwnershipError('SIGNED_RECOVERY_REQUIRED')
            if journal is None:
                # A first pause requires the verified OLD helper. A resumed
                # transaction instead uses its authenticated prior journal.
                if provider._launcher() != executable:
                    raise OwnershipError('INSTALLED_GUI_REQUIRED')
                if type(state.get('enabled')) is not bool or type(state.get('enrolled')) is not bool:
                    raise OwnershipError('SIGNED_RECOVERY_REQUIRED')
                journal = {'version': 1, 'previous': state, 'task_enabled': bool(task.Enabled),
                           'revision': _digest(config), 'spec': spec}
                if value is None:
                    private_new_file(marker, MARKER)
                life._write(root, JOURNAL, journal)
            elif value != MARKER:
                raise OwnershipError('UPGRADE_JOURNAL_MISMATCH')
            previous = _validate_journal(journal, state, spec, config)
            # Old workers understand OFF. Disable the trigger, not the
            # registration; no forced Task.Stop (which can orphan onefile).
            life._write(root, 'recovery.json', _paused(previous))
            task.Enabled = False
            if task.Enabled or not provider._matches(task.Definition, spec):
                raise OwnershipError('RECOVERY_PAUSE_NOT_CONFIRMED')
            return True


def _resume(executable, local, user, *, scheduler=None):
    marker = executable.parent / '.blazar-portable-uninstall'
    value = _marker_value(marker)
    if value in (None, UNINSTALL_MARKER):
        return False
    if value != MARKER:
        raise OwnershipError('FOREIGN_INSTALL_MARKER')
    provider = _installation(executable, local, user, scheduler)
    if provider._launcher() != executable:
        raise OwnershipError('INSTALLED_GUI_REQUIRED')
    config = provider.config
    root = life.profile_directory(config).parent
    with life._lock(executable.parent / '.blazar-portable-startup'), provider._service() as service:
        if _marker_value(marker) != MARKER:
            raise OwnershipError('UPGRADE_JOURNAL_MISMATCH')
        spec, task = _owned_task(provider, service, executable, user)
        if task is None or not root.exists():
            raise OwnershipError('RECOVERY_TASK_MISSING')
        with life._lock(config):
            state = life._read(root, 'recovery.json')
            journal = life._read(root, JOURNAL)
            if journal is None:
                # Journal is written BEFORE any pause and removed only AFTER
                # restoration. The marker-only crash window needs no changes.
                if not isinstance(state, dict) or state.get('startup') != spec:
                    raise OwnershipError('UPGRADE_JOURNAL_MISMATCH')
                marker.unlink()
                return True
            previous = _validate_journal(journal, state, spec, config)
            # Restore only the recorded owner intent. Do not reconnect a
            # manually paused profile, start a disabled task or read its key.
            life._write(root, 'recovery.json', previous)
            task.Enabled = journal['task_enabled']
            if bool(task.Enabled) != journal['task_enabled'] or not provider._matches(task.Definition, spec):
                raise OwnershipError('RECOVERY_RESUME_NOT_CONFIRMED')
            # Commit the restoration before starting the worker. A worker
            # must not update the signed receipt while the journal is pending.
            (root / JOURNAL).unlink()
            marker.unlink()
            if journal['task_enabled'] and previous['enabled'] and previous['enrolled']:
                task.Run(None)
            return True


def _file_released(executable):
    """Probe the exact mapped helper, with no writes, rename or process kill."""
    no_links(executable)
    if not executable.exists():
        return True
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                       ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    create.restype = ctypes.c_void_p
    close = kernel.CloseHandle
    close.argtypes = [ctypes.c_void_p]
    close.restype = ctypes.c_int
    handle = create(str(executable), 0x40000000, 0, None, 3, 0x00200080, None)
    if handle in (None, ctypes.c_void_p(-1).value):
        if ctypes.get_last_error() in (5, 32, 33, 1224):
            return False
        raise OwnershipError('RECOVERY_IMAGE_UNAVAILABLE')
    if not close(handle):
        raise OwnershipError('RECOVERY_IMAGE_UNAVAILABLE')
    return True


def _wait_release(executable, *, timeout=LEGACY_WAIT_SECONDS):
    deadline = time.monotonic() + timeout
    while not _file_released(executable):
        if time.monotonic() >= deadline:
            raise OwnershipError('RECOVERY_STOP_NOT_CONFIRMED')
        time.sleep(0.5)


def run(operation):
    """Fixed frozen entry points. No supplied config, task, PID or path."""
    try:
        if os.name != 'nt' or not getattr(sys, 'frozen', False):
            raise OwnershipError('INSTALLED_GUI_REQUIRED')
        from installers.safe_files import _current_sid
        local = absolute_path(Path(os.environ['LOCALAPPDATA']))
        executable = local / 'Programs' / 'BLAZAR-MCP-Portable' / 'BLAZAR-Portable-Recovery.exe'
        user = _current_sid()
        if operation == 'upgrade-prepare':
            marker = executable.parent / '.blazar-portable-uninstall'
            interrupted = _marker_value(marker) == MARKER
            try:
                if _prepare(executable, local, user):
                    _wait_release(executable)
            except Exception:
                # A fresh transaction has not extracted anything yet. An
                # interrupted transaction may already have mixed payloads;
                # never resume it until the installer has repaired the files.
                if not interrupted:
                    _resume(executable, local, user)
                raise
            if interrupted:
                return 11
        elif operation == 'upgrade-resume':
            _resume(executable, local, user)
        else:
            raise OwnershipError('INVALID_ACTION')
        return 0
    except Exception:
        return 10
