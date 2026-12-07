"""Fail-closed, fixed installed-GUI uninstall cleanup. No tunnel termination.

Only scheduler registrations authenticated by local signed intent authorize a
stop. Settings, vault keys and tunnel process receipts are never read or erased.
On partial failure OFF is deliberately retained; retry never re-enables work.
"""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import sys
import time

from installers.safe_files import absolute_path, read_regular, _current_sid
from . import tunnel_lifecycle as life
from .tunnel_process import OwnershipError
from .tunnel_startup import WindowsProvider, _same_windows_account, _enrollment_guard


def _config(arguments):
    # Accept only the canonical list2cmdline grammar emitted by WindowsProvider.
    # No shell expansion, arbitrary switches, relative paths or alternate verbs.
    match = re.fullmatch(r'--config (?:"([^"\r\n]+)"|([^\s"]+)) tunnel-recovery-run', arguments)
    if not match:
        raise OwnershipError('INVALID_RECOVERY_ARGUMENTS')
    return absolute_path(Path(match[1] or match[2]))


def _validate_install(executable, local, user, scheduler):
    local = absolute_path(local)
    expected = local / 'Programs' / 'BLAZAR-MCP-Portable' / 'BLAZAR-Portable-Recovery.exe'
    if absolute_path(executable) != expected or not user.startswith('S-1-'):
        raise OwnershipError('INSTALLED_GUI_REQUIRED')
    if read_regular(expected.parent / '.blazar-portable-gui.owner') != b'BLAZAR-MCP-PORTABLE-USER-INSTALL-v1\r\n':
        raise OwnershipError('INSTALLER_OWNER_REQUIRED')
    default = local / 'Blazar' / 'Portable' / 'settings.json'
    provider = WindowsProvider(default, {'command': str(expected)}, scheduler=scheduler, user=user)
    if provider._launcher() != expected:
        raise OwnershipError('INSTALLED_GUI_REQUIRED')
    return provider


def _candidates(folder, executable, user, default_spec):
    found = {}
    for task in folder.GetTasks(1):
        definition = task.Definition
        # Inspect root registrations only. An exact executable reference or the
        # known default name must be validated even if its principal was changed.
        actions = definition.Actions
        uses_exe = any(os.path.normcase(str(actions.Item(i).Path)) == os.path.normcase(str(executable))
                       for i in range(1, actions.Count + 1) if actions.Item(i).Type == 0)
        try:
            recorded = json.loads(definition.RegistrationInfo.Description)
        except (ValueError, TypeError):
            recorded = None
        claims_exe = isinstance(recorded, dict) and os.path.normcase(str(recorded.get('command', ''))) == os.path.normcase(str(executable))
        if not (uses_exe or claims_exe or task.Name.casefold() == default_spec['name'].casefold()):
            continue
        if not isinstance(recorded, dict) or not _same_windows_account(definition.Principal.UserId, user):
            raise OwnershipError('FOREIGN_STARTUP_OBJECT')
        config = _config(recorded.get('arguments', ''))
        provider = WindowsProvider(config, {'command': str(executable)}, user=user)
        expected = provider.spec()
        if (recorded != expected or task.Name != expected['name'] or
                not provider._matches(definition, expected) or config in found):
            raise OwnershipError('FOREIGN_STARTUP_OBJECT')
        found[config] = expected
    return found


def _stop_remove(provider, service, spec):
    folder, task = provider._existing(service, spec)
    if task is None:
        return
    # Disable restart/login triggers before Stop. Stop only this registered
    # recovery task; do not enumerate or kill other processes or tunnel clients.
    task.Enabled = False
    if not provider._matches(task.Definition, spec):
        raise OwnershipError('FOREIGN_STARTUP_OBJECT')
    # Task Scheduler raises ERROR_TASK_NOT_RUNNING if the task is already idle.
    # Registered-but-idle autostart is normal (e.g. user logs off quickly).
    # Never treat that case as a failed uninstall or target another process.
    if task.GetInstances(0).Count:
        task.Stop(0)
    deadline = time.monotonic() + 10
    while True:
        if task.GetInstances(0).Count == 0 and task.State not in (2, 4):
            break
        if time.monotonic() >= deadline:
            raise OwnershipError('RECOVERY_STOP_NOT_CONFIRMED')
        time.sleep(0.1)
    # Recheck the registration after stopping and before deleting by name.
    folder, current = provider._existing(service, spec)
    if current is not None:
        if current.Enabled or current.GetInstances(0).Count or current.State in (2, 4):
            raise OwnershipError('RECOVERY_STOP_NOT_CONFIRMED')
        folder.DeleteTask(spec['name'], 0)
    if provider._existing(service, spec)[1] is not None:
        raise OwnershipError('RECOVERY_DELETE_NOT_CONFIRMED')


def _cleanup(executable, local, user, *, scheduler=None):
    """Internal seam for synthetic paths; CLI never accepts these arguments."""
    provider = _validate_install(executable, local, user, scheduler)
    default_spec = provider.spec()
    with _enrollment_guard(executable, uninstall=True), provider._service() as service, ExitStack() as locks:
        folder = service.GetFolder('\\')
        candidates = _candidates(folder, executable, user, default_spec)
        configs = set(candidates) | {provider.config}
        pending = []
        # Validate all signed ownership before changing any registration/state.
        for config in sorted(configs, key=str):
            root = life.profile_directory(config).parent
            absolute_path(root)
            if not root.exists():
                if config in candidates:
                    raise OwnershipError('SIGNED_RECOVERY_REQUIRED')
                continue
            locks.enter_context(life._lock(config))
            state = life._read(root, 'recovery.json')
            spec = candidates.get(config, default_spec)
            if state is None:
                if config in candidates:
                    raise OwnershipError('SIGNED_RECOVERY_REQUIRED')
                continue
            if not isinstance(state, dict) or (state.get('startup') != spec and
                    (config in candidates or state.get('startup') is not None or state.get('enrolled'))):
                raise OwnershipError('SIGNED_RECOVERY_MISMATCH')
            pending.append((config, root, state, spec))
        for config, root, state, spec in pending:
            state.update(enabled=False, paused=True, state='OFF', reason='', next_attempt=0, failures=0)
            life._write(root, 'recovery.json', state)
        for config, root, state, spec in pending:
            scoped = WindowsProvider(config, {'command': str(executable)}, user=user)
            _stop_remove(scoped, service, spec)
            state.update(enrolled=False, startup=None)
            life._write(root, 'recovery.json', state)
        # Catch newly appeared, changed or undeleted candidates before success.
        if _candidates(folder, executable, user, default_spec):
            raise OwnershipError('RECOVERY_TASKS_REMAIN')


def run():
    """Packaged GUI only, silent exit status consumed by NSIS before deletion."""
    try:
        if os.name != 'nt' or not getattr(sys, 'frozen', False):
            raise OwnershipError('INSTALLED_GUI_REQUIRED')
        _cleanup(Path(sys.executable), Path(os.environ['LOCALAPPDATA']), _current_sid())
        return 0
    except Exception:
        # Do not expose paths, state contents or provider exception text in GUI.
        return 7
