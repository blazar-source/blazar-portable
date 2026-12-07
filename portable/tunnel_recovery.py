"""Opt-in recovery within the lifecycle's private signed state and action lock.

No GUI dependency, public listener, secret storage, or process-name termination.
The provider is called only by an explicit configure operation, never by a tick.
"""
from __future__ import annotations

import hashlib
import os
import random
import time

from installers.safe_files import InstallError, no_links, read_regular
from . import tunnel_lifecycle as life
from .tunnel_process import OwnershipError
from .tunnel_runtime_key import RuntimeKeyError


def _view(data=None, *, state=None, reason=None, retry_after=30):
    data = data or {}
    return {'enabled': data.get('enabled', False), 'enrolled': data.get('enrolled', False),
            'state': state or ('OFF' if not data.get('enabled') else
                              'PAUSED' if data.get('paused') else data.get('state', 'PENDING')),
            'reason': data.get('reason', '') if reason is None else reason,
            'retry_after': retry_after, 'chatgpt_connected': False, 'model_e2e': 'NOT_RUN',
            'native_login_e2e': 'NOT_RUN'}


def status(config):
    """Read signed metadata only. Page load does not probe or connect."""
    try:
        root = life.profile_directory(config).parent
        no_links(root)
        return _view(life._read(root, 'recovery.json') if root.exists() else None)
    except (OSError, ValueError, KeyError, TypeError, InstallError):
        return _view(state='ERROR', reason='LOCAL_STATE_UNAVAILABLE')


def configure(config, launch, revision, enabled, *, provider=None):
    """Explicit owner toggle. Off leaves the vault and tunnel process untouched."""
    from .tunnel_startup import provider_for
    root = life.profile_directory(config).parent
    try:
        if type(enabled) is not bool:
            raise OwnershipError('INVALID_ACTION')
        if enabled and os.name == 'nt':
            # Fail before touching intent when an uninstaller has claimed this
            # install. Keep lock order consistent: installation guard first,
            # config lock second. WindowsProvider.enable rechecks the marker.
            from .tunnel_startup import _enrollment_guard
            binary = launch.get('command') if isinstance(launch, dict) else None
            if not binary:
                raise OwnershipError('INSTALLED_GUI_REQUIRED')
            with _enrollment_guard(binary):
                pass
        with life._lock(config):
            if hashlib.sha256(read_regular(config)).hexdigest() != revision:
                raise OwnershipError('SAVED_REVISION_CHANGED')
            life._ensure_root(root)
            if life._read(root, 'upgrade.json') is not None:
                raise OwnershipError('UPGRADE_IN_PROGRESS')
            old = life._read(root, 'recovery.json') or {}
            provider = provider or provider_for(config, launch)
            if not enabled:
                # Fail closed even if OS removal subsequently fails. A leftover
                # task sees OFF and exits; retrying removal is safe.
                old.update(enabled=False, state='OFF', reason='', next_attempt=0)
                life._write(root, 'recovery.json', old)
                provider.disable(old.get('startup'))
                old.update(enrolled=False, startup=None)
                life._write(root, 'recovery.json', old)
                return _view(old)
            preview = provider.preview()
            data = {**old, 'enabled': True, 'revision': revision,
                    'state': 'PENDING', 'reason': preview['reason'],
                    'failures': 0, 'next_attempt': 0}
            if preview['available']:
                # The signed intent allows retry after an enrollment crash, but
                # only an exact provider object can ever be adopted or removed.
                startup = provider.spec()
                provider.check(startup, owned=old.get('startup') == startup)
                data.update(enabled=False, startup=startup, enrolled=False)
                life._write(root, 'recovery.json', data)
                provider.enable(startup)
                data.update(enabled=True, enrolled=True, reason='')
            else:
                data['enrolled'] = False
            life._write(root, 'recovery.json', data)
            if data['enrolled']:
                provider.start(data['startup'])
            return _view(data)
    except OwnershipError as exc:
        return {**status(config), 'state': 'ERROR', 'reason': str(exc)}
    except Exception:
        # Provider COM/import/subprocess errors are never copied to HTTP.
        return {**status(config), 'state': 'ERROR', 'reason': 'LOCAL_STATE_UNAVAILABLE'}


def preview(config, launch):
    from .tunnel_startup import provider_for
    # HTTP gets capability only, never provider command/path/spec.
    try:
        result = provider_for(config, launch).preview()
        return {**status(config), 'available': result['available'], 'reason': result['reason']}
    except (OSError, ValueError, InstallError):
        return {**status(config), 'available': False, 'reason': 'LOCAL_STATE_UNAVAILABLE'}


def _tick(config, root, now=None):
    """Called exclusively by lifecycle.action while holding the lifecycle lock."""
    if not root.exists():
        return _view()
    data = life._read(root, 'recovery.json') or {}
    if not data.get('enabled') or data.get('paused'):
        return _view(data)
    now = time.time() if now is None else now
    due = data.get('next_attempt', 0)
    if now < due <= now + 300:
        return _view(data, retry_after=max(5, due - now))
    receipt = life._read(root, 'profile.json')
    reason = ''
    if not receipt:
        state, reason = 'PENDING', 'CONNECT_FIRST'
    elif (receipt['revision'] != data['revision'] or
          hashlib.sha256(read_regular(config)).hexdigest() != data['revision']):
        state, reason = 'PENDING', 'SAVED_REVISION_CHANGED'
    elif not receipt.get('launch'):
        state, reason = 'PENDING', 'CONNECT_FIRST'
    else:
        try:
            current = life._status(root)
            if current['state'] == 'DISCONNECTED':
                current = life._connect(config, root, receipt['launch'], receipt['revision'],
                                        receipt['binding']['tunnel_id'])
            state = 'READY' if current['state'] == 'READY' else 'OFFLINE'
        except OwnershipError as exc:
            reason = str(exc)
            state = 'AUTH_REQUIRED' if reason == 'RUNTIME_KEY_REQUIRED' else 'PENDING'
        except RuntimeKeyError:
            state, reason = 'AUTH_REQUIRED', 'RUNTIME_KEY_REQUIRED'
    failures = 0 if state == 'READY' else min(data.get('failures', 0) + 1, 7)
    delay = 30 if state == 'READY' else min(300, 5 * 2 ** (failures - 1) + random.uniform(0, 3))
    data.update(state=state, reason=reason, failures=failures, next_attempt=now + delay)
    life._write(root, 'recovery.json', data)
    return _view(data, retry_after=delay)


def once(config, *, now=None):
    # Opt-out has no filesystem side effects, including no advisory lock file.
    root = life.profile_directory(config).parent
    try:
        no_links(root)
        if not root.exists():
            return _view()
    except (OSError, ValueError, InstallError):
        return _view(state='ERROR', reason='LOCAL_STATE_UNAVAILABLE')
    result = life.action(config, None, None, 'recover', recovery_now=now)
    return result


def run(config):
    while True:
        result = once(config)
        if result['state'] == 'OFF':
            return 0
        # Bound all sleeps, including errors and a clock moving backwards.
        # Preserve network backoff while noticing an explicit signed OFF
        # promptly. Read metadata only; no extra tunnel/health probe.
        remaining = max(5, min(300, result.get('retry_after', 30)))
        while remaining > 5:
            time.sleep(5)
            remaining -= 5
            if status(config)['state'] == 'OFF':
                return 0
        time.sleep(remaining)
