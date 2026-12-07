"""Explicit Portable-owned tunnel lifecycle. No HTTP-supplied paths or secrets.

Receipts are authenticated separately from state, privately stored, and bound
to the created process image/start time. Unknown/crash-gap ownership fails shut.
Only the vault lookup result enters the child environment. No output is logged.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import secrets
import subprocess
import time
from urllib.parse import urlsplit

from installers.safe_files import (InstallError, no_links, private_new_file,
                                    private_staging, read_regular)
from .tunnel_client_install import tunnel_client_status
from .tunnel_runtime_key import lookup
from .tunnel_process import OwnershipError, process_identity, terminate_owned

# Retain our Popen handles for reaping; durable receipts handle wizard restarts.
_children = {}


def profile_name(config):
    return 'blazar-' + hashlib.sha256(str(config.absolute()).encode('utf-8')).hexdigest()[:12]


def profile_directory(config):
    return config.absolute().parent / (config.name + '.tunnel') / 'profiles'


def sanitized_environment():
    # Allowlist also removes proxy/config/CLI overrides and vendor credentials.
    allowed = {'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PATH', 'PATHEXT', 'TEMP', 'TMP',
               'HOME', 'USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'LANG', 'LC_ALL'}
    return {k: v for k, v in os.environ.items() if k.upper() in allowed}


def health_port(value):
    parsed = urlsplit(value)
    if (parsed.scheme != 'http' or parsed.hostname not in {'127.0.0.1', 'localhost'}
            or parsed.username is not None or parsed.password is not None
            or parsed.path not in {'', '/'} or parsed.query or parsed.fragment
            or not parsed.port or not 1024 <= parsed.port <= 65535
            or any(c.isspace() for c in value) or '?' in value or '#' in value):
        raise ValueError('INVALID_HEALTH_URL')
    return parsed.port


def _ready(root, identity):
    """Require the official client to prove both local readyz AND a successful poll.

    A plain 200 /readyz is insufficient to claim the remote tunnel is usable.
    The client is independently re-verified against its BLAZAR install receipt
    before invoking the official, bounded read-only health probe.
    """
    try:
        port = health_port(read_regular(root / 'health.url', limit=512).decode('ascii').strip())
        if process_identity(identity['pid']) != identity:
            return False
        if not root.name.endswith('.tunnel'):
            return False
        config = root.with_name(root.name[:-len('.tunnel')])
        executable = _verified(config)
        if os.path.normcase(executable) != identity['image']:
            return False
        result = subprocess.run(
            [executable, 'health', '--json', '--url', f'http://127.0.0.1:{port}',
             '--pid', str(identity['pid']), '--require-control-plane-poll'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            env=sanitized_environment(), shell=False, timeout=6, check=False,
            **({'creationflags': subprocess.CREATE_NO_WINDOW} if os.name == 'nt' else {}),
        )
        if result.returncode or len(result.stdout or '') > 16384:
            return False
        report = json.loads(result.stdout)
        return (isinstance(report, dict) and report.get('result') in {'pass', 'ok'}
                and isinstance(report.get('readyz'), dict)
                and report['readyz'].get('ok') is True
                and isinstance(report.get('control_plane_poll'), dict)
                and report['control_plane_poll'].get('ok') is True
                and process_identity(identity['pid']) == identity)
    except (OSError, ValueError, TypeError, KeyError, OwnershipError, InstallError,
            subprocess.SubprocessError):
        return False


def _result(state, reason='', saved=False):
    return {'state': state, 'reason': reason, 'saved': saved,
            'chatgpt_connected': False, 'model_e2e': 'NOT_RUN',
            'reboot_recovery': 'NOT_VERIFIED'}


@contextmanager
def _lock(config):
    """OS advisory lock is released on process death; file never authorizes stop."""
    path = config.absolute().with_name(config.name + '.tunnel.lock')
    no_links(path)
    if not path.exists():
        try:
            private_new_file(path, b'0')
        except InstallError as exc:
            if exc.code != 'FILE_EXISTS':
                raise
    try:
        read_regular(path, private=True)
    except InstallError as exc:
        if exc.code == 'FILE_OPEN_FAILED':
            raise OwnershipError('ACTION_IN_PROGRESS') from None
        raise
    with path.open('r+b') as stream:
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise OwnershipError('ACTION_IN_PROGRESS') from None
        try:
            yield
        finally:
            if os.name == 'nt':
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream, fcntl.LOCK_UN)


def _encode(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':')).encode('utf-8')


def _key(root):
    return read_regular(root / 'receipt.key', limit=32, private=True)


def _write(root, name, data):
    signed = {'data': data, 'mac': hmac.new(_key(root), _encode(data), 'sha256').hexdigest()}
    target = root / name
    no_links(target)
    temporary = root / ('.receipt-' + secrets.token_hex(12))
    private_new_file(temporary, _encode(signed))
    try:
        os.replace(temporary, target)
    finally:
        if temporary.exists():
            temporary.unlink()


def _read(root, name):
    target = root / name
    no_links(target)
    if not target.exists():
        return None
    signed = json.loads(read_regular(target, private=True))
    if not hmac.compare_digest(signed['mac'], hmac.new(_key(root), _encode(signed['data']), 'sha256').hexdigest()):
        raise OwnershipError('OWNERSHIP_UNCERTAIN')
    return signed['data']


def _ensure_root(root):
    no_links(root)
    if root.exists():
        if len(_key(root)) != 32:
            raise OwnershipError('OWNERSHIP_UNCERTAIN')
        return
    stage = private_staging(root.parent, '.tunnel-')
    private_new_file(stage / 'receipt.key', secrets.token_bytes(32))
    # OS rename refuses existing directories on Windows; lock serializes Linux.
    stage.rename(root)


def _profile_hashes(directory):
    return {p.name: hashlib.sha256(read_regular(p)).hexdigest()
            for p in directory.iterdir()}


def _run_init(args, **kwargs):
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, shell=False, timeout=20,
                          check=False,
                          **({'creationflags': subprocess.CREATE_NO_WINDOW} if os.name == 'nt' else {}),
                          **kwargs)


def _spawn(args, **kwargs):
    options = ({'creationflags': subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP}
               if os.name == 'nt' else {'start_new_session': True})
    return subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, shell=False, close_fds=True,
                            **options, **kwargs)


def _verified(config):
    detected = tunnel_client_status(config)
    if not detected.get('installed') or detected.get('source') != 'official_github_verified':
        raise OwnershipError('VERIFIED_CLIENT_REQUIRED')
    exe = Path(detected['client_path']).absolute()
    no_links(exe)
    return str(exe)


def _status(root):
    for pid, child in list(_children.items()):
        if child.poll() is not None:
            del _children[pid]
    owner = _read(root, 'owner.json')
    if owner is None:
        return _result('DISCONNECTED', saved=bool(_read(root, 'profile.json')))
    if owner.get('pending'):
        raise OwnershipError('OWNERSHIP_UNCERTAIN')
    identity = owner['identity']
    actual = process_identity(identity['pid'])
    if actual is None:
        return _result('DISCONNECTED', saved=True)
    if actual != identity:
        raise OwnershipError('OWNERSHIP_UNCERTAIN')
    if _ready(root, identity):
        return _result('READY', saved=True)
    return _result('STARTING' if time.time() - owner['launched'] < 30 else 'UNHEALTHY', saved=True)


def saved_tunnel_id(config):
    """Read only our HMAC-authenticated Portable profile's non-secret ID.

    The ID is an address/identifier for the ChatGPT connector, never a
    credential. It may be shown in this user's localhost wizard after the
    owner previously connected, but is never committed or printed to logs.
    """
    from .chatgpt_tunnel import _validate_tunnel_id
    root = profile_directory(config).parent
    no_links(root)
    if not root.is_dir():
        return None
    receipt = _read(root, 'profile.json')
    if not isinstance(receipt, dict):
        return None
    binding = receipt.get('binding')
    if not isinstance(binding, dict) or binding.get('config') != str(config.absolute()):
        return None
    return _validate_tunnel_id(binding.get('tunnel_id'))


def _connect(config, root, launch, revision, tid):
    from .chatgpt_tunnel import _validate_tunnel_id, _launch_line
    tid = _validate_tunnel_id(tid)
    exe = _verified(config)
    if launch.get('kind') != 'bundled' or launch.get('args_prefix') != [] or not Path(launch.get('command', '')).is_absolute():
        raise OwnershipError('BUNDLED_LAUNCH_REQUIRED')
    current = _status(root)
    receipt = _read(root, 'profile.json')
    command = _launch_line(launch, config.absolute(), platform.system())
    binding = {'config': str(config.absolute()), 'tunnel_id': tid, 'command': command}
    if receipt and receipt['binding'] != binding:
        raise OwnershipError('SAVED_PROFILE_MISMATCH')
    if current['state'] != 'DISCONNECTED':
        if _read(root, 'owner.json')['revision'] != revision:
            raise OwnershipError('SAVED_REVISION_CHANGED')
        return current
    key = lookup(config)
    if not key:
        raise OwnershipError('RUNTIME_KEY_REQUIRED')
    directory = profile_directory(config)
    no_links(directory)
    if receipt:
        if not directory.is_dir() or _profile_hashes(directory) != receipt['files']:
            raise OwnershipError('PROFILE_CHANGED')
    else:
        if directory.exists():
            raise OwnershipError('FOREIGN_PROFILE')
        directory.mkdir(mode=0o700)
        completed = _run_init([exe, 'init', '--sample', 'sample_mcp_stdio_local',
            '--profile', profile_name(config), '--profile-dir', str(directory),
            '--tunnel-id', tid, '--mcp-command', command,
            '--health-listen-addr', '127.0.0.1:0'], env=sanitized_environment(), cwd=str(root))
        files = _profile_hashes(directory)
        if completed.returncode or not files:
            raise OwnershipError('PROFILE_INIT_FAILED')
        receipt = {'binding': binding, 'files': files, 'revision': revision, 'launch': launch}
        _write(root, 'profile.json', receipt)
    if receipt['revision'] != revision or receipt.get('launch') != launch:
        _write(root, 'profile.json', {**receipt, 'revision': revision, 'launch': launch})
    for name in ('health.url', 'client.pid'):
        no_links(root / name)
        if (root / name).exists():
            (root / name).unlink()
    # Persist intent before spawning: a crash in the spawn/receipt window blocks
    # a duplicate child until the owner investigates locally. Never guess a PID.
    _write(root, 'owner.json', {'pending': True})
    env = sanitized_environment()
    env['CONTROL_PLANE_API_KEY'] = key
    try:
        child = _spawn([_verified(config), 'run', '--profile', profile_name(config),
            '--profile-dir', str(directory), '--control-plane.tunnel-id', tid,
            '--health.listen-addr', '127.0.0.1:0', '--health.url-file', str(root / 'health.url'),
            '--pid.file', str(root / 'client.pid')], env=env, cwd=str(root))
        _children[child.pid] = child
    finally:
        env.pop('CONTROL_PLANE_API_KEY', None)
        del key
    identity = process_identity(child.pid)
    if identity is None or identity['image'] != os.path.normcase(exe):
        raise OwnershipError('OWNERSHIP_UNCERTAIN')
    _write(root, 'owner.json', {'identity': identity, 'launched': time.time(), 'revision': revision})
    return _status(root)


def action(config, launch, revision, operation, *, tunnel_id=None, recovery_now=None):
    """Internal API; wizard validates exact consent, saved revision and Core first."""
    root = profile_directory(config).parent
    try:
        if operation not in {'status', 'connect', 'reconnect', 'disconnect', 'recover'}:
            raise OwnershipError('INVALID_ACTION')
        with _lock(config):
            no_links(root)
            if operation == 'recover':
                from .tunnel_recovery import _tick
                return _tick(config, root, recovery_now)
            if not root.exists() and operation in {'status', 'disconnect'}:
                return _result('DISCONNECTED')
            _ensure_root(root)
            if operation in {'connect', 'reconnect', 'disconnect'} and _read(root, 'upgrade.json') is not None:
                raise OwnershipError('UPGRADE_IN_PROGRESS')
            # Persist pause BEFORE a stop attempt, even if ownership is uncertain.
            # Recovery and owner actions share this OS lock, closing the restart race.
            if operation in {'disconnect', 'connect', 'reconnect'}:
                recovery = _read(root, 'recovery.json') or ({'enabled': False} if operation == 'disconnect' else None)
                if recovery:
                    recovery.update(paused=operation == 'disconnect', next_attempt=0, failures=0)
                    _write(root, 'recovery.json', recovery)
            if operation == 'status':
                return _status(root)
            if operation == 'connect':
                return _connect(config, root, launch, revision, tunnel_id)
            current = _status(root)
            receipt = _read(root, 'profile.json')
            if operation == 'reconnect':
                if receipt is None:
                    raise OwnershipError('CONNECT_FIRST')
                if receipt['revision'] != revision:
                    raise OwnershipError('SAVED_REVISION_CHANGED')
                _verified(config)
                if not lookup(config):
                    raise OwnershipError('RUNTIME_KEY_REQUIRED')
                from .chatgpt_tunnel import _launch_line
                if launch.get('kind') != 'bundled' or receipt['binding']['command'] != _launch_line(launch, config.absolute(), platform.system()):
                    raise OwnershipError('SAVED_PROFILE_MISMATCH')
                if _profile_hashes(profile_directory(config)) != receipt['files']:
                    raise OwnershipError('PROFILE_CHANGED')
            if current['state'] != 'DISCONNECTED':
                owner = _read(root, 'owner.json')
                terminate_owned(owner['identity'])
                if process_identity(owner['identity']['pid']) is not None:
                    raise OwnershipError('STOP_NOT_CONFIRMED')
            if operation == 'disconnect':
                return _result('DISCONNECTED', saved=bool(receipt))
            return _connect(config, root, launch, revision, receipt['binding']['tunnel_id'])
    except OwnershipError as exc:
        return _result('ERROR', str(exc))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, InstallError, subprocess.SubprocessError):
        # Neither CLI output, key-store exceptions nor file contents reach HTTP.
        return _result('ERROR', 'LOCAL_STATE_UNAVAILABLE')
