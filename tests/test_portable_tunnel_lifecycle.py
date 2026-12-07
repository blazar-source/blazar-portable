"""Synthetic lifecycle tests: never start an official tunnel or enroll a key."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch, Mock

from portable import tunnel_lifecycle as life

TID = 'tunnel_0123456789abcdef0123456789abcdef'


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        life._children.clear()
        self.addCleanup(life._children.clear)
        self.temp = tempfile.TemporaryDirectory(dir=Path.cwd())
        self.addCleanup(self.temp.cleanup)
        self.config = Path(self.temp.name) / 'settings.json'
        self.config.write_text('{}')
        self.exe = Path(self.temp.name) / 'tunnel-client.exe'
        self.exe.write_bytes(b'synthetic')
        self.launch = {'kind': 'bundled', 'command': str(self.exe), 'args_prefix': []}
        self.running = False
        self.identity = {'pid': 12345, 'image': os.path.normcase(str(self.exe)), 'started': '123', 'boot': 'test'}
        def init(args, **kw):
            self.assertNotIn('CONTROL_PLANE_API_KEY', kw['env'])
            directory = Path(args[args.index('--profile-dir') + 1])
            name = args[args.index('--profile') + 1]
            (directory / (name + '.yaml')).write_text('synthetic profile')
            return subprocess.CompletedProcess(args, 0)
        def spawn(*args, **kw):
            self.running = True
            self.spawn_environment = dict(kw['env'])
            child = Mock(pid=12345)
            child.poll.return_value = None
            return child
        def stop(identity):
            self.assertEqual(identity, self.identity)
            self.running = False
        for name, value in (
            ('tunnel_client_status', Mock(return_value={'installed': True, 'source': 'official_github_verified', 'client_path': str(self.exe)})),
            ('lookup', Mock(return_value='sk-SYNTHETIC_0123456789')),
            ('_run_init', Mock(side_effect=init)),
            ('_spawn', Mock(side_effect=spawn)),
            ('process_identity', Mock(side_effect=lambda pid: self.identity if self.running else None)),
            ('terminate_owned', Mock(side_effect=stop)),
            ('_ready', Mock(return_value=True)),
        ):
            mocked = patch.object(life, name, value).start()
            self.addCleanup(patch.stopall)
            setattr(self, name, mocked)

    def act(self, action, tid=None):
        return life.action(self.config, self.launch, 'revision', action, tunnel_id=tid)

    def test_connect_duplicate_adopt_disconnect_reconnect(self):
        self.assertEqual(self.act('status')['state'], 'DISCONNECTED')
        self.assertEqual(self.act('connect', TID)['state'], 'READY')
        self.assertEqual(self.act('connect', TID)['state'], 'READY')
        self._spawn.assert_called_once()
        self.assertEqual(self.act('reconnect')['state'], 'READY')
        self.assertEqual(self._spawn.call_count, 2)
        self.assertEqual(self._run_init.call_count, 1)
        self.assertEqual(self.act('disconnect')['state'], 'DISCONNECTED')
        self.assertEqual(self.act('disconnect')['state'], 'DISCONNECTED')
        self.assertEqual(self.terminate_owned.call_count, 2)

    def test_saved_tunnel_id_is_owner_authenticated_and_read_only(self):
        self.assertIsNone(life.saved_tunnel_id(self.config))
        self.assertEqual(self.act('connect', TID)['state'], 'READY')
        root=life.profile_directory(self.config).parent
        before=sorted(p.name for p in root.iterdir())
        self.assertEqual(life.saved_tunnel_id(self.config), TID)
        self.assertEqual(before, sorted(p.name for p in root.iterdir()))
        self.assertIsNone(life.saved_tunnel_id(self.config.with_name('foreign.json')))
        # A foreign or corrupted receipt must not be silently adopted.
        path=root/'profile.json'
        tampered=json.loads(path.read_text())
        tampered['data']['binding']['tunnel_id']='tunnel_broken_not_authorized'
        path.write_text(json.dumps(tampered))
        with self.assertRaises(Exception):
            life.saved_tunnel_id(self.config)

    def test_key_only_in_sanitized_child_environment(self):
        with patch.dict(os.environ, {'OPENAI_API_KEY': 'foreign', 'CONTROL_PLANE_BASE_URL': 'https://evil', 'AWS_SECRET_ACCESS_KEY': 'foreign', 'MCP_COMMAND': 'evil'}):
            result = self.act('connect', TID)
        args, kw = self._spawn.call_args
        self.assertNotIn('sk-SYNTHETIC', str(args))
        self.assertEqual(self.spawn_environment['CONTROL_PLANE_API_KEY'], 'sk-SYNTHETIC_0123456789')
        for name in ('OPENAI_API_KEY', 'CONTROL_PLANE_BASE_URL', 'AWS_SECRET_ACCESS_KEY', 'MCP_COMMAND'):
            self.assertNotIn(name, kw['env'])
        self.assertFalse(result['chatgpt_connected'])
        for file in life.profile_directory(self.config).parent.rglob('*'):
            if file.is_file():
                self.assertNotIn(b'sk-SYNTHETIC', file.read_bytes())

    def test_missing_key_unverified_and_source_block_execution(self):
        self.lookup.return_value = None
        self.assertEqual(self.act('connect', TID)['reason'], 'RUNTIME_KEY_REQUIRED')
        self._spawn.assert_not_called()
        self._run_init.assert_not_called()
        self.lookup.return_value = 'sk-SYNTHETIC_0123456789'
        self.tunnel_client_status.return_value['source'] = 'path'
        self.assertEqual(self.act('connect', TID)['reason'], 'VERIFIED_CLIENT_REQUIRED')
        self._run_init.assert_not_called()

    def test_foreign_profile_and_modified_profile_rejected(self):
        root = life.profile_directory(self.config)
        root.mkdir(parents=True)
        (root / (life.profile_name(self.config) + '.yaml')).write_text('foreign')
        self.assertEqual(self.act('connect', TID)['state'], 'ERROR')
        self._run_init.assert_not_called()

    def test_owner_tamper_and_pid_reuse_never_stop(self):
        self.act('connect', TID)
        self.process_identity.side_effect = lambda pid: {**self.identity, 'started': 'different'}
        self.assertEqual(self.act('disconnect')['reason'], 'OWNERSHIP_UNCERTAIN')
        self.terminate_owned.assert_not_called()
        self.assertEqual(self.act('connect', TID)['state'], 'ERROR')
        self._spawn.assert_called_once()

    def test_stale_pid_and_unhealthy(self):
        self.act('connect', TID)
        self.running = False
        self.assertEqual(self.act('status')['state'], 'DISCONNECTED')
        self.assertEqual(self.act('connect', TID)['state'], 'READY')
        self._ready.return_value = False
        with patch.object(life.time, 'time', return_value=10**12):
            self.assertEqual(self.act('status')['state'], 'UNHEALTHY')

    def test_health_url_parser_no_ssrf(self):
        for value in ('https://127.0.0.1:1234', 'http://evil:1234', 'http://localhost:80', 'http://127.0.0.1:1234/redirect', 'http://u@localhost:1234', 'http://localhost:1234?x', 'http://127.1:1234', 'http://localhost:0', 'http://localhost:65536'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                life.health_port(value)
        self.assertEqual(life.health_port('http://127.0.0.1:49152'), 49152)
        self.assertEqual(life.health_port('http://localhost:32000/'), 32000)

    def test_invalid_tunnel_id(self):
        for value in ('--help', 'tunnel_bad', None, {}, 'https://host'):
            self.assertEqual(self.act('connect', value)['state'], 'ERROR')
        self._spawn.assert_not_called()

    def test_receipt_tampering_does_not_authorize_stop(self):
        self.act('connect', TID)
        path = life.profile_directory(self.config).parent / 'owner.json'
        signed = json.loads(path.read_text())
        signed['data']['identity']['pid'] = 99999
        path.write_text(json.dumps(signed))
        self.assertEqual(self.act('disconnect')['reason'], 'OWNERSHIP_UNCERTAIN')
        self.terminate_owned.assert_not_called()

    def test_changed_profile_and_config_fail_closed(self):
        self.act('connect', TID)
        path = next(life.profile_directory(self.config).iterdir())
        path.write_text('foreign changed command')
        self.assertEqual(self.act('reconnect')['reason'], 'PROFILE_CHANGED')
        self.terminate_owned.assert_not_called()
        self.act('disconnect')
        self.assertEqual(self.act('connect', TID)['reason'], 'PROFILE_CHANGED')
        self._spawn.assert_called_once()

    def test_crash_gap_and_competing_wizard_fail_closed(self):
        self.act('connect', TID)
        root = life.profile_directory(self.config).parent
        life._write(root, 'owner.json', {'pending': True})
        self.assertEqual(self.act('connect', TID)['reason'], 'OWNERSHIP_UNCERTAIN')
        self.terminate_owned.assert_not_called()
        with life._lock(self.config):
            self.assertEqual(self.act('connect', TID)['reason'], 'ACTION_IN_PROGRESS')
        self._spawn.assert_called_once()

    def test_starting_and_revision_guard(self):
        self._ready.return_value = False
        self.assertEqual(self.act('connect', TID)['state'], 'STARTING')
        self.assertEqual(life.action(self.config, self.launch, 'changed', 'reconnect')['reason'], 'SAVED_REVISION_CHANGED')
        self.terminate_owned.assert_not_called()

    def test_absent_owned_profile_not_reinitialized(self):
        self.act('connect', TID)
        self.act('disconnect')
        next(life.profile_directory(self.config).iterdir()).unlink()
        self.assertEqual(self.act('connect', TID)['reason'], 'PROFILE_CHANGED')
        self._run_init.assert_called_once()

    def test_source_bundle_gate(self):
        self.launch['kind'] = 'source'
        self.assertEqual(self.act('connect', TID)['reason'], 'BUNDLED_LAUNCH_REQUIRED')
        self._run_init.assert_not_called()

    def test_health_probe_pins_loopback_and_requires_poll(self):
        # Test the real probe, not the mocked lifecycle dependency.
        root = life.profile_directory(self.config).parent
        root.mkdir(exist_ok=True)
        (root / 'health.url').write_text('http://localhost:43210')
        self.running = True
        report = {'result': 'fail', 'readyz': {'ok': True},
                  'control_plane_poll': {'ok': False}}
        def fake_health(args, **kw):
            return subprocess.CompletedProcess(args, 2, json.dumps(report), '')
        with patch.object(life.subprocess, 'run', side_effect=fake_health) as run:
            self.assertFalse(REAL_READY(root, self.identity))
        args, kwargs = run.call_args
        self.assertIn('--require-control-plane-poll', args[0])
        self.assertEqual(args[0][args[0].index('--url') + 1],
                         'http://127.0.0.1:43210')
        self.assertEqual(args[0][args[0].index('--pid') + 1], '12345')
        self.assertNotIn('CONTROL_PLANE_API_KEY', kwargs['env'])
        # Official tunnel-client v0.0.21 returns result="ok", while
        # older releases returned "pass". Both require successful real
        # readyz and control-plane poll; plain HTTP 200 is not enough.
        for marker in ('ok', 'pass'):
            good={'result':marker,'readyz':{'ok':True},
                  'control_plane_poll':{'ok':True}}
            with patch.object(life.subprocess,'run',
                              return_value=subprocess.CompletedProcess(
                                  [],0,json.dumps(good),'')):
                self.assertTrue(REAL_READY(root,self.identity))
            for broken in (
                {**good,'readyz':{'ok':False}},
                {**good,'control_plane_poll':{'ok':False}},
                {**good,'result':'fail'},
            ):
                with patch.object(life.subprocess,'run',
                                  return_value=subprocess.CompletedProcess(
                                      [],0,json.dumps(broken),'')):
                    self.assertFalse(REAL_READY(root,self.identity))


REAL_READY = life._ready


if __name__ == '__main__':
    unittest.main()
