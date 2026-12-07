"""Offline recovery tests. Process, health, vault and startup providers are synthetic."""
import hashlib
from unittest.mock import Mock, patch
import test_portable_tunnel_lifecycle as fixtures
from portable import tunnel_lifecycle as life
from portable import tunnel_recovery as recovery


class RecoveryTests(fixtures.LifecycleTests):
    def setUp(self):
        super().setUp()
        self.revision = hashlib.sha256(self.config.read_bytes()).hexdigest()
        self.provider = Mock()
        self.provider.preview.return_value = {'available': True, 'reason': ''}
        self.provider.spec.return_value = {'provider': 'synthetic'}

    def act(self, operation, tid=None):
        return life.action(self.config, self.launch, self.revision, operation, tunnel_id=tid)

    def enable(self):
        return recovery.configure(self.config, self.launch, self.revision, True, provider=self.provider)

    def test_opt_out_does_nothing(self):
        self.assertEqual(recovery.once(self.config)['state'], 'OFF')
        self._spawn.assert_not_called()
        self.lookup.assert_not_called()
        self.assertFalse(life.profile_directory(self.config).parent.exists())

    def test_pending_pause_resume_and_disable(self):
        self.assertEqual(self.enable()['state'], 'PENDING')
        self.assertEqual(recovery.once(self.config)['state'], 'PENDING')
        self.act('connect', fixtures.TID)
        self.assertEqual(recovery.once(self.config)['state'], 'READY')
        self.act('disconnect')
        self.assertEqual(recovery.once(self.config)['state'], 'PAUSED')
        self._spawn.assert_called_once()
        self.act('connect', fixtures.TID)
        self.assertEqual(recovery.once(self.config)['state'], 'READY')
        recovery.configure(self.config, self.launch, self.revision, False, provider=self.provider)
        self.assertEqual(recovery.once(self.config)['state'], 'OFF')
        self.assertTrue(self.running, 'disable does not disconnect')

    def test_offline_never_kills_live_process_and_crash_backoff(self):
        self.act('connect', fixtures.TID)
        self.enable()
        self._ready.return_value = False
        first = recovery.once(self.config, now=1000)
        self.assertEqual(first['state'], 'OFFLINE')
        self.assertGreaterEqual(first['retry_after'], 5)
        self.running = False
        recovery.once(self.config, now=1001)
        self._spawn.assert_called_once()
        self._ready.return_value = True
        self.assertEqual(recovery.once(self.config, now=1400)['state'], 'READY')
        self.assertEqual(self._spawn.call_count, 2)
        self.terminate_owned.assert_not_called()

    def test_missing_key_and_binary_fail_closed(self):
        self.act('connect', fixtures.TID)
        self.enable()
        self.running = False
        self.lookup.return_value = None
        self.assertEqual(recovery.once(self.config, now=1000)['state'], 'AUTH_REQUIRED')
        self.lookup.return_value = 'synthetic'
        self.tunnel_client_status.return_value['installed'] = False
        self.assertEqual(recovery.once(self.config, now=1400)['reason'], 'VERIFIED_CLIENT_REQUIRED')
        self._spawn.assert_called_once()

    def test_revision_and_tamper_no_launch(self):
        self.act('connect', fixtures.TID)
        self.enable()
        self.running = False
        self.config.write_text('{"changed":true}')
        self.assertEqual(recovery.once(self.config)['state'], 'PENDING')
        self._spawn.assert_called_once()
        root = life.profile_directory(self.config).parent
        (root / 'recovery.json').write_text('{}')
        self.assertEqual(recovery.once(self.config)['state'], 'ERROR')

    def test_run_sleeps_and_exits_off(self):
        with patch.object(recovery, 'once', side_effect=[{'state':'OFFLINE', 'retry_after':0}, {'state':'OFF'}]), patch.object(recovery.time, 'sleep') as sleep:
            recovery.run(self.config)
        sleep.assert_called_once_with(5)

    def test_provider_failure_never_enables(self):
        self.provider.enable.side_effect = life.OwnershipError('FOREIGN_STARTUP_OBJECT')
        self.assertEqual(self.enable()['reason'], 'FOREIGN_STARTUP_OBJECT')
        self.assertFalse(recovery.status(self.config)['enabled'])

    def test_quiet_gate_preserves_pending_opt_in(self):
        self.provider.preview.return_value = {'available': False, 'reason': 'WINDOWED_LAUNCHER_REQUIRED'}
        result = self.enable()
        self.assertTrue(result['enabled'])
        self.assertFalse(result['enrolled'])
        self.assertEqual(result['state'], 'PENDING')
        self.provider.enable.assert_not_called()
