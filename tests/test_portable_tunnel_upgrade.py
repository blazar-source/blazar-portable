"""Offline installer maintenance tests; no real scheduler, vault or tunnel."""
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, MagicMock, patch
import test_portable_tunnel_uninstall as fixtures
from portable import recovery_entry
from portable import tunnel_lifecycle as life
from portable import tunnel_recovery as recovery
from portable import tunnel_upgrade as upgrade
from portable.tunnel_process import OwnershipError


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        fixtures.UninstallTests.setUp(self)
        self.task.Enabled = True
        self.marker = self.install / '.blazar-portable-uninstall'
        self.vault = self.config.with_suffix('.json.tunnel-runtime.dpapi')
        self.vault.write_bytes(b'opaque test bytes')
        self.revision = hashlib.sha256(self.config.read_bytes()).hexdigest()

    def prepare(self):
        return upgrade._prepare(self.exe, self.local, self.sid, scheduler=lambda: self.service)

    def resume(self):
        return upgrade._resume(self.exe, self.local, self.sid, scheduler=lambda: self.service)

    def test_exact_task_pause_resume_preserves_profile(self):
        config, vault = self.config.read_bytes(), self.vault.read_bytes()
        self.assertTrue(self.prepare())
        self.assertFalse(self.task.Enabled)
        self.assertEqual(self.marker.read_bytes(), upgrade.MARKER)
        self.assertEqual(life._read(self.root, upgrade.JOURNAL)['previous'], self.state)
        self.assertEqual(recovery.status(self.config)['state'], 'OFF')
        self.task.Stop.assert_not_called()
        self.folder.DeleteTask.assert_not_called()
        self.assertTrue(self.resume())
        self.assertTrue(self.task.Enabled)
        self.assertEqual(life._read(self.root, 'recovery.json'), self.state)
        self.assertFalse(self.marker.exists())
        self.assertFalse((self.root / upgrade.JOURNAL).exists())
        self.task.Run.assert_called_once_with(None)
        self.assertEqual(self.config.read_bytes(), config)
        self.assertEqual(self.vault.read_bytes(), vault)

    def test_manual_pause_and_disabled_task_preserved(self):
        self.state['paused'] = True
        self.task.Enabled = False
        life._write(self.root, 'recovery.json', self.state)
        self.prepare()
        self.resume()
        self.assertFalse(self.task.Enabled)
        self.assertEqual(life._read(self.root, 'recovery.json'), self.state)
        self.task.Run.assert_not_called()

    def test_repair_interrupted_extraction_only_resumes_verified_package(self):
        blob = self.exe.read_bytes()
        self.prepare()
        self.exe.write_bytes(b'incomplete')
        self.assertTrue(self.prepare())
        with self.assertRaises(Exception):
            self.resume()
        self.assertFalse(self.task.Enabled)
        self.assertTrue(self.marker.exists())
        self.exe.write_bytes(blob)
        self.assertTrue(self.resume())
        self.assertTrue(self.task.Enabled)

    def test_tampered_signed_journal_is_refused(self):
        self.prepare()
        p = self.root / upgrade.JOURNAL
        doc = json.loads(p.read_bytes())
        doc['data']['task_enabled'] = False
        p.write_text(json.dumps(doc))
        with self.assertRaises(Exception):
            self.resume()
        self.assertTrue(self.marker.exists())
        self.assertFalse(self.task.Enabled)
        self.task.Run.assert_not_called()

    def test_foreign_or_custom_task_never_paused(self):
        self.definition.Principal.UserId = 'S-1-5-18'
        with self.assertRaises(OwnershipError):
            self.prepare()
        self.assertFalse(self.marker.exists())
        self.assertTrue(self.task.Enabled)
        self.assertEqual(life._read(self.root, 'recovery.json'), self.state)
        self.task.Stop.assert_not_called()

    def test_no_task_partial_first_install_allows_repair(self):
        self.tasks.clear()
        (self.root / 'recovery.json').unlink()
        self.exe.unlink()
        self.assertFalse(self.prepare())
        self.assertFalse(self.marker.exists())

    def test_missing_task_with_signed_enrollment_refused(self):
        self.tasks.clear()
        with self.assertRaises(OwnershipError):
            self.prepare()
        self.assertFalse(self.marker.exists())

    def test_ordinary_tunnel_actions_blocked_during_upgrade(self):
        self.prepare()
        for op in ('connect', 'reconnect', 'disconnect'):
            result = life.action(self.config, {}, self.revision, op)
            self.assertEqual(result['reason'], 'UPGRADE_IN_PROGRESS')
        result = recovery.configure(self.config, {}, self.revision, False)
        self.assertEqual(result['reason'], 'UPGRADE_IN_PROGRESS')
        self.assertEqual(recovery.status(self.config)['state'], 'OFF')

    def test_config_changed_while_paused_is_not_restored(self):
        self.prepare()
        self.config.write_text('{"different":true}')
        with self.assertRaises(OwnershipError):
            self.resume()
        self.assertFalse(self.task.Enabled)
        self.assertTrue(self.marker.exists())

    def test_no_arbitrary_config_cli(self):
        with patch.object(upgrade, 'run', return_value=0) as runner:
            self.assertEqual(recovery_entry.main(['upgrade-prepare']), 0)
            self.assertEqual(recovery_entry.main(['upgrade-resume']), 0)
            with self.assertRaises(SystemExit):
                recovery_entry.main(['--config', str(self.config), 'upgrade-prepare'])
            self.assertEqual(runner.call_count, 2)

    def test_legacy_wait_is_bounded_and_no_stop(self):
        with patch.object(upgrade, '_file_released', side_effect=[False, True]) as probe, \
                patch.object(upgrade.time, 'sleep') as sleep:
            upgrade._wait_release(self.exe)
            self.assertEqual(probe.call_count, 2)
            sleep.assert_called_once_with(0.5)

    def test_worker_observes_off_without_additional_network_probe(self):
        with patch.object(recovery, 'once', return_value={'state': 'OFFLINE', 'retry_after': 300}) as tick, \
                patch.object(recovery, 'status', return_value={'state': 'OFF'}), \
                patch.object(recovery.time, 'sleep') as sleep:
            self.assertEqual(recovery.run(self.config), 0)
            tick.assert_called_once_with(self.config)
            sleep.assert_called_once_with(5)
