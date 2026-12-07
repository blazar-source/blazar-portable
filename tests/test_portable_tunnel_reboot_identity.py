"""Windows real host SID/local-account rename tests; no scheduler writes."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock

from portable.tunnel_startup import (
    WindowsProvider, _same_windows_account, _same_windows_logon_trigger,
    QUIET_RECHECK_START, QUIET_RECHECK_INTERVAL, QUIET_RECHECK_DURATION
)


@unittest.skipUnless(os.name == "nt", "Windows Task Scheduler account-name normalization")
class RebootIdentityTests(unittest.TestCase):
    def setUp(self):
        import win32security
        from installers.safe_files import _current_sid
        self.sid = _current_sid()
        sid_obj = win32security.ConvertStringSidToSid(self.sid)
        self.username, domain, user_type = win32security.LookupAccountSid(None, sid_obj)
        if domain.casefold() != os.environ.get("COMPUTERNAME", "").casefold():
            self.skipTest("local Windows account required for machine-rename case")
        self.old = "OLDHOST-QA-001\\" + self.username
        self.assertNotEqual(domain.casefold(), "oldhost-qa-001")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / "settings.json"
        self.config.write_text("{}", encoding="utf-8")
        self.exe = self.root / "BLAZAR-Portable-Recovery.exe"
        self.exe.write_bytes(b"synthetic; not a runnable EXE")
        self.provider = WindowsProvider(
            self.config, {"kind":"bundled", "command":str(self.exe), "args_prefix":[]},
            user=self.sid,
            scheduler=lambda: MagicMock(),
        )

    def _def(self, spec, *, principal=None, trigger=None, description=None, action=None):
        d = MagicMock()
        d.RegistrationInfo.Description = description if description is not None else json.dumps(spec, sort_keys=True)
        d.Principal.UserId = principal if principal is not None else self.sid
        d.Principal.LogonType = 3
        d.Principal.RunLevel = 0
        d.Actions.Count = 1
        d.Triggers.Count = 2
        d.Settings.MultipleInstances = 2
        a = d.Actions.Item.return_value
        a.Type, a.Path, a.Arguments, a.WorkingDirectory = 0, action or spec["command"], spec["arguments"], None
        t = MagicMock(Type=9)
        t.UserId = trigger or self.old
        timer = MagicMock(Type=2)
        timer.StartBoundary = QUIET_RECHECK_START
        timer.DaysInterval = 1
        timer.Repetition.Interval = QUIET_RECHECK_INTERVAL
        timer.Repetition.Duration = QUIET_RECHECK_DURATION
        timer.Enabled = True
        d.Triggers.Item.side_effect = lambda n: t if n == 1 else timer
        return d

    def test_quiet_timer_cannot_be_modified_to_one_minute(self):
        with unittest.mock.patch.object(self.provider, "_launcher", return_value=self.exe):
            spec=self.provider.spec()
        definition=self._def(spec)
        self.assertTrue(WindowsProvider._matches(definition, spec))
        definition.Triggers.Item(2).Repetition.Interval='PT1M'
        self.assertFalse(WindowsProvider._matches(definition, spec))

    def test_strict_principal_does_not_accept_old_hostname(self):
        self.assertFalse(_same_windows_account(self.old, self.sid))
        self.assertTrue(_same_windows_account(self.sid, self.sid))

    def test_login_trigger_recognizes_old_local_machine_after_rename(self):
        self.assertTrue(_same_windows_logon_trigger(self.old, self.sid))
        self.assertFalse(_same_windows_logon_trigger(self.old, "S-1-5-18"))
        self.assertFalse(_same_windows_logon_trigger("NT AUTHORITY\\"+self.username, self.sid))
        self.assertFalse(_same_windows_logon_trigger("OLDHOST-QA-001\\unknown-not-local-122", self.sid))
        self.assertFalse(_same_windows_logon_trigger("domain/path\\"+self.username, self.sid))

    def test_task_ownership_requires_signed_description_and_true_principal(self):
        with unittest.mock.patch.object(self.provider, "_launcher", return_value=self.exe):
            spec=self.provider.spec()
        self.assertTrue(WindowsProvider._matches(self._def(spec), spec))
        self.assertFalse(WindowsProvider._matches(self._def(spec, principal="S-1-5-18"),spec))
        self.assertFalse(WindowsProvider._matches(self._def(spec, description="foreign"),spec))
        self.assertFalse(WindowsProvider._matches(self._def(spec, action="C:\\foreign.exe"),spec))
        self.assertFalse(WindowsProvider._matches(self._def(spec, trigger="nt authority\\"+self.username),spec))


if __name__ == "__main__":
    unittest.main()
