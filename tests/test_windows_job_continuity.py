"""Read-only continuity evidence rejects ambiguous/unknown ownership."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock

spec=importlib.util.spec_from_file_location("continuity",Path(__file__).resolve().parents[1]/"installers/inspect-windows-job-continuity.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def ident(pid): return {"pid":pid,"created":str(1000+pid)}

class ContinuityTests(unittest.TestCase):
    def setUp(self):
        self.row={"job_id":"fixture","state":"running","execution_id":"a"*32,
                  "job_object":"Local\\BlazarJob-"+"a"*32,
                  "keeper_protocol":m.PROTOCOL,"spawn_attempted":True,
                  "pid":11,"process_identity":ident(11),"keeper_identity":ident(12)}
        self.native=Mock()
        self.native.open_process.side_effect=lambda v:v["pid"]
        self.native.open_job.return_value=50
        self.native.member.side_effect=lambda p,j:p in {11,14}
        self.native.active_count.return_value=2

    def inspect(self, row=None, **kw):
        return m.inspect(self.row if row is None else row,"fixture",self.native,**kw)

    def test_exact_membership_and_disjoint_ownership(self):
        r=self.inspect(separate=[ident(13)],members=[ident(14)])
        self.assertTrue(r["root_in_job"] and r["keeper_outside_job"])
        self.assertEqual(r["active_processes"],2)
        self.assertFalse(r["maintenance_authorized"])
        self.assertEqual(self.native.close.call_count,5)

    def test_unknown_terminal_and_wrong_binding_rejected(self):
        for delta in [{"state":"unknown_result"},{"state":"finished"},{"journal_error":True},
                      {"exit_code":0},{"job_object":"wrong"},{"keeper_protocol":"wrong"},
                      {"pid":12},{"keeper_identity":None},{"spawn_attempted":False},
                      {"process_exit_confirmed":True}]:
            with self.subTest(delta=delta),self.assertRaises(ValueError):
                self.inspect({**self.row,**delta})
        self.native.open_job.assert_not_called()

    def test_separate_process_is_workload_member(self):
        with self.assertRaises(ValueError):self.inspect(separate=[ident(14)])
        self.assertEqual(self.native.close.call_count,4)

    def test_expected_member_is_outside_job(self):
        with self.assertRaises(ValueError):self.inspect(members=[ident(13)])

    def test_duplicate_and_invalid_identities_denied(self):
        for separate in ([ident(11)],[ident(13),ident(13)],[{"pid":13,"created":"0"}]):
            with self.subTest(separate=separate),self.assertRaises(ValueError):
                self.inspect(separate=separate)
        self.native.open_job.assert_not_called()

    def test_access_denied_not_a_success(self):
        self.native.open_process.side_effect=PermissionError("fixture denied")
        with self.assertRaises(PermissionError):self.inspect()
        self.native.close.assert_called_once_with(50)

    def test_keeper_must_be_separate(self):
        self.native.member.side_effect=lambda p,j:True
        with self.assertRaises(ValueError):self.inspect()

    def test_process_exit_during_observation_denied(self):
        self.native.check_process.side_effect=ValueError("identity changed")
        with self.assertRaises(ValueError):self.inspect()
        self.assertEqual(self.native.close.call_count,3)

    def test_inconsistent_active_count_denied(self):
        self.native.active_count.return_value=0
        with self.assertRaises(ValueError):self.inspect()

if __name__=="__main__":unittest.main()
