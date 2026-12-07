import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock
spec=importlib.util.spec_from_file_location("maintenance",Path(__file__).resolve().parents[1]/"installers/close-lost-windows-job.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class LostJobTests(unittest.TestCase):
    def setUp(self):
        self.record={"job_id":"fixture","state":"unknown_result","execution_id":"a"*32,
          "job_object":"Local\\BlazarJob-"+"a"*32,"keeper_protocol":m.PROTOCOL,
          "spawn_attempted":True,"pid":11,"process_identity":{"pid":11,"created":"100"},
          "keeper_identity":{"pid":12,"created":"200"}}
        self.native=Mock();self.native.boot_ticks.return_value=10**12
        self.native.gone.return_value=True;self.native.object_absent.return_value=True
    def test_proven_previous_boot_closure_preserves_unknown_result(self):
        proof=m.evidence(self.record,"fixture",self.native)
        closed=m.close_record(self.record,proof,"a"*64)
        self.assertEqual(closed["state"],"interrupted")
        self.assertTrue(closed["outcome_unknown"])
        self.assertTrue(closed["process_exit_confirmed"])
        self.assertNotIn("exit_code",closed)
        self.assertFalse(closed["may_be_running"])
    def test_same_boot_is_denied(self):
        self.native.boot_ticks.return_value=1000
        with self.assertRaises(ValueError):m.evidence(self.record,"fixture",self.native)
    def test_live_root_or_keeper_denied(self):
        self.native.gone.side_effect=[True,False]
        with self.assertRaises(ValueError):m.evidence(self.record,"fixture",self.native)
    def test_existing_job_object_denied(self):
        self.native.object_absent.return_value=False
        with self.assertRaises(ValueError):m.evidence(self.record,"fixture",self.native)
    def test_native_error_not_treated_as_absence(self):
        self.native.object_absent.side_effect=OSError("access denied")
        with self.assertRaises(OSError):m.evidence(self.record,"fixture",self.native)
    def test_malformed_or_non_unknown_receipt_denied(self):
        for changed in [{"state":"running"},{"job_object":"other"},{"journal_error":True},{"exit_code":0},{"keeper_identity":None}]:
            with self.subTest(changed=changed),self.assertRaises(ValueError):
                m.evidence({**self.record,**changed},"fixture",self.native)
if __name__=="__main__":unittest.main()
