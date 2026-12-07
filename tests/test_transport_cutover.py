"""Fault-injected transition policy; no production operations."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from installers.safe_files import private_staging
from installers.transport_cutover import (Transaction,CutoverError,digest,old_healthy,
                                            new_healthy,FORWARD)


class Crash(BaseException):
    pass


class Fixture:
    def __init__(self):
        self.plan={"version":1,"id":"a"*32,"profile":"fixture",
                   "before_sha256":"b"*64,"after_sha256":"c"*64,
                   "continuity_sha256":"d"*64}
        self.policy=self.plan["before_sha256"]
        self.old=True
        self.new=False
        self.log=[]
        self.admission=True
        self.rescue=True
        self.verified=True
        self.continuity=self.plan["continuity_sha256"]
        self.fail_start=False
        self.fail_restore=False

    def observe(self,plan):
        assert plan==self.plan
        return {"policy":self.policy,"old_running":self.old,"new_running":self.new,
                "old_signed":self.old,"new_signed":self.new,
                "continuity_sha256":self.continuity,"ownership_verified":self.verified}

    def preflight(self,plan):
        return self.admission

    def rescue_preflight(self,plan):
        return self.rescue

    def activate_policy(self,plan):
        assert self.policy==plan["before_sha256"] and self.old and not self.new
        self.policy=plan["after_sha256"];self.log.append("activate_policy")

    def stop_old(self,plan):
        assert self.old and not self.new and self.policy==plan["after_sha256"]
        self.old=False;self.log.append("stop_old")

    def start_new(self,plan):
        assert not self.old and not self.new and self.policy==plan["after_sha256"]
        self.log.append("start_new")
        if self.fail_start:raise OSError("fixture start failed")
        self.new=True

    def stop_new(self,plan):
        assert self.new and not self.old
        self.new=False;self.log.append("stop_new")

    def restore_policy(self,plan):
        assert not self.new and self.policy==plan["after_sha256"]
        self.policy=plan["before_sha256"];self.log.append("restore_policy")

    def restore_old(self,plan):
        assert not self.old and not self.new and self.policy==plan["before_sha256"]
        self.log.append("restore_old")
        if self.fail_restore:raise OSError("fixture restore failed")
        self.old=True


class TransactionTests(unittest.TestCase):
    def make(self,fault=None):
        tmp=tempfile.TemporaryDirectory(prefix="blazar-tx-test-")
        self.addCleanup(tmp.cleanup)
        d=private_staging(Path(tmp.name),"journal-")
        backend=Fixture()
        tx=Transaction.prepare(d,backend.plan,backend,fault=fault)
        return d,backend,tx,digest(backend.plan)

    def test_commit_and_no_second_apply(self):
        d,b,t,h=self.make()
        result=t.execute(h)
        self.assertEqual(result["phase"],"committed")
        self.assertTrue(new_healthy(b.observe(b.plan),b.plan))
        log=list(b.log)
        self.assertEqual(Transaction(d,b).recover(h),result)
        with self.assertRaises(CutoverError):Transaction(d,b).execute(h)
        self.assertEqual(log,b.log)

    def test_admission_denied_no_effect(self):
        d,b,t,h=self.make();b.admission=False
        with self.assertRaises(CutoverError):t.execute(h)
        self.assertEqual(t.status(h)["phase"],"prepared")
        self.assertEqual(b.log,[])

    def test_independent_rescue_must_be_available_before_any_effect(self):
        d,b,t,h=self.make();b.rescue=False
        with self.assertRaises(CutoverError):t.execute(h)
        self.assertEqual(t.status(h)["phase"],"prepared")
        self.assertEqual(b.log,[])

    def test_conflicting_controller_observation_refuses_action(self):
        d,b,t,h=self.make();b.new=True
        with self.assertRaises(CutoverError):t.execute(h)
        self.assertEqual(b.log,[])

    def test_coordinator_lease_excludes_concurrent_rescue(self):
        from agents.windows.tunnel_process import LockBusy
        d,b,t,h=self.make()
        with t.lock:
            with self.assertRaises(LockBusy):Transaction(d,b).recover(h)
        self.assertEqual(t.status(h)["phase"],"prepared")
        self.assertEqual(b.log,[])

    def test_wrong_digest_denied(self):
        d,b,t,h=self.make()
        with self.assertRaises(CutoverError):t.execute("f"*64)
        self.assertEqual(b.log,[])

    def test_every_forward_crash_boundary_reconciles(self):
        points=["after_"+p for p in FORWARD[1:]]
        points+=["effect_"+p for p in ("policy_intent","stop_old_intent","start_new_intent")]
        for point in points:
            with self.subTest(point=point):
                def fail(current):
                    if current==point:raise Crash()
                d,b,t,h=self.make(fail)
                with self.assertRaises(Crash):t.execute(h)
                n=b.log.count("start_new")
                result=Transaction(d,b).recover(h)
                if point=="after_committed":
                    self.assertEqual(result["phase"],"committed")
                    self.assertTrue(new_healthy(b.observe(b.plan),b.plan))
                else:
                    self.assertEqual(result["phase"],"rolled_back")
                    self.assertTrue(old_healthy(b.observe(b.plan),b.plan))
                self.assertEqual(b.log.count("start_new"),n)
                with self.assertRaises(CutoverError):Transaction(d,b).execute(h)

    def test_replacement_start_error_rolls_back(self):
        d,b,t,h=self.make();b.fail_start=True
        self.assertEqual(t.execute(h)["phase"],"rolled_back")
        self.assertTrue(old_healthy(b.observe(b.plan),b.plan))

    def test_every_rescue_effect_boundary_reconciles(self):
        points=["after_rollback_intent","after_stop_new_intent","effect_stop_new_intent",
                "after_restore_policy_intent","effect_restore_policy_intent",
                "after_restore_old_intent","effect_restore_old_intent","after_rolled_back"]
        for point in points:
            with self.subTest(point=point):
                def first(p):
                    if p=="effect_start_new_intent":raise Crash()
                d,b,t,h=self.make(first)
                with self.assertRaises(Crash):t.execute(h)
                def second(p):
                    if p==point:raise Crash()
                with self.assertRaises(Crash):Transaction(d,b,fault=second).recover(h)
                result=Transaction(d,b).recover(h)
                self.assertEqual(result["phase"],"rolled_back")
                self.assertTrue(old_healthy(b.observe(b.plan),b.plan))
                self.assertEqual(b.log.count("start_new"),1)
                self.assertEqual(b.log.count("restore_old"),1)

    def test_unverified_ownership_or_continuity_never_mutates(self):
        for attr,value in (("verified",False),("continuity","f"*64)):
            with self.subTest(attr=attr):
                d,b,t,h=self.make();setattr(b,attr,value)
                with self.assertRaises(CutoverError):t.execute(h)
                self.assertEqual(b.log,[])

    def test_recovery_required_preserves_ambiguous_state(self):
        def fail(p):
            if p=="effect_start_new_intent":raise Crash()
        d,b,t,h=self.make(fail)
        with self.assertRaises(Crash):t.execute(h)
        b.verified=False
        log=list(b.log)
        self.assertEqual(Transaction(d,b).recover(h)["phase"],"recovery_required")
        self.assertEqual(b.log,log)
        b.verified=True
        self.assertEqual(Transaction(d,b).recover(h)["phase"],"rolled_back")

    def test_restore_failure_not_reported_as_success(self):
        d,b,t,h=self.make();b.fail_start=b.fail_restore=True
        self.assertEqual(t.execute(h)["phase"],"recovery_required")
        b.fail_restore=False
        self.assertEqual(Transaction(d,b).recover(h)["phase"],"rolled_back")

    def test_unavailable_independent_rescue_refuses_effect(self):
        def fail(p):
            if p=="effect_start_new_intent":raise Crash()
        d,b,t,h=self.make(fail)
        with self.assertRaises(Crash):t.execute(h)
        b.rescue=False;log=list(b.log)
        with self.assertRaises(CutoverError):Transaction(d,b).recover(h)
        self.assertEqual(log,b.log)

if __name__=="__main__":unittest.main()
