"""Deterministic worker policy and real delayed signed HTTP fixtures.

No production tunnel, pairing, process, service or network endpoint is used.
"""
import contextlib
import json
import secrets
import threading
import time
import unittest
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from agents.windows.tunnel_policy import DEFAULT_TIMING, ProbeFailureWindow, RetryPolicy
from agents.windows import tunnel_runtime as rt
from agents.windows.agent_channel import AgentChannel, ChannelError, send_json
import test_tunnel_recovery as base_tests
from test_tunnel_recovery import SignedAgent


class PolicyTests(unittest.TestCase):
    def test_previously_verified_three_misses_do_not_close(self):
        w = ProbeFailureWindow(dict(DEFAULT_TIMING))
        self.assertEqual(w.grace_seconds, 108)
        self.assertFalse(w.observe(0, local_ok=True, remote_ok=True))
        for t in (15, 30, 45, 60, 75, 90, 105, 120):
            self.assertFalse(w.observe(t, local_ok=True, remote_ok=False))
        self.assertTrue(w.observe(123, local_ok=True, remote_ok=False))

    def test_recovered_remote_clears_failure_window(self):
        w = ProbeFailureWindow(dict(DEFAULT_TIMING))
        w.observe(0, local_ok=True, remote_ok=True)
        for t in (15, 30, 45):
            w.observe(t, local_ok=True, remote_ok=False)
        self.assertFalse(w.observe(46, local_ok=True, remote_ok=True))
        self.assertEqual(w.failures, 0)
        self.assertIsNone(w.first_failure)
        self.assertFalse(w.observe(200, local_ok=True, remote_ok=False))

    def test_local_unavailable_breaks_consecutive_evidence(self):
        w = ProbeFailureWindow(dict(DEFAULT_TIMING))
        w.observe(0, local_ok=True, remote_ok=True)
        for t in (15, 30, 45):
            w.observe(t, local_ok=True, remote_ok=False)
        w.observe(160, local_ok=False, remote_ok=False)
        self.assertTrue(w.verified)
        self.assertEqual(w.failures, 0)
        self.assertFalse(w.observe(200, local_ok=True, remote_ok=False))
        self.assertFalse(w.observe(215, local_ok=True, remote_ok=False))

    def test_initial_failed_route_keeps_existing_threshold(self):
        w = ProbeFailureWindow(dict(DEFAULT_TIMING))
        self.assertFalse(w.observe(15, local_ok=True, remote_ok=False, eligible=False))
        self.assertFalse(w.observe(30, local_ok=True, remote_ok=False))
        self.assertFalse(w.observe(45, local_ok=True, remote_ok=False))
        self.assertTrue(w.observe(60, local_ok=True, remote_ok=False))

    def test_previously_verified_route_sticky_only_for_health_failure(self):
        p = RetryPolicy(dict(DEFAULT_TIMING), ["direct", "relay", "wss"])
        p.route_index = 2
        p.failed(1, 0, rotate=False)
        p.failed(2, 0, rotate=False)
        self.assertEqual(p.route, "wss")
        p.failed(3, 0)
        p.failed(4, 0)
        self.assertEqual(p.route, "direct")

    def test_only_fixed_diagnostics_are_retained(self):
        d = rt.safe_probe_diagnostic(dict(phase="remote", code="timeout", local_ms=25,
              remote_ms=4000, elapsed_ms=4025, secret="PRIVATE", url="https://secret",
              recheck_ms=-1))
        self.assertEqual(d, dict(phase="remote", code="timeout", local_ms=25,
              remote_ms=4000, elapsed_ms=4025))
        self.assertIsNone(rt.safe_probe_diagnostic(dict(phase="remote", code="private-url")))
        try:
            try: raise TimeoutError("PRIVATE")
            except TimeoutError as e: raise ChannelError("Agent channel unavailable", 503) from e
        except ChannelError as e:
            self.assertEqual(rt.probe_error(e), "timeout")


class DelayedSignedEndpoint:
    def __init__(self, channel):
        self.delay = 0
        self.channel = channel
        outer = self
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                try:
                    self._channel_context = outer.channel.authorize("GET", self.path, self.headers)
                    outer.channel.verify_body(self._channel_context, b"")
                    time.sleep(outer.delay)
                    send_json(self, outer.channel, 200, {
                        "ok": True, "agent": "blazar-windows-executor",
                        "channel": {"protocol": "hmac-v1", "epoch": outer.channel.epoch}})
                except (OSError, ChannelError):
                    pass
            def log_message(self, *_): pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)


class WireTests(unittest.TestCase):
    def setUp(self):
        # Reuse the production test's private staging/pairing setup only.
        base_tests.RuntimeTests.setUp(self)
    def tearDown(self):
        base_tests.RuntimeTests.tearDown(self)

    def test_real_signed_delayed_roundtrip_recovery(self):
        local = SignedAgent(self.secret)
        remote = DelayedSignedEndpoint(local.channel)
        self.addCleanup(local.close)
        self.addCleanup(remote.close)
        self.profile["health"]["local_agent_port"] = local.port
        self.profile["timing"]["probe_timeout_seconds"] = 1
        w = ProbeFailureWindow(dict(DEFAULT_TIMING))
        initial = rt.probe(self.profile, remote.port)
        self.assertTrue(initial["remote_ok"], initial)
        w.observe(0, local_ok=initial["local_ok"], remote_ok=initial["remote_ok"])
        remote.delay = 1.25
        for now in (15, 30, 45):
            x = rt.probe(self.profile, remote.port)
            self.assertTrue(x["local_ok"], x)
            self.assertFalse(x["remote_ok"], x)
            self.assertEqual(x["diagnostic"]["phase"], "remote")
            self.assertEqual(x["diagnostic"]["code"], "timeout")
            self.assertGreaterEqual(x["diagnostic"]["remote_ms"], 900)
            self.assertFalse(w.observe(now, local_ok=x["local_ok"], remote_ok=x["remote_ok"]))
        remote.delay = 0
        x = rt.probe(self.profile, remote.port)
        self.assertTrue(x["remote_ok"], x)
        self.assertEqual(x["diagnostic"]["code"], "verified")
        self.assertFalse(w.observe(46, local_ok=x["local_ok"], remote_ok=x["remote_ok"]))
        self.assertEqual(w.failures, 0)

    def test_epoch_mismatch_does_not_certify_local_health(self):
        local = SignedAgent(self.secret)
        remote = DelayedSignedEndpoint(AgentChannel(self.secret))
        self.addCleanup(local.close)
        self.addCleanup(remote.close)
        self.profile["health"]["local_agent_port"] = local.port
        x = rt.probe(self.profile, remote.port)
        self.assertFalse(x["remote_ok"], x)
        self.assertFalse(x["local_ok"], x)
        self.assertEqual(x["diagnostic"]["phase"], "local_recheck")
        self.assertEqual(x["diagnostic"]["code"], "invalid_response")


class WorkerTests(unittest.TestCase):
    """Run actual worker loop with synthetic clock, owned child and probe results."""
    def run_worker(self, scenario, end=210, ssh_exit_at=None):
        clock = [0.]
        events, closures, starts = [], [], []
        policy = RetryPolicy(dict(DEFAULT_TIMING), ["direct", "relay", "wss"])
        policy.route_index = 2
        profile = {"timing": dict(DEFAULT_TIMING), "health": {"mode": "hmac-v1"},
                   "ssh": {"routes":[{"name":r} for r in policy.routes], "route":"auto"}}
        class Child:
            def __init__(self, args, **kwargs):
                self.args = args
                self.kind = "probe" if "probe" in args else "ssh"
                self.identity = {"pid":len(starts)+100}
                self.closed = False
                self.when = clock[0]
                self.result = None
                self.first_ssh = self.kind == "ssh" and not starts
                if self.kind == "ssh":
                    starts.append((clock[0], args[-1]))
                else:
                    is_remote = "--probe-port" in args
                    local, remote = scenario(clock[0]) if is_remote else (True, False)
                    self.result = dict(local_ok=local, remote_ok=remote,
                       diagnostic=dict(phase="roundtrip" if remote else "remote",
                                       code="verified" if remote else "timeout", elapsed_ms=100))
            def poll(self):
                if self.kind=="probe":return 0
                if self.first_ssh and ssh_exit_at is not None and clock[0]>=ssh_exit_at:return 255
                return None
            def close(self):
                if not self.closed and self.kind=="ssh":
                    closures.append((clock[0], self.args[-1]))
                self.closed=True
        def messages(c):
            if c.result is None: return []
            result, c.result = c.result, None
            return [result]
        def emit(x):
            events.append(x)
            if clock[0]>=end: rt._STOP=True
        def sleep(s): clock[0]+=s
        with ExitStack() as st:
            for n,v in dict(valid_identity=lambda x:True,identity_alive=lambda x:True,
                    retry_load=lambda p:policy,retry_save=lambda p,r:None,
                    allocate_probe=lambda p:17000,ssh_arguments=lambda p,r,port:["ssh",r],
                    self_command=lambda:["fixture"],OwnedProcess=Child,drain=lambda x:x,
                    messages=messages,emit=emit).items():
                st.enter_context(patch.object(rt,n,v))
            st.enter_context(patch.object(rt.time,"monotonic",lambda:clock[0]))
            st.enter_context(patch.object(rt.time,"time",lambda:100000+clock[0]))
            st.enter_context(patch.object(rt.time,"sleep",sleep))
            st.enter_context(patch.object(rt,"_STOP",False))
            self.assertEqual(rt.worker(profile,Path("fixture"),"a"*32,{}),0)
        return events, closures, starts

    def test_worker_transient_congestion_does_not_reconnect(self):
        e,cl,st = self.run_worker(lambda t:(True, not (40<=t<100)), 180)
        self.assertEqual(len(st),1,st)
        self.assertFalse(any(x["reason"]=="channel_failed" for x in e))
        self.assertTrue(any(x["reason"]=="channel_unavailable" for x in e))
        self.assertEqual(e[-1]["status"],"healthy")
        self.assertTrue(any(x["probe_sequence"]>0 for x in e))
        self.assertEqual(len(cl),1) # worker exit only

    def test_worker_sustained_failure_reconnects_verified_route(self):
        e,cl,st = self.run_worker(lambda t:(True,t<40 or t>=185), 240)
        failures=[x for x in e if x["reason"]=="channel_failed"]
        self.assertTrue(failures)
        self.assertGreaterEqual(failures[0]["monotonic"],148)
        self.assertEqual(failures[0]["failed_route"],"wss")
        self.assertGreaterEqual(len(st),2)
        self.assertEqual(st[1][1],"wss")
        self.assertEqual(e[-1]["status"],"healthy")

    def test_worker_actual_ssh_exit_bypasses_health_window(self):
        e,cl,st = self.run_worker(lambda t:(True,True), end=70, ssh_exit_at=35)
        failures=[x for x in e if x["reason"]=="ssh_exited"]
        self.assertTrue(failures)
        self.assertEqual(failures[0]["ssh_exit_code"],255)
        self.assertEqual(failures[0]["failed_route"],"wss")
        self.assertEqual(cl[0][0],35)
        self.assertGreaterEqual(len(st),2)
        self.assertLess(st[1][0],45)
        self.assertEqual(e[-1]["status"],"healthy")

if __name__=="__main__": unittest.main(verbosity=2)
