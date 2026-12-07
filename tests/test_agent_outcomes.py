"""Lost-response regressions: real loopback HMAC + public MCP wrapper contracts."""
import ast
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import sys
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("outcome_channel", ROOT / "bridge/server/agent_channel.py")
channel = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = channel
SPEC.loader.exec_module(channel)
SECRET = "DUMMY_OUTCOME_FIXTURE_" + "x" * 48


class OutcomeTests(unittest.TestCase):
    def jobs_wrapper(self, response):
        """Load the public wrapper exactly, without starting a real Agent."""
        names = {"_now", "_ok", "_err", "_proxy_error", "job_list"}
        tree = ast.parse((ROOT / "bridge/server/server.py").read_text())
        definitions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
        for node in definitions:
            node.decorator_list = []
        request = mock.Mock(return_value=response)
        namespace = {"datetime": datetime, "timezone": timezone, "time": time,
                     "VERSION": "fixture", "_agent": request}
        exec(compile(ast.Module(body=definitions, type_ignores=[]), "<exact-job-wrapper>", "exec"), namespace)
        return namespace["job_list"], request

    def test_recent_jobs_remains_explicitly_incomplete(self):
        response = {"ok": True, "jobs": [], "active_only": False, "complete": False}
        listing, request = self.jobs_wrapper(response)
        result = listing()
        request.assert_called_once_with("/jobs", timeout=20)
        self.assertTrue(result["ok"])
        self.assertFalse(result["data"]["complete"])

    def test_active_jobs_forwards_uncapped_unknown_inventory(self):
        jobs = [{"job_id": f"j-{i}", "state": "unknown_result"} for i in range(101)]
        listing, request = self.jobs_wrapper({"ok": True, "jobs": jobs, "active_only": True, "complete": True})
        result = listing(active_only=True)
        request.assert_called_once_with("/jobs?active_only=true", timeout=20)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["data"]["jobs"]), 101)
        self.assertEqual(result["data"]["jobs"][-1]["state"], "unknown_result")

    def test_active_jobs_rejects_unconfirmed_inventory(self):
        for response in ({"ok": True, "jobs": []},
                         {"ok": True, "jobs": [], "active_only": False, "complete": True},
                         {"ok": True, "jobs": [], "active_only": True, "complete": False},
                         {"ok": True, "jobs": [], "active_only": True, "complete": 1},
                         {"ok": True, "jobs": None, "active_only": True, "complete": True}):
            with self.subTest(response=response):
                listing, request = self.jobs_wrapper(response)
                result = listing(active_only=True)
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], "incomplete_job_inventory")
                self.assertEqual(request.call_count, 1)

    def test_active_jobs_type_error_and_channel_failure_do_not_retry(self):
        listing, request = self.jobs_wrapper({"ok": False, "error": "lost", "error_code": "outcome_unknown",
                                              "outcome_unknown": True})
        self.assertEqual(listing(active_only="true")["error"]["code"], "invalid_argument")
        request.assert_not_called()
        result = listing(active_only=True)
        self.assertEqual(result["error"]["code"], "outcome_unknown")
        self.assertFalse(result["error"]["retry_safe"])
        self.assertEqual(request.call_count, 1)

    def test_post_executes_once_when_response_is_not_authentic(self):
        auth = channel.AgentChannel(SECRET)
        counts = {"post": 0}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self._channel_context = auth.authorize("GET", self.path, self.headers)
                channel.send_json(self, auth, 200, {"ok": True, "channel": {"protocol": channel.PROTOCOL, "epoch": auth.epoch}})

            def do_POST(self):
                context = auth.authorize("POST", self.path, self.headers)
                raw = channel.read_request_body(self)
                auth.verify_body(context, raw)
                counts["post"] += 1
                # Model an operation which completed but whose authenticated
                # response was lost/replaced. Never perform another operation.
                data = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with self.assertRaises(channel.ChannelError) as error:
                channel.AgentChannelClient(SECRET).request_json(
                    f"http://127.0.0.1:{server.server_port}/exec", b"{}", "POST", 3)
            self.assertTrue(error.exception.outcome_unknown)
            self.assertEqual(counts["post"], 1)
        finally:
            server.shutdown(); server.server_close(); worker.join(3)

    def test_failed_discovery_does_not_submit_operation(self):
        client = channel.AgentChannelClient(SECRET)
        with mock.patch.object(client, "_exchange", side_effect=channel.ChannelError("unavailable")) as exchange:
            with self.assertRaises(channel.ChannelError) as error:
                client.request_json("http://127.0.0.1:7100/exec", b"{}", "POST")
            self.assertFalse(error.exception.outcome_unknown)
            self.assertEqual(exchange.call_count, 1)
            self.assertEqual(exchange.call_args.args[1].kind, "hello")

    def test_signed_post_without_boolean_outcome_remains_unknown_and_is_not_repeated(self):
        auth = channel.AgentChannel(SECRET)
        counts = {"post": 0}
        payload = {}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self._channel_context = auth.authorize("GET", self.path, self.headers)
                channel.send_json(self, auth, 200, {"ok": True, "channel": {"protocol": channel.PROTOCOL, "epoch": auth.epoch}})

            def do_POST(self):
                self._channel_context = auth.authorize("POST", self.path, self.headers)
                auth.verify_body(self._channel_context, channel.read_request_body(self))
                counts["post"] += 1
                channel.send_json(self, auth, 200, payload)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            for index, malformed in enumerate(({}, {"ok": None}, {"ok": 1}, {"ok": "true"}), 1):
                with self.subTest(payload=malformed):
                    payload = malformed
                    with self.assertRaises(channel.ChannelError) as error:
                        channel.AgentChannelClient(SECRET).request_json(
                            f"http://127.0.0.1:{server.server_port}/exec", b"{}", "POST", 3)
                    self.assertTrue(error.exception.outcome_unknown)
                    self.assertEqual(counts["post"], index)
        finally:
            server.shutdown(); server.server_close(); worker.join(3)

    def test_read_failure_is_not_reported_as_executed_command(self):
        client = channel.AgentChannelClient(SECRET)
        epoch = "0" * 64
        hello = ({"ok": True, "channel": {"protocol": channel.PROTOCOL, "epoch": epoch}}, epoch, 200)
        with mock.patch.object(client, "_exchange", side_effect=[hello, channel.ChannelError("bad response")]):
            with self.assertRaises(channel.ChannelError) as error:
                client.request_json("http://127.0.0.1:7100/fs/info")
            self.assertFalse(error.exception.outcome_unknown)

    def test_public_mcp_preserves_unknown_and_never_reports_failed_job_as_success(self):
        names = {"_now", "_ok", "_err", "_proxy_error", "terminal_exec", "file_write", "job_status", "job_result", "job_list", "_browser_result", "_gui_result", "_dev_file_result", "_inline_mcp_image"}
        tree = ast.parse((ROOT / "bridge/server/server.py").read_text())
        definitions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
        for node in definitions:
            node.decorator_list = []
        self.assertEqual({node.name for node in definitions}, names)
        unknown = {"ok": False, "error": "response lost", "error_code": "outcome_unknown", "outcome_unknown": True,
                   "job_id": "known-job", "session_id": "known-session", "transaction_id": "known-transaction",
                   "recovery_path": "/fixture/.blazar-retired-example.bak", "secret": "NEVER_COPY_ARBITRARY_RESPONSE_FIELDS"}
        request = mock.Mock(return_value=unknown)
        namespace = {"datetime": datetime, "timezone": timezone, "time": time, "VERSION": "fixture", "DEFAULT_EXEC_TIMEOUT": 5, "MAX_EXEC_TIMEOUT": 30, "_agent": request, "Image": type("Image", (), {})}
        exec(compile(ast.Module(body=definitions, type_ignores=[]), "<exact-source-wrappers>", "exec"), namespace)
        for name, args in [("terminal_exec", ("fixture",)), ("file_write", ("fixture", "data")), ("job_status", ("id",)), ("job_result", ("id",)), ("job_list", ())]:
            with self.subTest(tool=name):
                result = namespace[name](*args)
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], "outcome_unknown")
                self.assertFalse(result["error"]["retry_safe"])
                self.assertEqual(result["error"]["execution_state"], "unknown")
                for field in ("job_id", "session_id", "transaction_id", "recovery_path"):
                    self.assertEqual(result["error"][field], unknown[field])
                self.assertNotIn("secret", result["error"])
        self.assertEqual(request.call_count, 5)
        for name in ("_browser_result", "_gui_result", "_dev_file_result", "_inline_mcp_image"):
            result = namespace[name]("fixture", unknown, time.perf_counter())
            self.assertEqual(result["error"]["code"], "outcome_unknown")
        conflict = {"ok": False, "error": "guarded update interrupted; concurrent files preserved",
                    "recovery_path": "/fixture/.blazar-retired-example.bak", "retry_safe": False,
                    "outcome_unknown": False}
        result = namespace["_dev_file_result"]("fixture", conflict, time.perf_counter())
        self.assertEqual(result["error"]["code"], "dev_file_error")
        self.assertEqual(result["error"]["recovery_path"], conflict["recovery_path"])
        self.assertFalse(result["error"]["retry_safe"])
        request.return_value = {"ok": False, "error": "not reachable", "execution_state": "not_submitted"}
        for name in ("job_status", "job_result"):
            result = namespace[name]("id")
            self.assertFalse(result["ok"])
            self.assertEqual(result["error"]["execution_state"], "not_submitted")


if __name__ == "__main__":
    unittest.main()
