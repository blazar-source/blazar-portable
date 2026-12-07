"""Portable exact-handler tests: synthetic secrets and ephemeral loopback only.

No Agent import/boot, shell command, installed token, configured port, browser or
production endpoint is used. Handler and Bridge definitions are extracted by AST.
"""
import ast
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("fixture_agent_channel", ROOT / "bridge/server/agent_channel.py")
channel = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = channel
SPEC.loader.exec_module(channel)
SECRET = "DUMMY_AGENT_CHANNEL_ONLY_" + "x" * 48
OTHER = "DUMMY_OTHER_PAIRING_ONLY_" + "y" * 48
NOW = 1_800_000_000_000


def headers_message(values):
    result = Message()
    for key, value in values.items():
        result[key] = value
    return result


def agent_handler(auth):
    source = ast.parse((ROOT / "agents/windows/agent.py").read_text(encoding="utf-8"))
    original = next(node for node in source.body if isinstance(node, ast.ClassDef) and node.name == "Handler")
    selected = {"_send", "_auth", "_body", "_query", "_path", "do_GET", "do_POST"}
    methods = [node for node in original.body if isinstance(node, ast.FunctionDef) and node.name in selected]
    assert {node.name for node in methods} == selected
    wrapper = ast.ClassDef(name="ExactHandler", bases=[ast.Name(id="BaseHTTPRequestHandler", ctx=ast.Load())],
                           keywords=[], body=methods, decorator_list=[])
    namespace = {"BaseHTTPRequestHandler": BaseHTTPRequestHandler, "AGENT_CHANNEL": auth,
                 "ChannelError": channel.ChannelError, "PROTOCOL": channel.PROTOCOL,
                 "read_request_body": channel.read_request_body, "send_json": channel.send_json,
                 "json": json, "parse_qs": urllib.parse.parse_qs, "urlparse": urllib.parse.urlparse,
                 "os": os, "now": lambda: "fixture", "VERSION": "fixture", "PTY": None, "_sessions": {}}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[wrapper], type_ignores=[])),
                 str(ROOT / "agents/windows/agent.py"), "exec"), namespace)
    handler = namespace["ExactHandler"]
    handler.log_message = lambda *args: None
    handler.protocol_version = "HTTP/1.1"
    return handler, namespace


def bridge_namespace(url, token_file):
    source = ast.parse((ROOT / "bridge/server/server.py").read_text(encoding="utf-8"))
    names = {"_token", "_agent_endpoint", "_NoAgentRedirect", "_local_agent_request", "_agent", "_am02", "_artifact_peer_request"}
    definitions = [node for node in source.body if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names]
    assert {node.name for node in definitions} == names
    namespace = {"AgentChannelClient": channel.AgentChannelClient, "ChannelError": channel.ChannelError,
                 "PROTOCOL": channel.PROTOCOL, "TOKEN_FILE": token_file, "AGENT_URL": url,
                 "AM02_TOKEN_FILE": token_file, "AM02_URL": url, "urllib": urllib,
                 "json": json, "socket": socket, "os": os}
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(ROOT / "bridge/server/server.py"), "exec"), namespace)
    return namespace


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.clock = NOW
        self.auth = channel.AgentChannel(SECRET, now_ms=lambda: self.clock)
        self.client = channel.AgentChannelClient(SECRET)

    def prepare(self, *, method="POST", target="/exec", raw=b"{}", **extra):
        return self.client.prepare(method, target, raw, epoch=self.auth.epoch, timestamp=self.clock, **extra)

    def test_installed_helpers_are_byte_identical(self):
        self.assertEqual((ROOT / "bridge/server/agent_channel.py").read_bytes(),
                         (ROOT / "agents/windows/agent_channel.py").read_bytes())

    def test_pairing_format_is_validated_without_exposing_it(self):
        for invalid in ("", "short", "x" * 257, "!" * 64, None):
            with self.assertRaisesRegex(channel.ChannelError, "missing or invalid") as error:
                channel.AgentChannelClient(invalid)
            self.assertNotIn(str(invalid) if invalid else "not-present", str(error.exception))

    def test_fresh_epoch_per_process_and_old_operation_rejected_after_restart(self):
        context, headers = self.prepare()
        self.assertEqual(self.auth.authorize(context.method, context.target, headers), context)
        restarted = channel.AgentChannel(SECRET, now_ms=lambda: self.clock)
        self.assertNotEqual(restarted.epoch, self.auth.epoch)
        with self.assertRaisesRegex(channel.ChannelError, "epoch changed"):
            restarted.authorize(context.method, context.target, headers)

    def test_exact_method_query_body_hash_and_timestamp_are_bound(self):
        context, headers = self.prepare(target="/exec?mode=fixture")
        for method, target, changed in [("GET", context.target, headers),
                                        ("POST", "/exec?mode=other", headers),
                                        ("POST", context.target, {**headers, "X-Blazar-Agent-Timestamp": str(NOW + 1)}),
                                        ("POST", context.target, {**headers, "X-Blazar-Agent-Body-SHA256": "0" * 64})]:
            with self.subTest(method=method, target=target), self.assertRaises(channel.ChannelError):
                self.auth.authorize(method, target, changed)
        verified = self.auth.authorize(context.method, context.target, headers)
        with self.assertRaisesRegex(channel.ChannelError, "body authentication failed"):
            self.auth.verify_body(verified, b'{"modified":true}')

    def test_duplicate_case_variant_and_malformed_headers_are_rejected(self):
        context, headers = self.prepare()
        for name in ["Protocol", "Kind", "Epoch", "Timestamp", "Nonce", "Body-SHA256", "Signature"]:
            duplicate = headers_message(headers)
            duplicate[("X-Blazar-Agent-" + name).lower()] = headers["X-Blazar-Agent-" + name]
            with self.subTest(name=name), self.assertRaises(channel.ChannelError):
                self.auth.authorize(context.method, context.target, duplicate)
        for mutate in ({"X-Blazar-Agent-Signature": "z" * 64}, {"X-Blazar-Agent-Nonce": "short"},
                       {"X-Blazar-Agent-Timestamp": "0" + str(NOW)}):
            with self.assertRaises(channel.ChannelError):
                self.auth.authorize(context.method, context.target, {**headers, **mutate})

    def test_wrong_pairing_key_and_browser_domain_cannot_authenticate(self):
        context, headers = self.prepare()
        wrong = channel.AgentChannel(OTHER, now_ms=lambda: self.clock)
        wrong.epoch = self.auth.epoch
        with self.assertRaises(channel.ChannelError):
            wrong.authorize(context.method, context.target, headers)
        import hmac
        reflected = {**headers, "X-Blazar-Agent-Signature": hmac.new(SECRET.encode(),
            b"blazar-browser-request-v1", hashlib.sha256).hexdigest()}
        with self.assertRaises(channel.ChannelError):
            self.auth.authorize(context.method, context.target, reflected)

    def test_replay_is_denied_with_thread_safe_single_acceptance(self):
        context, headers = self.prepare()
        def accept(_):
            try:
                self.auth.authorize(context.method, context.target, headers)
                return True
            except channel.ChannelError:
                return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(accept, range(20))), 1)

    def test_bounded_cache_never_evicts_a_fresh_nonce(self):
        self.auth = channel.AgentChannel(SECRET, now_ms=lambda: self.clock, max_nonces=2)
        first, headers = self.prepare()
        self.auth.authorize(first.method, first.target, headers)
        second, second_headers = self.prepare()
        self.auth.authorize(second.method, second.target, second_headers)
        third, third_headers = self.prepare()
        with self.assertRaisesRegex(channel.ChannelError, "capacity"):
            self.auth.authorize(third.method, third.target, third_headers)
        with self.assertRaisesRegex(channel.ChannelError, "replay"):
            self.auth.authorize(first.method, first.target, headers)

    def test_timestamp_expiry_and_future_window_fail_closed(self):
        for timestamp in (NOW - channel.WINDOW_MS - 1, NOW + channel.WINDOW_MS + 1):
            context, headers = self.client.prepare("POST", "/exec", b"{}", epoch=self.auth.epoch, timestamp=timestamp)
            with self.assertRaisesRegex(channel.ChannelError, "expired"):
                self.auth.authorize(context.method, context.target, headers)

    def test_expired_cache_entry_does_not_enable_replay_or_clock_rollback(self):
        context, headers = self.prepare()
        self.auth.authorize(context.method, context.target, headers)
        self.clock += channel.WINDOW_MS + 1
        fresh, fresh_headers = self.prepare()
        self.auth.authorize(fresh.method, fresh.target, fresh_headers)
        self.clock = NOW
        with self.assertRaisesRegex(channel.ChannelError, "clock changed"):
            self.auth.authorize(context.method, context.target, headers)

    def test_discovery_is_only_exact_empty_get_health(self):
        context, headers = self.client.prepare("GET", "/health", b"", kind="hello", timestamp=NOW)
        self.assertEqual(self.auth.authorize("GET", "/health", headers), context)
        for method, target, raw in (("POST", "/exec", b"{}"), ("GET", "/health?x=1", b""),
                                    ("GET", "/health", b"{}")):
            _, changed = self.client.prepare(method, target, raw, kind="hello", timestamp=NOW)
            with self.assertRaisesRegex(channel.ChannelError, "discovery"):
                self.auth.authorize(method, target, changed)

    def test_response_binds_nonce_epoch_method_target_both_bodies_and_status(self):
        context, headers = self.prepare()
        self.auth.authorize(context.method, context.target, headers)
        raw = b'{"ok":true}'
        signed = self.auth.response_headers(context, 200, raw)
        self.assertEqual(self.client.verify_response(context, 200, raw, signed), self.auth.epoch)
        for status, body, response_headers in ((403, raw, signed), (200, b'{"ok":false}', signed),
                (200, raw, {**signed, "X-Blazar-Agent-Epoch": "0" * 64}),
                (200, raw, {**signed, "X-Blazar-Agent-Nonce": "0" * 64}),
                (200, raw, {**signed, "X-Blazar-Agent-Response-Signature": "0" * 64})):
            with self.assertRaises(channel.ChannelError):
                self.client.verify_response(context, status, body, response_headers)
        for field, value in (("method", "GET"), ("target", "/exec?other=1"), ("body_sha256", "0" * 64)):
            from dataclasses import replace
            with self.assertRaises(channel.ChannelError):
                self.client.verify_response(replace(context, **{field: value}), 200, raw, signed)

    def test_response_after_long_exec_does_not_recheck_request_age(self):
        context, headers = self.prepare()
        self.auth.authorize(context.method, context.target, headers)
        self.clock += 1800_000
        raw = b'{"ok":true,"exit_code":0}'
        signed = self.auth.response_headers(context, 200, raw)
        with patch.object(channel.time, "time_ns", return_value=self.clock * 1_000_000):
            self.assertEqual(self.client.verify_response(context, 200, raw, signed), self.auth.epoch)

    def test_duplicate_response_auth_headers_are_never_accepted(self):
        context, _ = self.prepare()
        raw = b'{"ok":true}'
        signed = self.auth.response_headers(context, 200, raw)
        for name in ("Protocol", "Epoch", "Nonce", "Response-Signature"):
            headers = headers_message(signed)
            headers[("X-Blazar-Agent-" + name).lower()] = signed["X-Blazar-Agent-" + name]
            with self.subTest(name=name), self.assertRaises(channel.ChannelError):
                self.client.verify_response(context, 200, raw, headers)


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.token_file = Path(self.temp.name) / "dummy-pairing.txt"
        self.token_file.write_text(SECRET, encoding="ascii")
        self.token_file.chmod(0o600)
        self.client = channel.AgentChannelClient(SECRET)
        self.auth = channel.AgentChannel(SECRET)
        self.calls = []

    def serve(self, handler):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.daemon_threads = True
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
        thread.start()
        def stop():
            server.shutdown(); server.server_close(); thread.join(timeout=2)
        self.addCleanup(stop)
        self.url = "http://127.0.0.1:" + str(server.server_port)
        self.port = server.server_port
        self.bridge = bridge_namespace(self.url, self.token_file)
        return server

    def serve_agent(self):
        handler, namespace = agent_handler(self.auth)
        calls = self.calls
        def operation(_handler, body):
            calls.append(body)
            return {"ok": True, "keys": sorted(body),
                    "sizes": {key: len(value.encode("utf-8")) for key, value in body.items() if isinstance(value, str)}}
        handler.exec_cmd = operation
        handler.fs_write = operation
        handler.fs_patch = operation
        handler.inline_view = lambda _handler, _kind, _body: {"ok": True, "data": "A" * 900_000}
        class Artifacts:
            def source_chunk(_self, *args):
                calls.append(args)
                return {"ok": True, "data": "A" * 349_528}
        namespace["ARTIFACT_PEER"] = Artifacts()
        self.serve(handler)
        return handler, namespace

    def serve_fixture(self, respond):
        observed = []
        class Fixture(BaseHTTPRequestHandler):
            def run_request(handler):
                raw = handler.rfile.read(int(handler.headers.get("Content-Length", "0")))
                observed.append({"method": handler.command, "target": handler.path,
                                 "headers": dict(handler.headers), "body": raw})
                reply = respond(handler.command, handler.path, handler.headers, raw)
                if reply is None:
                    handler.close_connection = True
                    return
                status, payload, headers = reply
                handler.send_response(status)
                handler.send_header("Content-Length", str(len(payload)))
                for key, value in headers.items(): handler.send_header(key, value)
                handler.end_headers(); handler.wfile.write(payload)
            do_GET = run_request
            do_POST = run_request
            def log_message(self, *args): pass
        self.serve(Fixture)
        return observed

    def signed_reply(self, method, target, headers, raw, *, status=200, payload=None):
        context = self.auth.authorize(method, target, headers)
        self.auth.verify_body(context, raw)
        payload = {"ok": True, "channel": {"protocol": channel.PROTOCOL, "epoch": self.auth.epoch}} if payload is None else payload
        encoded = json.dumps(payload).encode()
        return status, encoded, self.auth.response_headers(context, status, encoded)

    def direct(self, method, target, body, headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            connection.request(method, target, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read(), response.headers
        finally:
            connection.close()

    def test_real_foreign_listener_never_gets_pairing_or_operation_after_fake_health(self):
        observed = self.serve_fixture(lambda *args: (200, b'{"ok":true,"version":"counterfeit"}', {}))
        result = self.bridge["_agent"]("/exec", "POST", {"command": "fixture-never-executed"}, timeout=2)
        self.assertFalse(result["ok"])
        self.assertEqual(result["channel_protocol"], "hmac-v1")
        self.assertEqual([(row["method"], row["target"]) for row in observed], [("GET", "/health")])
        self.assertNotIn(SECRET, repr(observed))
        self.assertFalse(any(key.lower() == "authorization" for key in observed[0]["headers"]))

    def test_unsigned_http_error_is_not_parsed_or_trusted(self):
        observed = self.serve_fixture(lambda *args: (401, b'{"ok":true,"error":"fake success"}', {}))
        result = self.bridge["_agent"]("/health", timeout=2)
        self.assertFalse(result["ok"])
        self.assertIn("authentication failed", result["error"])
        self.assertNotIn("fake success", str(result))
        self.assertEqual(len(observed), 1)

    def test_unsigned_invalid_json_fails_authentication_first(self):
        self.serve_fixture(lambda *args: (200, b"not JSON", {}))
        with self.assertRaisesRegex(channel.ChannelError, "authentication failed"):
            self.client.request_json(self.url + "/health", timeout=2)

    def test_redirect_never_forwards_auth_headers_or_operation(self):
        observed = self.serve_fixture(lambda *args: (302, b"", {"Location": "/elsewhere"}))
        result = self.bridge["_agent"]("/exec", "POST", {}, timeout=2)
        self.assertFalse(result["ok"])
        self.assertEqual(len(observed), 1)

    def test_successful_discovery_never_permits_an_unsigned_later_response(self):
        def reply(method, target, headers, raw):
            if target == "/health": return self.signed_reply(method, target, headers, raw)
            return 200, b'{"ok":true,"executed":"counterfeit"}', {}
        observed = self.serve_fixture(reply)
        result = self.bridge["_agent"]("/exec", "POST", {"command": "synthetic"}, timeout=2)
        self.assertFalse(result["ok"])
        self.assertEqual(len(observed), 2)
        self.assertNotIn(SECRET, repr(observed))
        self.assertFalse(any(key.lower() == "authorization" for row in observed for key in row["headers"]))

    def test_stale_signed_discovery_response_does_not_answer_fresh_nonce(self):
        saved = []
        def reply(*args):
            if not saved: saved.append(self.signed_reply(*args))
            return saved[0]
        observed = self.serve_fixture(reply)
        self.assertTrue(self.client.request_json(self.url + "/health", timeout=2)["ok"])
        with self.assertRaises(channel.ChannelError):
            self.client.request_json(self.url + "/health", timeout=2)
        self.assertNotEqual(observed[0]["headers"]["X-Blazar-Agent-Nonce"],
                            observed[1]["headers"]["X-Blazar-Agent-Nonce"])

    def test_epoch_change_between_discovery_and_operation_fails_without_retry(self):
        def reply(method, target, headers, raw):
            if target == "/health":
                result = self.signed_reply(method, target, headers, raw)
                self.auth = channel.AgentChannel(SECRET)
                return result
            try:
                context = self.auth.authorize(method, target, headers)
                self.auth.verify_body(context, raw)
                self.calls.append(raw)
            except channel.ChannelError:
                return 401, b'{"ok":false,"channel_protocol":"hmac-v1"}', {}
            self.fail("old epoch must not execute")
        observed = self.serve_fixture(reply)
        result = self.bridge["_agent"]("/exec", "POST", {}, timeout=2)
        self.assertFalse(result["ok"])
        self.assertEqual(self.calls, [])
        self.assertEqual([(row["method"], row["target"]) for row in observed], [("GET", "/health"), ("POST", "/exec")])

    def test_authenticated_invalid_json_is_reported_only_after_mac_validation(self):
        def reply(method, target, headers, raw):
            context = self.auth.authorize(method, target, headers)
            payload = b"not JSON"
            return 200, payload, self.auth.response_headers(context, 200, payload)
        self.serve_fixture(reply)
        with self.assertRaisesRegex(channel.ChannelError, "invalid authenticated Agent JSON"):
            self.client.request_json(self.url + "/health", timeout=2)

    def test_signed_health_requires_exact_protocol_marker_and_epoch(self):
        self.serve_fixture(lambda *args: self.signed_reply(*args, payload={"ok": True, "version": "legacy"}))
        with self.assertRaisesRegex(channel.ChannelError, "discovery failed"):
            self.client.request_json(self.url + "/exec", b"{}", "POST", timeout=2)

    def test_lost_mutating_response_is_not_retried(self):
        def reply(method, target, headers, raw):
            if target == "/health": return self.signed_reply(method, target, headers, raw)
            context = self.auth.authorize(method, target, headers)
            self.auth.verify_body(context, raw)
            self.calls.append(raw)
            return None
        observed = self.serve_fixture(reply)
        result = self.bridge["_agent"]("/exec", "POST", {"command": "fixture"}, timeout=2)
        self.assertFalse(result["ok"])
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(sum(row["method"] == "POST" for row in observed), 1)

    def test_exact_agent_handler_roundtrip_and_signed_health(self):
        self.serve_agent()
        health = self.bridge["_agent"]("/health", timeout=2)
        self.assertEqual(health["channel"], {"protocol": "hmac-v1", "epoch": self.auth.epoch})
        result = self.bridge["_agent"]("/exec", "POST", {"command": "не исполнять"}, timeout=2)
        self.assertTrue(result["ok"])
        self.assertEqual(self.calls, [{"command": "не исполнять"}])

    def test_legacy_bearer_and_unsigned_health_are_rejected_by_exact_handler(self):
        self.serve_agent()
        for method, target in (("GET", "/health"), ("POST", "/exec")):
            status, raw, headers = self.direct(method, target, b"{}" if method == "POST" else None,
                                               {"Authorization": "Bearer " + SECRET})
            self.assertEqual(status, 401)
            self.assertEqual(json.loads(raw)["channel_protocol"], "hmac-v1")
            self.assertIsNone(headers.get("X-Blazar-Agent-Response-Signature"))
        self.assertEqual(self.calls, [])

    def test_duplicate_case_variant_request_auth_headers_are_denied_on_tcp(self):
        self.serve_agent()
        _, headers = self.client.prepare("POST", "/exec", b"{}", epoch=self.auth.epoch)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            conn.putrequest("POST", "/exec")
            for key, value in headers.items(): conn.putheader(key, value)
            conn.putheader("x-blazar-agent-signature", headers["X-Blazar-Agent-Signature"])
            conn.putheader("Content-Length", "2")
            conn.endheaders(b"{}")
            response = conn.getresponse(); response.read()
            self.assertEqual(response.status, 401)
            self.assertIsNone(response.headers.get("X-Blazar-Agent-Response-Signature"))
        finally:
            conn.close()
        self.assertEqual(self.calls, [])

    def test_keepalive_second_request_does_not_inherit_previous_auth_context(self):
        self.serve_agent()
        context, headers = self.client.prepare("GET", "/health", b"", kind="hello")
        headers["Connection"] = "keep-alive"
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            conn.request("GET", "/health", headers=headers)
            first = conn.getresponse(); raw = first.read()
            self.client.verify_response(context, first.status, raw, first.headers)
            previous_socket = conn.sock
            conn.request("GET", "/health")
            self.assertIs(conn.sock, previous_socket)
            second = conn.getresponse(); second.read()
            self.assertEqual(second.status, 401)
            self.assertIsNone(second.headers.get("X-Blazar-Agent-Response-Signature"))
        finally:
            conn.close()

    def test_body_tampering_has_signed_error_and_never_dispatches(self):
        self.serve_agent()
        context, headers = self.client.prepare("POST", "/exec", b"{}", epoch=self.auth.epoch)
        status, raw, response_headers = self.direct("POST", "/exec", b'{"tampered":true}', headers)
        self.assertEqual(status, 400)
        self.client.verify_response(context, status, raw, response_headers)
        self.assertFalse(json.loads(raw)["ok"])
        self.assertEqual(self.calls, [])

    def test_request_replay_after_success_or_agent_restart_never_dispatches(self):
        _, namespace = self.serve_agent()
        context, headers = self.client.prepare("POST", "/exec", b"{}", epoch=self.auth.epoch)
        self.assertEqual(self.direct("POST", "/exec", b"{}", headers)[0], 200)
        self.assertEqual(self.direct("POST", "/exec", b"{}", headers)[0], 401)
        namespace["AGENT_CHANNEL"] = channel.AgentChannel(SECRET)
        self.assertEqual(self.direct("POST", "/exec", b"{}", headers)[0], 401)
        self.assertEqual(self.calls, [{}])

    def test_signed_unknown_route_and_invalid_json_errors(self):
        self.serve_agent()
        for target, raw in (("/unknown", b"{}"), ("/exec", b"null"), ("/exec", b"[1]"), ("/exec", b"broken")):
            result = self.client.request_json(self.url + target, raw, "POST", timeout=2)
            self.assertFalse(result["ok"])
            self.assertEqual(result["channel_protocol"], "hmac-v1")
        self.assertEqual(self.calls, [])

    def test_gui_body_limit_is_authenticated_not_a_legacy_unsigned_error(self):
        self.serve_agent()
        result = self.client.request_json(self.url + "/view/gui", json.dumps({"x": "z" * 20_001}).encode(), "POST", timeout=2)
        self.assertFalse(result["ok"])
        self.assertIn("request too large", result["error"])
        self.assertEqual(result["channel_protocol"], "hmac-v1")

    def test_declared_oversize_is_signed_before_reading_the_body(self):
        self.serve_agent()
        context, headers = self.client.prepare("POST", "/exec", b"", epoch=self.auth.epoch)
        headers["Content-Length"] = str(channel.MAX_REQUEST_BYTES + 1)
        status, raw, response_headers = self.direct("POST", "/exec", b"", headers)
        self.assertEqual(status, 413)
        self.client.verify_response(context, status, raw, response_headers)
        self.assertEqual(self.calls, [])

    def test_incomplete_body_is_a_signed_error_without_dispatch(self):
        self.serve_agent()
        context, headers = self.client.prepare("POST", "/exec", b"{}", epoch=self.auth.epoch)
        headers["Content-Length"] = "100"
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            conn.request("POST", "/exec", body=b"{}", headers=headers)
            conn.sock.shutdown(socket.SHUT_WR)
            response = conn.getresponse(); raw = response.read()
            self.assertEqual(response.status, 400)
            self.client.verify_response(context, response.status, raw, response.headers)
        finally:
            conn.close()
        self.assertEqual(self.calls, [])

    def test_duplicate_content_length_and_chunked_framing_fail_closed(self):
        self.serve_agent()
        for duplicate_length in (True, False):
            context, headers = self.client.prepare("POST", "/exec", b"{}", epoch=self.auth.epoch)
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
            try:
                conn.putrequest("POST", "/exec")
                for key, value in headers.items(): conn.putheader(key, value)
                conn.putheader("Content-Length", "2")
                conn.putheader("content-length" if duplicate_length else "Transfer-Encoding", "2" if duplicate_length else "chunked")
                conn.endheaders(b"{}")
                response = conn.getresponse(); raw = response.read()
                self.assertEqual(response.status, 400)
                self.client.verify_response(context, response.status, raw, response.headers)
            finally:
                conn.close()
        self.assertEqual(self.calls, [])

    def test_response_size_limit_is_an_explicit_signed_error(self):
        handler, _ = self.serve_agent()
        handler.exec_cmd = lambda _handler, _body: {"ok": True, "output": "x" * 2000}
        with patch.object(channel, "MAX_RESPONSE_BYTES", 1024):
            result = self.client.request_json(self.url + "/exec", b"{}", "POST", timeout=2)
        self.assertFalse(result["ok"])
        self.assertIn("response exceeds", result["error"])

    def test_images_and_artifact_chunks_use_same_authenticated_channel(self):
        self.serve_agent()
        view = self.bridge["_agent"]("/view/browser", "POST", {"session_id": "fixture"}, timeout=3)
        self.assertEqual(len(view["data"]), 900_000)
        artifact = self.bridge["_artifact_peer_request"]("windows", "/artifact/chunk?path=fixture&offset=0&count=262144&size=262144&mtime_ns=1")
        self.assertEqual(len(artifact["data"]), 349_528)

    def test_maximum_existing_cyrillic_write_payload_is_preserved(self):
        self.serve_agent()
        result = self.bridge["_agent"]("/fs/write", "POST", {"path": "fixture", "content": "Я" * 2_500_000}, timeout=10)
        self.assertTrue(result["ok"])
        self.assertEqual(result["sizes"]["content"], 5_000_000)

    def test_worst_json_escape_write_and_patch_envelopes_are_preserved(self):
        self.serve_agent()
        result = self.bridge["_agent"]("/fs/patch", "POST", {
            "path": "fixture", "old": "\x01" * 1_000_000, "new": "\x01" * 5_000_000}, timeout=10)
        self.assertTrue(result["ok"])
        self.assertEqual(result["sizes"]["old"], 1_000_000)
        self.assertEqual(result["sizes"]["new"], 5_000_000)

    def test_invalid_endpoint_or_oversize_input_causes_no_network_request(self):
        with patch.object(channel.urllib.request, "build_opener") as open_request:
            for url in ("https://example.com/exec", "http://localhost:3456/exec", "http://u:p@127.0.0.1:3456/exec",
                        "http://127.0.0.1:80/exec", "http://127.0.0.1:3456/exec#fragment"):
                with self.assertRaises(channel.ChannelError):
                    self.client.request_json(url, b"{}", "POST")
            with self.assertRaises(channel.ChannelError):
                self.client.request_json("http://127.0.0.1:3456/exec", b"x" * (channel.MAX_REQUEST_BYTES + 1), "POST")
            open_request.assert_not_called()

    def test_am02_disabled_never_reads_token_or_connects(self):
        bridge = bridge_namespace("http://127.0.0.1:3456", self.token_file)
        with patch.object(Path, "read_text", side_effect=AssertionError("no AM02 token read")), \
             patch.object(Path, "open", side_effect=AssertionError("no AM02 token read")), \
             patch.object(os, "open", side_effect=AssertionError("no AM02 token read")), \
             patch.object(channel.urllib.request, "build_opener", side_effect=AssertionError("no AM02 network")):
            for enabled in ("0", "", "true", "yes"):
                with patch.dict(os.environ, {"BLAZAR_AM02_ENABLED": enabled}):
                    result = bridge["_am02"]("/exec", "POST", {"command": "never"})
                    self.assertFalse(result["ok"])
                    self.assertFalse(result["enabled"])

    def test_am02_invalid_endpoint_never_reads_pairing_or_connects(self):
        with patch.object(os, "open", side_effect=AssertionError("no AM02 token read")), \
             patch.object(channel.urllib.request, "build_opener", side_effect=AssertionError("no AM02 network")), \
             patch.dict(os.environ, {"BLAZAR_AM02_ENABLED": "1"}):
            for url in ("http://host.example:7100", "https://127.0.0.1:7100", "http://localhost:7100",
                        "http://user:secret@127.0.0.1:7100", "http://127.0.0.1:7100/api", "http://127.0.0.1:80"):
                with self.subTest(url=url):
                    bridge = bridge_namespace(url, self.token_file)
                    result = bridge["_am02"]("/exec", "POST", {"command": "never"})
                    self.assertFalse(result["ok"])
                    self.assertEqual(result["execution_state"], "not_submitted")

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux Bridge pairing ownership")
    def test_am02_private_pairing_and_format_fail_closed(self):
        bridge = bridge_namespace("http://127.0.0.1:3456", self.token_file)
        with patch.object(channel.urllib.request, "build_opener", side_effect=AssertionError("no AM02 network")), \
             patch.dict(os.environ, {"BLAZAR_AM02_ENABLED": "1"}):
            self.token_file.chmod(0o644)
            self.assertEqual(bridge["_am02"]("/health")["execution_state"], "not_submitted")
            self.token_file.chmod(0o600)
            self.token_file.write_text("invalid pairing", encoding="ascii")
            self.assertEqual(bridge["_am02"]("/health")["error_code"], "channel_error")
            real = self.token_file.with_name("original.txt")
            self.token_file.rename(real); self.token_file.symlink_to(real)
            self.assertEqual(bridge["_am02"]("/health")["execution_state"], "not_submitted")

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux Bridge pairing ownership")
    def test_am02_signed_linux_handler_is_required_before_post(self):
        def reply(method, target, headers, raw):
            payload = {"ok": True, "agent": "blazar-linux-agent", "channel": {"protocol": channel.PROTOCOL, "epoch": self.auth.epoch}}
            if method == "POST": payload = {"ok": True, "accepted": json.loads(raw)}
            return self.signed_reply(method, target, headers, raw, payload=payload)
        observed = self.serve_fixture(reply)
        with patch.dict(os.environ, {"BLAZAR_AM02_ENABLED": "1"}):
            result = self.bridge["_am02"]("/exec", "POST", {"command": "signed-fixture-only"}, timeout=3)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["accepted"], {"command": "signed-fixture-only"})
        self.assertEqual(sum(row["method"] == "POST" for row in observed), 1)
        self.assertNotIn(SECRET, repr(observed))
        self.assertFalse(any("Authorization" in row["headers"] for row in observed))

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux Bridge pairing ownership")
    def test_am02_legacy_or_different_signed_agent_never_receives_post(self):
        for unsigned in (True, False):
            with self.subTest(unsigned=unsigned):
                if unsigned:
                    reply = lambda *_: (200, b'{"ok":true,"agent":"blazar-linux-agent"}', {})
                else:
                    reply = self.signed_reply
                observed = self.serve_fixture(reply)
                with patch.dict(os.environ, {"BLAZAR_AM02_ENABLED": "1"}):
                    result = self.bridge["_am02"]("/exec", "POST", {"command": "never"}, timeout=3)
                self.assertFalse(result["ok"])
                self.assertFalse(any(row["method"] == "POST" for row in observed))
                if not unsigned:
                    self.assertEqual(result["channel_status"], "upgrade_required")

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux Bridge pairing ownership")
    def test_am02_lost_post_response_is_unknown_and_not_retried(self):
        def reply(method, target, headers, raw):
            if method == "POST":
                context = self.auth.authorize(method, target, headers)
                self.auth.verify_body(context, raw)
                return None
            return self.signed_reply(method, target, headers, raw, payload={"ok": True, "agent": "blazar-linux-agent", "channel": {"protocol": channel.PROTOCOL, "epoch": self.auth.epoch}})
        observed = self.serve_fixture(reply)
        with patch.dict(os.environ, {"BLAZAR_AM02_ENABLED": "1"}):
            result = self.bridge["_am02"]("/exec", "POST", {"command": "fixture-only"}, timeout=3)
        self.assertTrue(result["outcome_unknown"], result)
        self.assertFalse(result["retry_safe"])
        self.assertEqual(result["execution_state"], "unknown")
        self.assertEqual(sum(row["method"] == "POST" for row in observed), 1)


if __name__ == "__main__":
    unittest.main()
