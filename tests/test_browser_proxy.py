"""Portable ownership/HMAC regressions; only disposable local HTTP fixtures run."""
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import inspect
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch, Mock

AGENT_DIR = Path(__file__).resolve().parents[1] / "agents/windows"
sys.path.insert(0, str(AGENT_DIR))
spec = importlib.util.spec_from_file_location("portable_browser_proxy", AGENT_DIR / "browser_proxy.py")
proxy_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxy_module)

EXE = r"C:\Users\Fixture\AppData\Local\Google\Chrome\Application\chrome.exe"
NORMALIZED = EXE.lower()


class BrowserProxyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "playwright-worker"
        self.root.mkdir()
        self.proxy = proxy_module.BrowserProxy(self.root)
        def cleanup_proxy():
            with patch.object(self.proxy, "_request", side_effect=proxy_module.BrowserProxyError("fixture cleanup")):
                self.proxy.shutdown()
        self.addCleanup(cleanup_proxy)

    def owned(self):
        process = Mock()
        process.poll.return_value = None
        self.proxy._process = process
        return process

    def http_fixture(self, respond):
        observed = []

        class Fixture(BaseHTTPRequestHandler):
            def dispatch(self):
                request = {"method": self.command, "route": self.path,
                           "headers": {name.lower(): value for name, value in self.headers.items()},
                           "body": self.rfile.read(int(self.headers.get("Content-Length", "0")))}
                observed.append(request)
                status, raw, headers = respond(request)
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(raw)

            do_GET = dispatch
            do_POST = dispatch

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        self.addCleanup(stop)
        self.proxy.port = server.server_port
        self.proxy.url = "http://127.0.0.1:" + str(server.server_port)
        return observed

    def signed_reply(self, request, payload=None, *, status=200, key=None, nonce=None, raw=None):
        key = self.proxy._key if key is None else key
        nonce = request["headers"]["x-blazar-nonce"] if nonce is None else nonce
        raw = json.dumps(self.info() if payload is None else payload).encode("utf-8") if raw is None else raw
        text = "\n".join(("blazar-browser-response-v1", nonce, str(status), hashlib.sha256(raw).hexdigest()))
        headers = {"X-Blazar-Nonce": nonce,
                   "X-Blazar-Response-Signature": hmac.new(key, text.encode(), hashlib.sha256).hexdigest()}
        return status, raw, headers

    def policy(self, enabled=True, entries=None):
        self.proxy.policy_file.write_text(json.dumps({"version": 1, "chrome": {
            "enabled": enabled, "executable_paths": [EXE] if entries is None else entries
        }}), encoding="utf-8")

    def info(self, **extra):
        return {"ok": True, "worker": "blazar-browser", "version": self.proxy.VERSION,
                "executable_path": EXE, **extra}

    def test_browser_actions_have_bounded_transport_budget(self):
        with patch.object(self.proxy, "_selected_executable", return_value=NORMALIZED), \
             patch.object(self.proxy, "_ensure_worker"), \
             patch.object(self.proxy, "_request", return_value={"ok": True}) as request:
            self.assertTrue(self.proxy.run("action", {"action": "download_click", "selector": "button.export"})["ok"])
            self.assertEqual(request.call_args.kwargs["timeout"], 135)
            self.assertTrue(self.proxy.run("action", {"action": "click", "selector": "button.next"})["ok"])
            self.assertEqual(request.call_args.kwargs["timeout"], 135)

    def test_browser_2_ready_is_not_running_and_does_not_spawn(self):
        self.policy()
        (self.root / "server.cjs").write_text("// fixture")
        dependency = self.root / "node_modules" / "playwright-core" / "package.json"
        dependency.parent.mkdir(parents=True)
        dependency.write_text("{}")
        with patch.object(self.proxy, "_existing_worker", return_value=False), \
             patch.object(proxy_module.shutil, "which", return_value="node.exe"), \
             patch.object(proxy_module.subprocess, "Popen") as spawn:
            result = self.proxy.status()
            self.assertEqual(result["state"], "READY")
            self.assertTrue(result["ready"])
            self.assertFalse(result["available"])
            spawn.assert_not_called()

    def test_browser_2_missing_dependency_is_error_not_ready(self):
        self.policy()
        with patch.object(self.proxy, "_existing_worker", return_value=False):
            result = self.proxy.status()
            self.assertEqual(result["state"], "ERROR")
            self.assertFalse(result["ready"])

    def test_selected_exact_user_install_path(self):
        self.policy()
        self.assertEqual(self.proxy._selected_executable(), NORMALIZED)

    def test_disabled_or_missing_policy_never_starts_worker(self):
        with patch.object(self.proxy, "_ensure_worker") as start:
            for enabled in (None, False):
                if enabled is not None: self.policy(enabled)
                result = self.proxy.run("start", {"url": "https://example.org"})
                self.assertFalse(result["ok"])
                self.assertIn("disabled", result["error"])
            start.assert_not_called()

    def test_ambiguous_path_requires_explicit_selection(self):
        self.policy(entries=[EXE, r"C:\Program Files\Google\Chrome\Application\chrome.exe"])
        with self.assertRaisesRegex(proxy_module.BrowserProxyError, "one explicit"):
            self.proxy._selected_executable()

    def test_health_requires_current_version_and_exact_path(self):
        self.owned()
        for data in (self.info(version="0.1.0"), self.info(executable_path=r"C:\Other\chrome.exe"),
                     self.info(executable_path=None), {"ok": True, "worker": "another"}):
            with self.subTest(data=data), patch.object(self.proxy, "_request", return_value=data):
                self.assertFalse(self.proxy._health(NORMALIZED))
        with patch.object(self.proxy, "_request", return_value=self.info()):
            self.assertTrue(self.proxy._health(NORMALIZED))

    def test_incompatible_running_worker_is_not_replaced_or_launched_over(self):
        self.owned()
        for data in (self.info(version="0.1.0"), self.info(executable_path=r"C:\Other\chrome.exe")):
            with patch.object(self.proxy, "_worker_info", return_value=data), \
                 patch.object(proxy_module.subprocess, "Popen") as spawn:
                with self.assertRaisesRegex(proxy_module.BrowserProxyError, "restart your worker explicitly"):
                    self.proxy._ensure_worker(NORMALIZED)
                spawn.assert_not_called()

    def test_unused_endpoint_allows_windows_delayed_connection_refusal(self):
        def delayed_refusal(address, *, timeout):
            self.assertEqual(address, ("127.0.0.1", self.proxy.port))
            self.assertLessEqual(timeout, 5)
            # Native Windows observed a clean refusal only after 2.046s.
            if timeout < 2.1:
                raise TimeoutError("synthetic delayed loopback refusal")
            raise ConnectionRefusedError("synthetic unused endpoint")
        with patch.object(proxy_module.socket, "create_connection", side_effect=delayed_refusal) as connect:
            self.assertFalse(self.proxy._existing_worker(NORMALIZED))
            connect.assert_called_once()
        self.assertIsNone(self.proxy._process)

    def test_unknown_endpoint_does_not_start_or_probe_a_worker(self):
        for failure in (TimeoutError("unknown endpoint"), PermissionError("access denied")):
            with self.subTest(error=type(failure).__name__), \
                 patch.object(proxy_module.socket, "create_connection", side_effect=failure), \
                 patch.object(proxy_module.subprocess, "Popen") as spawn, \
                 patch.object(self.proxy, "_request") as request:
                with self.assertRaisesRegex(proxy_module.BrowserProxyError, "cannot verify browser endpoint ownership"):
                    self.proxy._ensure_worker(NORMALIZED)
                spawn.assert_not_called()
                request.assert_not_called()

    def test_connected_unowned_endpoint_is_closed_and_never_adopted(self):
        connection = Mock()
        with patch.object(proxy_module.socket, "create_connection", return_value=connection), \
             patch.object(proxy_module.subprocess, "Popen") as spawn, \
             patch.object(self.proxy, "_request") as request:
            with self.assertRaisesRegex(proxy_module.BrowserProxyError, "unowned process"):
                self.proxy._ensure_worker(NORMALIZED)
            connection.close.assert_called_once_with()
            spawn.assert_not_called()
            request.assert_not_called()
        self.assertIsNone(self.proxy._process)

    def test_launch_uses_selected_path_not_inherited_variables(self):
        (self.root / "server.cjs").write_text("// synthetic fixture\n")
        dependency = self.root / "node_modules/playwright-core/package.json"
        dependency.parent.mkdir(parents=True)
        dependency.write_text("{}")
        process = Mock(pid=1234)
        process.poll.return_value = None
        previous_key = self.proxy._key
        with patch.object(self.proxy, "_existing_worker", return_value=False), \
             patch.object(self.proxy, "_health", return_value=True), \
             patch.object(proxy_module.shutil, "which", return_value=r"C:\Tools\node.exe"), \
             patch.dict(proxy_module.os.environ, {"BLAZAR_BROWSER_EXECUTABLE": r"C:\Other\chrome.exe",
                                                "BLAZAR_BROWSER_TEST_MODE": "1", "NODE_OPTIONS": "--inspect",
                                                "NODE_PATH": "untrusted", "BLAZAR_AGENT_KEY": "dummy-agent-secret",
                                                "BLAZAR_BROWSER_TOKEN": "legacy-agent-token",
                                                "BLAZAR_BROWSER_KEY": "inherited-browser-key"}), \
             patch.object(proxy_module.subprocess, "Popen", return_value=process) as spawn, \
             patch.object(proxy_module, "OwnedBrowserWorkerJob") as owned_job:
            self.proxy._ensure_worker(NORMALIZED)
            if os.name == "nt":
                owned_job.return_value.assign_new_child.assert_called_once_with(process)
            env = spawn.call_args.kwargs["env"]
            self.assertEqual(env["BLAZAR_BROWSER_EXECUTABLE"], NORMALIZED)
            self.assertNotIn("BLAZAR_BROWSER_TEST_MODE", env)
            self.assertNotIn("NODE_OPTIONS", env)
            self.assertNotIn("NODE_PATH", env)
            self.assertNotIn("BLAZAR_AGENT_KEY", env)
            self.assertNotIn("BLAZAR_BROWSER_TOKEN", env)
            self.assertEqual(env["BLAZAR_BROWSER_KEY"], self.proxy._key.hex())
            self.assertRegex(env["BLAZAR_BROWSER_KEY"], r"^[a-f0-9]{64}$")
            self.assertNotEqual(self.proxy._key, previous_key)
            self.assertNotIn(env["BLAZAR_BROWSER_KEY"], str(spawn.call_args.args))
            self.assertIs(self.proxy._process, process)
            self.assertFalse(spawn.call_args.kwargs["shell"])

    def test_revocation_between_preflight_and_action_is_enforced(self):
        self.policy()
        with patch.object(self.proxy, "_ensure_worker", side_effect=lambda _: self.policy(False)), \
             patch.object(self.proxy, "_request") as request:
            result = self.proxy.run("action", {"action": "click"})
            self.assertFalse(result["ok"])
            request.assert_not_called()

    def test_revocation_still_allows_explicit_context_cleanup(self):
        self.policy(False)
        with patch.object(self.proxy, "_worker_info", return_value=self.info()), \
             patch.object(self.proxy, "_request", return_value={"ok": True}) as request, \
             patch.object(self.proxy, "_ensure_worker") as start:
            result = self.proxy.run("close", {"session_id": "fixture"})
            self.assertTrue(result["ok"])
            self.assertEqual(request.call_args.args[:2], ("POST", "/browser/close"))
            start.assert_not_called()

    def test_close_without_worker_does_not_start_one(self):
        with patch.object(self.proxy, "_worker_info", return_value=None), \
             patch.object(self.proxy, "_ensure_worker") as start:
            self.assertFalse(self.proxy.run("close", {"session_id": "fixture"})["ok"])
            start.assert_not_called()

    def test_status_reports_policy_without_spawning(self):
        with patch.object(self.proxy, "_request") as request:
            result = self.proxy.status()
            self.assertFalse(result["enabled"])
            self.assertFalse(result["available"])
            request.assert_not_called()
        self.policy()
        self.owned()
        with patch.object(self.proxy, "_request", return_value=self.info()):
            self.assertTrue(self.proxy.status()["available"])

    def test_proxy_has_no_agent_token_input_and_gets_a_fresh_key_per_instance(self):
        other = proxy_module.BrowserProxy(self.root)
        self.addCleanup(other.shutdown)
        self.assertNotIn("token", inspect.signature(proxy_module.BrowserProxy).parameters)
        self.assertFalse(hasattr(self.proxy, "token"))
        self.assertEqual(len(self.proxy._key), 32)
        self.assertNotEqual(self.proxy._key, other._key)

    def test_unsigned_fake_health_never_available_and_never_receives_agent_key(self):
        dummy_agent_key = "DUMMY_AGENT_KEY_NEVER_SENT_" + "x" * 48
        observed = self.http_fixture(lambda request: (200, json.dumps(self.info()).encode(), {}))
        self.policy()
        process = self.owned()
        with patch.dict(proxy_module.os.environ, {"BLAZAR_AGENT_KEY": dummy_agent_key}), \
             patch.object(proxy_module.subprocess, "Popen") as spawn:
            status = self.proxy.status()
        self.assertFalse(status["available"])
        self.assertTrue(status["enabled"])
        self.assertIn("restart its owner", status["reason"])
        self.assertEqual(len(observed), 1)
        self.assertNotIn("authorization", observed[0]["headers"])
        self.assertNotIn(dummy_agent_key, repr(observed))
        self.assertNotIn(self.proxy._key.hex(), repr(observed))
        process.terminate.assert_not_called()
        spawn.assert_not_called()

    def test_unowned_listener_is_never_adopted_or_replaced_even_with_valid_hmac(self):
        observed = self.http_fixture(lambda request: self.signed_reply(request))
        self.policy()
        with patch.object(proxy_module.subprocess, "Popen") as spawn:
            status = self.proxy.status()
            result = self.proxy.run("start", {"url": "https://example.org"})
        self.assertFalse(status["available"])
        self.assertIn("unowned process", status["reason"])
        self.assertFalse(result["ok"])
        self.assertIn("restart its owner", result["error"])
        self.assertIsNone(self.proxy._process)
        self.assertEqual(observed, [])
        spawn.assert_not_called()

    def test_good_hmac_round_trip_uses_exact_method_route_nonce_and_raw_body(self):
        observed = self.http_fixture(lambda request: self.signed_reply(request, {"ok": True}))
        result = self.proxy._request("POST", "/browser/start", {"url": "https://example.org/", "text": "Гена"})
        self.assertEqual(result, {"ok": True})
        req = observed[0]
        headers = req["headers"]
        canonical = "\n".join(("blazar-browser-request-v1", req["method"], req["route"],
                               headers["x-blazar-timestamp"], headers["x-blazar-nonce"],
                               hashlib.sha256(req["body"]).hexdigest()))
        self.assertEqual(headers["x-blazar-signature"],
                         hmac.new(self.proxy._key, canonical.encode(), hashlib.sha256).hexdigest())
        self.assertRegex(headers["x-blazar-nonce"], r"^[a-f0-9]{48}$")
        self.assertNotIn("authorization", headers)

    @unittest.skipUnless(shutil.which("node"), "Node is required for the cross-language auth fixture")
    def test_python_request_and_node_response_cross_language_hmac(self):
        script = r'''
const fs = require("node:fs");
const {createWorkerAuth} = require(process.argv[1]);
const auth = createWorkerAuth({key: process.env.BLAZAR_BROWSER_KEY});
delete process.env.BLAZAR_BROWSER_KEY;
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const request = {method: input.method, url: input.route, headers: input.headers};
const verified = auth.verifyRequest(request, Buffer.from(input.body_hex, "hex"));
if (!verified.ok) process.exit(4);
const raw = Buffer.from(JSON.stringify({ok: true, message: "Гена"}), "utf8");
process.stdout.write(JSON.stringify({body: raw.toString("utf8"),
  headers: auth.signResponse(verified.nonce, 200, raw)}));
'''
        outcomes = []
        def respond(request):
            env = os.environ.copy()
            for name in ("NODE_OPTIONS", "NODE_PATH", "BLAZAR_AGENT_KEY", "BLAZAR_AGENT_TOKEN", "BLAZAR_BROWSER_TOKEN"):
                env.pop(name, None)
            env["BLAZAR_BROWSER_KEY"] = self.proxy._key.hex()
            packet = {key: value for key, value in request.items() if key != "body"}
            packet["body_hex"] = request["body"].hex()
            outcome = subprocess.run([shutil.which("node"), "-e", script,
                                      str(AGENT_DIR / "playwright-worker/worker_auth.cjs")],
                                     input=json.dumps(packet).encode(), stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, env=env, timeout=5, check=False)
            outcomes.append(outcome)
            if outcome.returncode:
                return 401, b"authentication failed", {}
            reply = json.loads(outcome.stdout)
            return 200, reply["body"].encode("utf-8"), reply["headers"]
        self.http_fixture(respond)
        result = self.proxy._request("POST", "/browser/start", {"text": "Гена", "url": "https://example.org/"})
        self.assertEqual(result, {"ok": True, "message": "Гена"})
        self.assertEqual([outcome.returncode for outcome in outcomes], [0])

    def test_signed_owned_health_is_available(self):
        self.http_fixture(lambda request: self.signed_reply(request))
        self.owned()
        self.policy()
        self.assertTrue(self.proxy.status()["available"])

    def test_altered_response_body_rejected_before_json_is_trusted(self):
        def respond(request):
            status, raw, headers = self.signed_reply(request)
            return status, b'{"ok":true,"worker":"forged"}', headers
        self.http_fixture(respond)
        with self.assertRaisesRegex(proxy_module.BrowserProxyError, "authentication failed"):
            self.proxy._request("GET", "/health")

    def test_unsigned_invalid_json_is_authentication_failure_not_json_failure(self):
        self.http_fixture(lambda request: (200, b"not JSON", {}))
        with self.assertRaisesRegex(proxy_module.BrowserProxyError, "authentication failed"):
            self.proxy._request("GET", "/health")

    def test_wrong_key_response_rejected(self):
        self.http_fixture(lambda request: self.signed_reply(request, key=b"x" * 32))
        with self.assertRaisesRegex(proxy_module.BrowserProxyError, "authentication failed"):
            self.proxy._request("GET", "/health")

    def test_old_response_cannot_answer_a_fresh_nonce(self):
        first_response = []
        def respond(request):
            if not first_response:
                first_response.append(self.signed_reply(request))
            return first_response[0]
        observed = self.http_fixture(respond)
        self.assertTrue(self.proxy._request("GET", "/health")["ok"])
        with self.assertRaisesRegex(proxy_module.BrowserProxyError, "authentication failed"):
            self.proxy._request("GET", "/health")
        self.assertNotEqual(observed[0]["headers"]["x-blazar-nonce"], observed[1]["headers"]["x-blazar-nonce"])

    def test_unsigned_http_error_is_not_trusted(self):
        self.http_fixture(lambda request: (401, b'{"error":"unauthorized"}', {}))
        with self.assertRaisesRegex(proxy_module.BrowserProxyError, "authentication failed"):
            self.proxy._request("GET", "/health")

    def test_malformed_http_response_becomes_a_safe_unavailable_error(self):
        opener = Mock()
        opener.open.side_effect = proxy_module.http.client.BadStatusLine("synthetic invalid status")
        with patch.object(proxy_module.urllib.request, "build_opener", return_value=opener):
            with self.assertRaisesRegex(proxy_module.BrowserProxyError, "browser worker unavailable"):
                self.proxy._request("GET", "/health")

    def test_signed_http_error_is_authenticated_before_status_handling(self):
        self.http_fixture(lambda request: self.signed_reply(request, {"error": "unknown route"}, status=404))
        with self.assertRaisesRegex(proxy_module.BrowserProxyError, "browser HTTP 404"):
            self.proxy._request("GET", "/health")

    def test_changed_http_status_invalidates_signature(self):
        def respond(request):
            _, raw, headers = self.signed_reply(request)
            return 403, raw, headers
        self.http_fixture(respond)
        with self.assertRaisesRegex(proxy_module.BrowserProxyError, "authentication failed"):
            self.proxy._request("GET", "/health")

    def test_redirect_does_not_forward_authentication_or_trust_location(self):
        observed = self.http_fixture(lambda request: (302, b"", {"Location": "/browser/start"}))
        with self.assertRaisesRegex(proxy_module.BrowserProxyError, "authentication failed"):
            self.proxy._request("GET", "/health")
        self.assertEqual(len(observed), 1)

    def test_no_live_owned_handle_means_no_health_request(self):
        with patch.object(self.proxy, "_request") as request:
            self.assertIsNone(self.proxy._worker_info())
            process = self.owned()
            process.poll.return_value = 0
            self.assertIsNone(self.proxy._worker_info())
            request.assert_not_called()

    def test_lost_handle_during_response_fails_closed(self):
        self.owned()
        def response(*args, **kwargs):
            self.proxy._process = None
            return self.info()
        with patch.object(self.proxy, "_request", side_effect=response):
            self.assertIsNone(self.proxy._worker_info())

    def test_shutdown_only_terminates_owned_handle_once(self):
        process = self.owned()
        with patch.object(self.proxy, "_request", side_effect=proxy_module.BrowserProxyError("unavailable")) as request:
            self.proxy.shutdown()
            self.proxy.shutdown()
        request.assert_called_once_with("POST", "/browser/shutdown", {}, timeout=25)
        process.terminate.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=5)
        process.kill.assert_not_called()
        self.assertIsNone(self.proxy._process)

    def test_shutdown_prefers_authenticated_graceful_cleanup_before_termination(self):
        process = self.owned()
        with patch.object(self.proxy, "_request", return_value={"ok": True, "shutdown": True}) as request:
            self.proxy.shutdown()
        request.assert_called_once_with("POST", "/browser/shutdown", {}, timeout=25)
        process.wait.assert_called_once_with(timeout=5)
        process.terminate.assert_not_called()
        process.kill.assert_not_called()
        self.assertNotIn("shutdown", self.proxy.ROUTES)

    def test_shutdown_round_trip_authenticates_real_local_reply(self):
        observed = self.http_fixture(lambda request: self.signed_reply(request, {"ok": True, "shutdown": True}))
        process = self.owned()
        self.proxy.shutdown()
        self.assertEqual([(req["method"], req["route"]) for req in observed], [("POST", "/browser/shutdown")])
        process.wait.assert_called_once_with(timeout=5)
        process.terminate.assert_not_called()
        process.kill.assert_not_called()

    def test_shutdown_graceful_timeout_falls_back_only_to_owned_handle(self):
        process = self.owned()
        process.wait.side_effect = [subprocess.TimeoutExpired("owned-node", 5), 0]
        with patch.object(self.proxy, "_request", return_value={"ok": True, "shutdown": True}):
            self.proxy.shutdown()
        process.terminate.assert_called_once_with()
        self.assertEqual(process.wait.call_count, 2)
        process.kill.assert_not_called()

    def test_shutdown_never_sends_to_an_unowned_or_exited_process(self):
        with patch.object(self.proxy, "_request") as request:
            self.proxy.shutdown()
            process = self.owned()
            process.poll.return_value = 0
            self.proxy.shutdown()
        request.assert_not_called()
        process.terminate.assert_not_called()

    def test_shutdown_does_not_signal_an_exited_or_unowned_process(self):
        self.proxy.shutdown()
        process = self.owned()
        process.poll.return_value = 0
        self.proxy.shutdown()
        process.terminate.assert_not_called()
        process.kill.assert_not_called()

    def test_invalid_port_rejected(self):
        for port in [0, -1, 65536]:
            with self.assertRaisesRegex(proxy_module.BrowserProxyError, "invalid browser worker port"):
                proxy_module.BrowserProxy(self.root, port=port)


if __name__ == "__main__": unittest.main()
