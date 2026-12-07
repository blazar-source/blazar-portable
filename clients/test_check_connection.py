"""Offline regression tests; never contact a provider or the owner's fleet."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("blazar_connection_check", Path(__file__).with_name("check_connection.py"))
check = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = check
spec.loader.exec_module(check)


def response(payload, status=200, content_type="application/json", **headers):
    return check.Response(status, {"content-type": content_type, **headers}, json.dumps(payload).encode())


class FakeClient(check.Client):
    def __init__(self):
        self.protocol = check.PROPOSED_PROTOCOL
        self.session = None
        self.calls = []
        self.gate = 401
        self.tool_error = False
        self.bridge_ok = True
        self.known_tool = True
        self.negotiated = "2025-11-25"
        self.pagination = False

    def request(self, message, *, authenticated=True):
        self.calls.append((message, authenticated))
        mid = message.get("id")
        method = message["method"]
        if not authenticated:
            return response({}, self.gate)
        if method == "initialize":
            return response({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": self.negotiated}})
        if method == "notifications/initialized":
            return response({}, 202)
        if method == "tools/list":
            result = {"tools": [{"name": "bridge_status" if self.known_tool else "other"}]}
            if self.pagination:
                result["nextCursor"] = "repeat"
            return response({"jsonrpc": "2.0", "id": mid, "result": result})
        if method == "tools/call":
            assert message["params"] == {"name": "bridge_status", "arguments": {}}
            envelope = {"ok": self.bridge_ok, "tool": "bridge_status", "version": "0.5.8"}
            return response({"jsonrpc": "2.0", "id": mid, "result": {"isError": self.tool_error, "content": [{"type": "text", "text": json.dumps(envelope)}]}})
        raise AssertionError(method)


class ConnectionTests(unittest.TestCase):
    def test_smoke_calls_only_status(self):
        client = FakeClient()
        result = check.check_connection(client)
        self.assertTrue(result["ok"])
        self.assertFalse(result["write_tools_called"])
        self.assertFalse(result["provider_account_verified"])
        self.assertEqual(client.calls[-1][0]["params"]["name"], "bridge_status")

    def test_missing_auth_gate_fails_before_authorized_call(self):
        client = FakeClient()
        client.gate = 200
        with self.assertRaisesRegex(check.SmokeError, "UNAUTHENTICATED"):
            check.check_connection(client)
        self.assertEqual(len(client.calls), 1)

    def test_negotiation_rejected_if_unknown(self):
        client = FakeClient()
        client.negotiated = "not-a-protocol"
        with self.assertRaisesRegex(check.SmokeError, "NEGOTIATED"):
            check.check_connection(client)

    def test_old_negotiation_accepted(self):
        client = FakeClient()
        client.negotiated = "2025-03-26"
        self.assertTrue(check.check_connection(client)["ok"])

    def test_missing_bridge_tool_fails(self):
        client = FakeClient()
        client.known_tool = False
        with self.assertRaisesRegex(check.SmokeError, "NOT_EXPOSED"):
            check.check_connection(client)

    def test_tool_error_fails(self):
        client = FakeClient()
        client.tool_error = True
        with self.assertRaisesRegex(check.SmokeError, "TOOL_ERROR"):
            check.check_connection(client)

    def test_envelope_not_ok_fails(self):
        client = FakeClient()
        client.bridge_ok = False
        with self.assertRaisesRegex(check.SmokeError, "INVALID_BRIDGE_STATUS"):
            check.check_connection(client)

    def test_repeated_pagination_fails(self):
        client = FakeClient()
        client.pagination = True
        with self.assertRaisesRegex(check.SmokeError, "CURSOR"):
            check.check_connection(client)

    def test_payload_id_checked(self):
        with self.assertRaisesRegex(check.SmokeError, "MISMATCH"):
            check.Client.payload(response({"jsonrpc": "2.0", "id": 2, "result": {}}), 1)

    def test_redirect_not_accepted(self):
        with self.assertRaisesRegex(check.SmokeError, "REDIRECT_REFUSED"):
            check.Client.payload(response({}, 302), 1)

    def test_html_rejected(self):
        with self.assertRaisesRegex(check.SmokeError, "CONTENT_TYPE"):
            check.Client.payload(response({}, content_type="text/html"), 1)

    def test_finite_sse(self):
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"test": True}})
        result = check.Client.payload(check.Response(200, {"content-type": "text/event-stream"}, ("event: message\ndata: " + payload + "\n\n").encode()), 1)
        self.assertEqual(result, {"test": True})

    def test_explicit_loopback_required(self):
        with self.assertRaises(check.SmokeError):
            check.validate_url("http://127.0.0.1:8766/mcp")
        self.assertEqual(check.validate_url("http://127.0.0.1:8766/mcp", True), "http://127.0.0.1:8766/mcp")
        with self.assertRaises(check.SmokeError):
            check.validate_url("https://public.example.net/mcp", True)

    def test_loopback_dns_alias_disallowed(self):
        with self.assertRaises(check.SmokeError):
            check.validate_url("http://localhost:8766/mcp", True)

    def test_url_credentials_query_and_fragment_disallowed(self):
        for url in ("https://a:b@127.0.0.1/mcp", "https://127.0.0.1/mcp?token=x", "https://127.0.0.1/mcp#key", "https://127.0.0.1:0/mcp"):
            with self.subTest(url=url), self.assertRaises(check.SmokeError):
                check.validate_url(url, True)

    def test_example_domain_requires_replacement(self):
        with self.assertRaisesRegex(check.SmokeError, "EXAMPLE"):
            check.validate_url("https://example.com/mcp")

    def test_private_dns_rejected(self):
        with patch.object(check.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 443))]):
            with self.assertRaisesRegex(check.SmokeError, "PUBLIC_ENDPOINT"):
                check.validate_url("https://blazar.example.net/mcp")

    def test_public_dns_accepted(self):
        with patch.object(check.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
            self.assertEqual(check.validate_url("https://blazar.example.net/mcp"), "https://blazar.example.net/mcp")

    def test_token_env_no_whitespace(self):
        with patch.dict(os.environ, {"BLAZAR_SMOKE_TEST_ONLY": "Bearer not-a-real-token"}):
            with self.assertRaises(check.SmokeError):
                check.token_from_environment("BLAZAR_SMOKE_TEST_ONLY")

    def test_missing_token_error_contains_no_value(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(check.SmokeError, "TOKEN_ENV_MISSING_OR_INVALID"):
                check.token_from_environment("BLAZAR_SMOKE_TEST_ONLY")


class CatalogTests(unittest.TestCase):
    def test_valid_unique_catalog(self):
        data = json.loads(Path(__file__).with_name("catalog.json").read_text(encoding="utf-8"))
        ids = [c["id"] for c in data["clients"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue({"chatgpt", "claude", "openwebui", "codex", "mistral_vibe"}.issubset(ids))
        for client in data["clients"]:
            for field in ("id", "label", "transport", "auth", "documented", "live_verified", "notes", "url"):
                self.assertIn(field, client)
            if client["id"] != "chatgpt":
                self.assertFalse(client["live_verified"])
            self.assertTrue(client["url"].startswith("https://"))

    def test_vibe_template_has_no_inline_secret(self):
        import tomllib
        data = tomllib.loads(Path(__file__).with_name("mistral-vibe.example.toml").read_text())
        server = data["mcp_servers"][0]
        self.assertTrue(server["disabled"])
        self.assertEqual(server["auth"]["api_key_env"], "BLAZAR_MCP_TOKEN")
        self.assertEqual(server["url"], "https://example.com/mcp")

    def test_codex_template_is_disabled_readonly_and_env_based(self):
        import tomllib
        data = tomllib.loads(Path(__file__).with_name("codex.example.toml").read_text())
        server = data["mcp_servers"]["blazar"]
        self.assertFalse(server["enabled"])
        self.assertEqual(server["bearer_token_env_var"], "BLAZAR_MCP_TOKEN")
        self.assertEqual(set(server["enabled_tools"]), {"bridge_status", "fleet_overview"})
        self.assertEqual(server["url"], "https://example.com/mcp")
        self.assertNotIn("http_headers", server)

    def test_funding_uses_owner_link_without_duplicate_template(self):
        directory = Path(__file__).resolve().parents[1] / ".github"
        funding = directory / "FUNDING.yml"
        text = funding.read_text(encoding="utf-8")
        rows = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        self.assertEqual(rows, ['custom: ["https://boosty.to/blazarart/donate"]'])
        self.assertFalse((directory / "FUNDING.yml.example").exists())
        self.assertIn("No payment or payout was tested", text)


if __name__ == "__main__":
    unittest.main()
