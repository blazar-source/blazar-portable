from __future__ import annotations
import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bridge" / "server"))
from blazar_runtime import MCPServer
from gateway import create_app, load_clients
from starlette.testclient import TestClient
from setup.server import DEFAULT_CONFIG, validate_config


class GatewayTests(unittest.TestCase):
    @staticmethod
    def endpoint_fixture(base):
        token = "public-endpoint-fixture-" + "v" * 48
        registry = base / "clients.json"
        registry.write_text(json.dumps({"version": 1, "clients": [{
            "id": "endpoint-test", "role": "viewer", "enabled": True,
            "token_sha256": hashlib.sha256(token.encode()).hexdigest()}]}))
        registry.chmod(0o600)
        return registry, token

    def test_public_url_canonical_host_origin_and_443_real_mcp(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            registry, token = self.endpoint_fixture(base)
            urls = ["https://bridge.example.com/mcp", "https://bridge.example.com:443/mcp",
                    "https://Bridge.Example.COM/mcp", "https://Bridge.Example.COM:443/mcp"]
            requests = [
                ("bridge.example.com", None),
                ("bridge.example.com:443", "https://bridge.example.com"),
                ("Bridge.Example.COM", "https://Bridge.Example.COM:443"),
                ("Bridge.Example.COM:443", "HTTPS://Bridge.Example.COM"),
            ]
            for url in urls:
                config = copy.deepcopy(DEFAULT_CONFIG)
                config["deployment"]["public_url"] = url
                normalized = validate_config(config)["deployment"]["public_url"]
                self.assertEqual(normalized, "https://bridge.example.com/mcp")
                # Both the setup path and direct gateway CLI path must work.
                for runtime_url in {url, normalized}:
                    mcp = MCPServer("endpoint-regression", version="fixture")
                    @mcp.tool()
                    def bridge_status() -> dict:
                        return {"ok": True}
                    app = create_app(registry, runtime_url, core=SimpleNamespace(server=mcp, BASE=base))
                    security = mcp.settings.transport_security
                    self.assertTrue(security.enable_dns_rebinding_protection)
                    self.assertEqual([host for host in security.allowed_hosts if not host.endswith(":*")], ["bridge.example.com"])
                    self.assertEqual([origin for origin in security.allowed_origins if not origin.endswith(":*")], ["https://bridge.example.com"])
                    with TestClient(app, base_url="https://bridge.example.com") as client:
                        for host, origin in requests:
                            with self.subTest(configured=runtime_url, host=host, origin=origin):
                                headers = {"Authorization": "Bearer " + token, "Host": host,
                                           "Accept": "application/json, text/event-stream"}
                                if origin is not None: headers["Origin"] = origin
                                response = client.post("/mcp", headers=headers, json={
                                    "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
                                self.assertEqual(response.status_code, 200, response.text)
                                self.assertEqual([tool["name"] for tool in response.json()["result"]["tools"]], ["bridge_status"])

    def test_gateway_public_url_independently_rejects_bad_url_and_ports(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            registry, _ = self.endpoint_fixture(base)
            invalid = [f"https://bridge.example.com:{port}/mcp" for port in ["0", "80", "8443", "65536", "-1", "", "0443", "+443", "443:443"]]
            invalid += ["http://bridge.example.com/mcp", "https://bridge.example.com/wrong",
                        "https://user:pass@bridge.example.com/mcp", "https://@bridge.example.com/mcp",
                        "https://bridge.example.com/mcp?token=x", "https://bridge.example.com/mcp#fragment",
                        "https://bridge.example.com/mcp\n", "https://bridge.example.com./mcp",
                        "https://bridge.example.com\\attacker/mcp", "https://*.example.com/mcp",
                        "https://127.0.0.1/mcp", "https://127.1/mcp", "https://host.local/mcp",
                        "https://bad..example.com/mcp", "https://example.com:*/mcp"]
            for url in invalid:
                with self.subTest(url=url), self.assertRaises(ValueError):
                    create_app(registry, url, core=SimpleNamespace(server=MCPServer("invalid", version="fixture"), BASE=base))

    def test_public_endpoint_normalization_keeps_dns_rebinding_fence(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            registry, token = self.endpoint_fixture(base)
            app = create_app(registry, "https://Bridge.Example.COM:443/mcp", core=SimpleNamespace(server=MCPServer("fence", version="fixture"), BASE=base))
            headers = {"Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream"}
            rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
            with TestClient(app, base_url="https://bridge.example.com") as client:
                for host in ["evil.example", "bridge.example.com.evil.example", "bridge.example.com:0",
                             "bridge.example.com:8443", "bridge.example.com:0443", "bridge.example.com:",
                             "bridge.example.com.", "bridge.example.com:443@evil.example", " bridge.example.com"]:
                    with self.subTest(host=host):
                        response = client.post("/mcp", headers={**headers, "Host": host,
                            "X-Forwarded-Host": "bridge.example.com", "Origin": "https://bridge.example.com"}, json=rpc)
                        self.assertEqual(response.status_code, 421, response.text)
                for origin in ["https://evil.example", "https://bridge.example.com.evil.example", "http://bridge.example.com",
                               "https://bridge.example.com:0", "https://bridge.example.com:8443",
                               "https://bridge.example.com:0443", "https://bridge.example.com:",
                               "https://bridge.example.com/", "null"]:
                    with self.subTest(origin=origin):
                        response = client.post("/mcp", headers={**headers, "Host": "Bridge.Example.COM:443", "Origin": origin}, json=rpc)
                        self.assertEqual(response.status_code, 403, response.text)
                for duplicate, status in [("Host", 421), ("Origin", 403)]:
                    repeated = list(headers.items()) + [("Host", "bridge.example.com"), ("Origin", "https://bridge.example.com")]
                    repeated.append((duplicate, "bridge.example.com" if duplicate == "Host" else "https://bridge.example.com"))
                    response = client.post("/mcp", headers=repeated, json=rpc)
                    self.assertEqual(response.status_code, status, response.text)

    def test_real_mcp_auth_policy_and_revocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            tokens = {"viewer": "v" * 48, "operator": "o" * 48}
            entries = [{"id": role, "role": role, "enabled": True,
                        "token_sha256": hashlib.sha256(value.encode()).hexdigest()}
                       for role, value in tokens.items()]
            registry = base / "clients.json"
            registry.write_text(json.dumps({"version": 1, "clients": entries}))
            registry.chmod(0o600)
            mcp = MCPServer("test", version="test")
            called = []
            @mcp.tool()
            def bridge_status() -> dict:
                return {"ok": True, "version": "test"}
            @mcp.tool()
            def terminal_exec(command: str) -> dict:
                called.append(command)
                return {"ok": True}
            app = create_app(registry, core=SimpleNamespace(server=mcp, BASE=base))
            accept = {"Accept": "application/json, text/event-stream"}
            with TestClient(app, base_url="http://127.0.0.1:8766") as client:
                def rpc(role, method, params=None):
                    headers = dict(accept)
                    if role:
                        headers["Authorization"] = "Bearer " + tokens.get(role, "x" * 48)
                    return client.post("/mcp", headers=headers,
                        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
                self.assertEqual(rpc(None, "tools/list").status_code, 401)
                self.assertEqual(rpc("bad", "tools/list").status_code, 401)
                init = rpc("viewer", "initialize", {"protocolVersion":"2025-11-25",
                    "capabilities":{}, "clientInfo":{"name":"bundle-test","version":"1"}})
                self.assertEqual(init.status_code, 200, init.text)
                listed = rpc("viewer", "tools/list")
                self.assertEqual(listed.status_code, 200, listed.text)
                self.assertEqual(len(listed.json()["result"]["tools"]), 2)
                allowed = rpc("viewer", "tools/call", {"name":"bridge_status","arguments":{}})
                self.assertFalse(allowed.json()["result"].get("isError"), allowed.text)
                denied = rpc("viewer", "tools/call", {"name":"terminal_exec","arguments":{"command":"harmless"}})
                self.assertTrue(denied.json()["result"]["isError"], denied.text)
                self.assertEqual(called, [])
                permitted = rpc("operator", "tools/call", {"name":"terminal_exec","arguments":{"command":"harmless"}})
                self.assertFalse(permitted.json()["result"].get("isError"), permitted.text)
                self.assertEqual(called, ["harmless"])
                entries[1]["enabled"] = False
                registry.write_text(json.dumps({"version":1,"clients":entries}))
                self.assertEqual(rpc("operator", "tools/list").status_code, 401)
                hostile = client.post("/mcp", headers={**accept,"Host":"evil.example",
                    "Authorization":"Bearer "+tokens["viewer"]}, json={})
                self.assertIn(hostile.status_code, (400, 421))
                cross = client.post("/mcp", headers={**accept,"Origin":"https://evil.example",
                    "Authorization":"Bearer "+tokens["viewer"]}, json={})
                self.assertIn(cross.status_code, (400, 403))
                registry.write_text("[]")
                self.assertEqual(rpc("viewer", "tools/list").status_code, 401)
            audit = (base / "data" / "access-audit.jsonl").read_text()
            self.assertIn('"decision": "deny"', audit)
            self.assertNotIn("harmless", audit)
            for token in tokens.values(): self.assertNotIn(token, audit)

    def test_reject_symlink_registry_and_invalid_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"registry.json"
            for payload in ("null", "[]", '{}', '{"version":1,"clients":[{}]}'):
                p.write_text(payload)
                with self.assertRaises((ValueError, TypeError)): load_clients(p)
            other=Path(tmp)/"link.json"
            other.symlink_to(p)
            with self.assertRaises(ValueError): load_clients(other)

    def test_shared_credential_cannot_elevate_or_survive_revocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "clients.json"
            digest = hashlib.sha256(b"test-only-credential").hexdigest()
            for enabled in (True, False):
                p.write_text(json.dumps({"version": 1, "clients": [
                    {"id":"viewer", "role":"viewer", "enabled":enabled,"token_sha256":digest},
                    {"id":"operator", "role":"operator", "enabled":True,"token_sha256":digest}]}))
                with self.assertRaises(ValueError): load_clients(p)

    def test_original_tools_import_and_no_shell_prefix_escape(self):
        import asyncio
        import server
        names = {tool.name for tool in asyncio.run(server.server.list_tools())}
        self.assertEqual(len(names), 100)
        self.assertIn("am02_sudo_exec", names)
        for bad in ("whoami; echo injected", "ip netns exec anything sh", "curl file:///etc/passwd",
                    "systemctl restart ssh", "df -h $(id)", "id | sh"):
            self.assertFalse(server.vps_exec(bad)["ok"],bad)
        self.assertFalse(server._am02("/health")["ok"])
        self.assertFalse(server.vpn_status()["data"]["enabled"])

    def test_no_secret_from_invalid_agent_url_in_diagnostics(self):
        import server
        marker = "FIXTURE_SECRET_NOT_FOR_OUTPUT"
        for url in (f"http://user:{marker}@127.0.0.1:7000",f"http://127.0.0.1:7000/?key={marker}"):
            with mock.patch.object(server,"AGENT_URL",url), mock.patch.object(server,"_agent",return_value={"ok":False}):
                text=json.dumps([server.bridge_status(),server.windows_tunnel_status()])
                self.assertNotIn(marker,text)
                self.assertIn("invalid",text)
        for bad in ("https://example.com:7000", "http://127.0.0.1:7000/x", "http://127.0.0.1:80"):
            self.assertEqual(server._agent_endpoint(bad),"invalid")

    def test_chrome_drag_forwarding_preserves_old_payload(self):
        import server
        with mock.patch.object(server,"_agent",return_value={"ok":True}) as agent:
            server.gui_remote_action("fixture",1,"click",2,3)
            body=agent.call_args.args[2]
            self.assertNotIn("end_x",body)
            server.gui_remote_action("fixture",1,"drag",2,3,end_x=4,end_y=5,duration_ms=250)
            body=agent.call_args.args[2]
            self.assertEqual((body["end_x"],body["end_y"],body["duration_ms"]),(4,5,250))

    def test_project_list_uses_agent_config_not_personal_shell_roots(self):
        import server
        with mock.patch.object(server, "_agent", return_value={"ok":True,"projects":[],"count":0}) as agent:
            self.assertTrue(server.project_list()["ok"])
            agent.assert_called_once_with("/projects", timeout=30)

    def test_windows_diagnostic_uses_selected_loopback_port(self):
        import server
        for host, url in (("127.0.0.1", "http://127.0.0.1:17128"), ("::1", "http://[::1]:17128")):
            with self.subTest(host=host), mock.patch.object(server, "AGENT_URL", url), mock.patch.object(server, "_agent", return_value={"ok": True}), mock.patch.object(server.socket, "create_connection") as connect:
                result = server.windows_tunnel_status()["data"]
            self.assertEqual(result["agent_port"], 17128)
            self.assertTrue(result["agent_port_reachable"])
            self.assertEqual([call.args[0] for call in connect.call_args_list], [("127.0.0.1", 2222), (host, 17128)])



if __name__ == "__main__": unittest.main()
