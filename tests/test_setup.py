"""Isolated setup unit + real loopback HTTP tests. No external requests."""
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest import mock

from setup import server as s


def config():
    value = copy.deepcopy(s.DEFAULT_CONFIG)
    value["instance_name"] = "Тестовая мастерская"
    value["agent"]["allowed_roots"] = ["C:\\Projects\\MyApp"]
    return value


class ValidationTests(unittest.TestCase):
    def test_valid_roundtrip(self):
        self.assertEqual(s.validate_config(config()), config())

    def test_agent_scope_legacy_no_escalation(self):
        value = config(); value["agent"].pop("scope")
        result = s.validate_config(value)
        self.assertEqual(result["agent"]["scope"], "folders")
        self.assertNotIn("scope", value["agent"])
        value["agent"]["allowed_roots"] = ["C:\\"]
        with self.assertRaises(s.SetupError): s.validate_config(value)

    def test_drive_scope_normalizes_only_explicit_drive_roots(self):
        value = config(); value["agent"].update(scope="drives", allowed_roots=["c:/", "D:\\", "e:\\"])
        result = s.validate_config(value)
        self.assertEqual(result["agent"]["allowed_roots"], ["C:\\", "D:\\", "E:\\"])
        self.assertEqual(result["agent"]["scope"], "drives")
        check = next(x for x in s.check_config(result)["checks"] if x["id"] == "drive_scope")
        self.assertEqual(check["status"], "pending")
        self.assertEqual(s.report(result)["agent_scope"], "drives")
        self.assertIn("Basic fixed NTFS", s.instructions(result))
        self.assertNotIn("--repo 'C:\\'", s.command_plan(result)["prepare"])
        value["agent"]["allowed_roots"] = ["D:\\"]
        self.assertIn("--repo 'D:\\Projects\\MyApp'", s.command_plan(value)["prepare"])

    def test_drive_scope_requires_concrete_nonempty_nonduplicate_list(self):
        candidates = [[], ["*"], ["C:*"], ["C:"], ["C:\\folder"], ["C:\\..\\"], ["C:\\:stream"],
                      [r"\\server\share"], ["/"], ["relative"], ["C:\\ ", "D:\\"], ["C:\\", "c:/"]]
        for roots in candidates:
            value = config(); value["agent"].update(scope="drives", allowed_roots=roots)
            with self.subTest(roots=roots), self.assertRaises(s.SetupError): s.validate_config(value)

    def test_unknown_scope_and_agent_keys_fail_closed(self):
        for scope in ["all", "*", True, [], None]:
            value = config(); value["agent"]["scope"] = scope
            with self.subTest(scope=scope), self.assertRaises(s.SetupError): s.validate_config(value)
        value = config(); value["agent"]["all_drives"] = True
        with self.assertRaises(s.SetupError): s.validate_config(value)

    def test_folders_scope_keeps_existing_root_restrictions(self):
        for root in ["C:\\", "D:\\", "C:\\Windows", "C:\\Users\\Person", "C:\\Users\\Person\\AppData"]:
            value = config(); value["agent"].update(scope="folders", allowed_roots=[root])
            with self.subTest(root=root), self.assertRaises(s.SetupError): s.validate_config(value)

    def test_new_plan_is_working_but_legacy_plan_does_not_escalate(self):
        self.assertEqual(s.DEFAULT_CONFIG["access"]["role"], "operator")
        self.assertTrue(s.DEFAULT_CONFIG["automation"]["codex"]["write_enabled"])
        legacy = config(); del legacy["access"]; del legacy["automation"]
        result = s.validate_config(legacy)
        self.assertEqual(result["access"], {"role": "viewer"})
        self.assertEqual(result["automation"], s.LEGACY_AUTOMATION)
        self.assertNotIn("access", legacy)
        self.assertNotIn("automation", legacy)

    def test_individual_optional_sections_have_legacy_defaults(self):
        value = config(); del value["automation"]
        result = s.validate_config(value)
        self.assertEqual(result["access"]["role"], "operator")
        self.assertFalse(result["automation"]["codex"]["write_enabled"])
        value = config(); del value["access"]
        self.assertEqual(s.validate_config(value)["access"]["role"], "viewer")

    def test_access_and_automation_shapes_are_strict(self):
        cases = [
            ("access", {}), ("access", {"role": "admin"}),
            ("access", {"role": ["operator"]}), ("access", {"role": "viewer", "token": "x"}),
            ("automation", None), ("automation", {"chrome": {"enabled": False, "executable_path": ""}}),
        ]
        for key, val in cases:
            value = config(); value[key] = val
            with self.subTest(key=key, value=val), self.assertRaises(s.SetupError): s.validate_config(value)
        for section, key, val in [("chrome", "enabled", 1), ("chrome", "executable_path", None),
                                  ("codex", "write_enabled", "false"), ("codex", "windows_sandbox", "none"),
                                  ("codex", "windows_sandbox", "read-only"), ("codex", "windows_sandbox", [])]:
            value = config(); value["automation"][section][key] = val
            with self.subTest(section=section, key=key, value=val), self.assertRaises(s.SetupError): s.validate_config(value)

    def test_unknown_automation_options_rejected(self):
        for path in [(), ("chrome",), ("codex",)]:
            value = config(); section = value["automation"]
            for part in path: section = section[part]
            section["secret"] = "must-not-store"
            with self.subTest(path=path), self.assertRaises(s.SetupError): s.validate_config(value)

    def test_chrome_exact_path_validation_is_not_signature_verification(self):
        for path in [r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Users\Alex\AppData\Local\Google\Chrome\Application\chrome.exe"]:
            value = config(); value["automation"]["chrome"] = {"enabled": True, "executable_path": path}
            result = s.validate_config(value)
            self.assertEqual(result["automation"]["chrome"]["executable_path"], path)
            chrome_check = next(x for x in s.check_config(value)["checks"] if x["id"] == "chrome")
            self.assertNotEqual(chrome_check["status"], "pass")
            self.assertIn("Google LLC", chrome_check["detail"])

    def test_chrome_invalid_paths_and_missing_enabled_path_rejected(self):
        invalid = ["", "chrome.exe", r"\\server\share\chrome.exe", r"C:chrome.exe", "/opt/chrome.exe",
                   r"C:\Apps\browser.exe", r"C:\Apps\..\Chrome\chrome.exe", r"C:\Apps\chrome.exe:stream",
                   r"C:\Apps.\chrome.exe", r"C:\Apps\chrome.exe --flag", 'C:\\Apps|bad\\chrome.exe',
                   "C:\\Apps\\chrome.exe\n", r"C:\Apps\*\chrome.exe"]
        for path in invalid:
            value = config(); value["automation"]["chrome"] = {"enabled": True, "executable_path": path}
            with self.subTest(path=path), self.assertRaises(s.SetupError): s.validate_config(value)

    def test_command_plan_has_real_working_flags_and_no_execution(self):
        commands = s.command_plan(config())
        self.assertIn("--role operator", commands["issue"])
        self.assertIn(" --write", commands["prepare"])
        self.assertIn("--windows-sandbox unelevated", commands["run"])
        self.assertIn("--repo 'C:\\Projects\\MyApp'", commands["prepare"])
        self.assertFalse(commands["executed"])

    def test_viewer_and_read_only_are_distinct_explicit_flags(self):
        value = config(); value["access"]["role"] = "viewer"; value["automation"]["codex"]["write_enabled"] = False
        commands = s.command_plan(value)
        self.assertIn("--role viewer", commands["issue"])
        self.assertNotIn("--write", commands["prepare"])
        self.assertIn("--windows-sandbox unelevated", commands["run"])

    def test_elevated_import_never_generates_run_command(self):
        value = config(); value["automation"]["codex"]["windows_sandbox"] = "elevated"
        commands = s.command_plan(value)
        self.assertIsNone(commands["run"])
        self.assertNotIn("--windows-sandbox elevated", commands["text"])
        self.assertIn("отдельной подготовки владельцем", commands["text"])

    def test_command_repo_quoted_for_powershell(self):
        value = config(); value["agent"]["allowed_roots"] = [r"C:\Projects\O'Brien"]
        self.assertIn("--repo 'C:\\Projects\\O''Brien'", s.command_plan(value)["prepare"])

    def test_linux_wish_is_reported_as_separate_install_not_remote_enable(self):
        value = config(); value["features"]["am02"] = True
        check = next(x for x in s.check_config(value)["checks"] if x["id"] == "am02")
        self.assertEqual(check["status"], "pending")
        self.assertIn("не включает существующее устройство", check["detail"])

    def test_legacy_linux_config_adds_empty_roots_without_enabling_agent(self):
        value = config(); value.pop("linux_agent")
        result = s.validate_config(value)
        self.assertEqual(result["linux_agent"], {"allowed_roots": [], "port": 7100})
        self.assertFalse(result["features"]["am02"])
        self.assertNotIn("linux_agent", value)

    def test_linux_config_is_distinct_strict_and_case_sensitive(self):
        value = config()
        value["linux_agent"] = {"allowed_roots": ["/home/test/Projects", "/home/test/projects"], "port": 7101}
        self.assertEqual(s.validate_config(value)["linux_agent"], value["linux_agent"])
        self.assertEqual(s.validate_config(value)["agent"], value["agent"])
        for invalid in ({}, {"allowed_roots": [], "port": True}, {"allowed_roots": [], "port": 1023},
                        {"allowed_roots": [], "port": 7100, "enabled": True}, {"allowed_roots": "*", "port": 7100}):
            value["linux_agent"] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(s.SetupError): s.validate_config(value)

    def test_linux_roots_reject_windows_secrets_broad_and_ambiguous_paths(self):
        for root in ("/", "/home", "/home/test", "/tmp", "/etc/project", "/usr/project", "C:\\Projects", "relative",
                     "//host/share", "/home/test/../other", "/home/test/.ssh", "/home/test/.config/chrome", "/home/test/./project"):
            value = config(); value["linux_agent"]["allowed_roots"] = [root]
            with self.subTest(root=root), self.assertRaises(s.SetupError): s.validate_config(value)
        value = config(); value["linux_agent"]["allowed_roots"] = ["/srv/work", "/srv/work/"]
        with self.assertRaises(s.SetupError): s.validate_config(value)

    def test_unknown_field_rejected_including_secret(self):
        value = config(); value["token"] = "never-store-this"
        with self.assertRaises(s.SetupError): s.validate_config(value)

    def test_type_shapes(self):
        cases = [("deployment", []), ("clients", None), ("schema_version", True), ("instance_name", ""), ("features", {"am02": "false"})]
        for key, val in cases:
            with self.subTest(key=key):
                value = config(); value[key] = val
                with self.assertRaises(s.SetupError): s.validate_config(value)

    def test_deployment_maltypes_fail_cleanly(self):
        for key, val in [("mode", []), ("port", True), ("bind_host", "0.0.0.0")]:
            value = config(); value["deployment"][key] = val
            with self.subTest(key=key), self.assertRaises(s.SetupError): s.validate_config(value)

    def test_public_url_rejects_credentials_queries_fragments(self):
        for url in ["http://example.com/mcp", "https://u:p@example.com/mcp", "https://example.com/mcp?token=x", "https://example.com/mcp#secret", "https://example.com:8443/mcp", "https://example.com/mcp\r\nX:y", "https://example.com/wrong"]:
            with self.subTest(url=url), self.assertRaises(s.SetupError): s._public_url(url)

    def test_public_url_private_networks_blocked(self):
        for host in ["127.0.0.1", "127.1", "10.0.0.1", "169.254.169.254", "[::1]", "[fc00::1]", "localhost", "host.local", "host.internal", "host.lan"]:
            with self.subTest(host=host), self.assertRaises(s.SetupError): s._public_url("https://" + host + "/mcp")

    def test_url_placeholders_allowed_without_probe(self):
        self.assertEqual(s._public_url("https://bridge.example.com/mcp"), "https://bridge.example.com/mcp")
        self.assertEqual(s._public_url(""), "")

    def test_public_url_canonicalizes_case_and_default_https_port(self):
        for url in ["https://bridge.example.com/mcp", "https://bridge.example.com:443/mcp",
                    "https://Bridge.Example.COM/mcp", "HTTPS://Bridge.Example.COM:443/mcp"]:
            with self.subTest(url=url):
                self.assertEqual(s._public_url(url), "https://bridge.example.com/mcp")
                value = config(); value["deployment"]["public_url"] = url
                self.assertEqual(s.validate_config(value)["deployment"]["public_url"], "https://bridge.example.com/mcp")
        self.assertEqual(s._public_url("https://93.184.216.34:443/mcp"), "https://93.184.216.34/mcp")
        self.assertEqual(s._public_url("https://[2606:4700:4700::1111]:443/mcp"), "https://[2606:4700:4700::1111]/mcp")

    def test_public_url_zero_nonstandard_and_ambiguous_ports_rejected(self):
        for port in ["0", "80", "8443", "65536", "-1", "", "0443", "+443", "443:443"]:
            with self.subTest(port=port), self.assertRaises(s.SetupError):
                s._public_url(f"https://bridge.example.com:{port}/mcp")

    def test_agent_loopback_only(self):
        for url in ["http://localhost:7000", "http://0.0.0.0:7000", "https://example.com:7000", "http://127.0.0.1:7000/x", "http://u@127.0.0.1:7000", "http://127.0.0.1:7000?x"]:
            value = config(); value["agent"]["url"] = url
            with self.subTest(url=url), self.assertRaises(s.SetupError): s.validate_config(value)

    def test_broad_windows_roots_rejected(self):
        for path in ["C:\\", "C:\\Users", "C:\\Users\\someone", "C:\\Windows\\Temp", "C:\\ProgramData\\x", "C:\\Projects\\..\\Other", "C:\\Projects\\NUL", "C:\\Projects\\x. ", "C:\\Users\\x\\AppData\\Code", "C:\\Projects\\.ssh", "\\\\server\\share", "C:\\Projects\\x:stream"]:
            with self.subTest(path=path), self.assertRaises(s.SetupError): s._root(path)

    def test_broad_linux_roots_rejected(self):
        for path in ["/", "/home", "/home/alex", "/etc", "/var/log", "/home/alex/.ssh", "~/projects", "projects", "/home/alex/../other"]:
            with self.subTest(path=path), self.assertRaises(s.SetupError): s._root(path)

    def test_valid_roots(self):
        for path in ["C:\\Projects\\MyApp", "/home/alex/projects", "/srv/projects"]:
            with self.subTest(path=path): self.assertEqual(s._root(path), path)

    def test_duplicate_roots_and_clients(self):
        value = config(); value["agent"]["allowed_roots"] *= 2
        with self.assertRaises(s.SetupError): s.validate_config(value)
        value = config(); value["clients"] = ["claude", "claude"]
        with self.assertRaises(s.SetupError): s.validate_config(value)

    def test_report_has_no_personal_data(self):
        value = config(); value["deployment"]["public_url"] = "https://private.example.com/mcp"
        value["agent"]["allowed_roots"] = ["C:\\Users\\PersonName\\Projects"]
        value["automation"]["chrome"] = {"enabled": True, "executable_path": r"C:\Users\ChromeOwner\AppData\Local\Google\Chrome\Application\chrome.exe"}
        raw = json.dumps(s.report(value), ensure_ascii=False)
        for text in ["PersonName", "ChromeOwner", "private.example.com", "Тестовая мастерская", "C:\\"]:
            self.assertNotIn(text, raw)
        self.assertFalse(s.report(value)["installed_by_wizard"])

    def test_check_does_not_probe_by_default(self):
        with mock.patch.object(s, "probe_endpoint") as probe:
            result = s.check_config(config())
            probe.assert_not_called()
            self.assertFalse(result["installed"])
            self.assertFalse(result["mcp_verified"])

    def test_config_check_copy_matches_scope_without_claiming_drive_readiness(self):
        folders = s.check_config(config())
        folder_check = next(item for item in folders["checks"] if item["id"] == "config")
        self.assertEqual(folder_check["status"], "pass")
        self.assertIn("без доступа к дискам целиком", folder_check["detail"])
        value = config(); value["agent"].update(scope="drives", allowed_roots=["C:\\", "D:\\"])
        drives = s.check_config(value)
        drive_check = next(item for item in drives["checks"] if item["id"] == "config")
        self.assertEqual(drive_check["status"], "pass")
        self.assertIn("явно выбранные диски целиком", drive_check["detail"])
        self.assertIn("ещё должен проверить", drive_check["detail"])
        self.assertNotIn("без доступа к дискам целиком", drive_check["detail"])
        self.assertEqual(next(item for item in drives["checks"] if item["id"] == "drive_scope")["status"], "pending")
        self.assertFalse(drives["installed"])
        self.assertFalse(drives["mcp_verified"])

    def test_lan_cloud_warning(self):
        value = config(); value["deployment"]["mode"] = "lan"
        self.assertIn("cloud", [c["id"] for c in s.check_config(value)["checks"]])

    def test_exact_installer_commands(self):
        text = s.instructions(config())
        self.assertIn("bash installers/install-server.sh --config setup-config.json", text)
        self.assertIn("installers/install-agent.ps1", text)
        self.assertIn("-Apply", text)
        self.assertIn("installers/pairing.py", text)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = s.ConfigStore(Path(self.temp.name) / "state")

    def tearDown(self): self.temp.cleanup()

    def test_new_then_save_load(self):
        _, rev = self.store.load(); self.assertIsNone(rev)
        saved = self.store.save(config(), None)
        self.assertFalse(saved["applied"])
        got, rev = self.store.load(); self.assertEqual(got, config()); self.assertEqual(rev, saved["revision"])
        self.assertEqual(rev, hashlib.sha256(self.store.file.read_bytes()).hexdigest())

    def test_legacy_load_normalizes_without_rewriting_or_escalation(self):
        legacy = config(); del legacy["access"]; del legacy["automation"]
        raw = json.dumps(legacy).encode()
        self.store.file.write_bytes(raw)
        got, revision = self.store.load()
        self.assertEqual(self.store.file.read_bytes(), raw)
        self.assertEqual(revision, hashlib.sha256(raw).hexdigest())
        self.assertEqual(got["access"]["role"], "viewer")
        self.assertFalse(got["automation"]["codex"]["write_enabled"])
        saved = self.store.save(got, revision)
        self.assertFalse(saved["applied"])
        self.assertEqual(self.store.load()[0], got)

    def test_conflict_never_overwrites(self):
        a = self.store.save(config(), None)
        newer = config(); newer["instance_name"] = "Другой мастер"
        self.store.save(newer, a["revision"])
        with self.assertRaises(s.SetupError) as caught: self.store.save(config(), a["revision"])
        self.assertEqual(caught.exception.code, "CONFIG_CONFLICT")
        self.assertEqual(self.store.load()[0]["instance_name"], "Другой мастер")

    def test_existing_corruption_is_not_a_fresh_start(self):
        for contents in [b"{broken", b"[]", b"null", b"", b"x" * (s.MAX_BODY + 1)]:
            with self.subTest(contents=contents[:20]):
                self.store.file.write_bytes(contents)
                with self.assertRaises(s.SetupError): self.store.load()
                with self.assertRaises(s.SetupError): self.store.save(config(), None)
                self.assertEqual(self.store.file.read_bytes(), contents)

    def test_foreign_lock_preserved(self):
        lock = self.store.path / "config.lock"; lock.write_text("foreign")
        with self.assertRaises(s.SetupError) as caught: self.store.save(config(), None)
        self.assertEqual(caught.exception.code, "CONFIG_LOCKED")
        self.assertEqual(lock.read_text(), "foreign")

    def test_failed_save_cleans_only_own_files(self):
        other = self.store.path / "other.tmp"; other.write_text("keep")
        with mock.patch.object(s.os, "replace", side_effect=OSError("test")):
            with self.assertRaises(OSError): self.store.save(config(), None)
        self.assertEqual(other.read_text(), "keep")
        self.assertFalse((self.store.path / "config.lock").exists())
        self.assertEqual([p.name for p in self.store.path.iterdir()], ["other.tmp"])

    @unittest.skipIf(os.name == "nt", "Unix permission assertion")
    def test_permissions(self):
        self.store.save(config(), None)
        self.assertEqual(self.store.file.stat().st_mode & 0o777, 0o600)

    def test_config_symlink_is_rejected(self):
        target = Path(self.temp.name) / "outside.json"; target.write_text("unchanged")
        try: self.store.file.symlink_to(target)
        except (OSError, NotImplementedError): self.skipTest("symlinks unavailable")
        with self.assertRaises(s.SetupError): self.store.load()
        with self.assertRaises(s.SetupError): self.store.save(config(), None)
        self.assertEqual(target.read_text(), "unchanged")

    def test_state_dir_symlink_is_rejected(self):
        link = Path(self.temp.name) / "linked"
        try: link.symlink_to(self.store.path, target_is_directory=True)
        except (OSError, NotImplementedError): self.skipTest("symlinks unavailable")
        with self.assertRaises(s.SetupError): s.ConfigStore(link)


class ProbeTests(unittest.TestCase):
    def test_private_dns_blocks_before_connection(self):
        entries = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.2.3.4", 443))]
        with mock.patch.object(s.socket, "getaddrinfo", return_value=entries), mock.patch.object(s.socket, "create_connection") as connect:
            result = s.probe_endpoint("https://bridge.example.com/mcp")
            self.assertEqual(result["status"], "fail")
            self.assertEqual(result["detail"], "PRIVATE_ENDPOINT")
            connect.assert_not_called()

    def test_mixed_public_private_answers_rejected(self):
        entries = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ["93.184.216.34", "127.0.0.1"]]
        with mock.patch.object(s.socket, "getaddrinfo", return_value=entries):
            with self.assertRaises(s.SetupError): s._resolve_public("bridge.example.com")

    def test_missing_domain_message_no_raw_exception(self):
        with mock.patch.object(s.socket, "getaddrinfo", side_effect=OSError("private internals")):
            result = s.probe_endpoint("https://bridge.example.com/mcp")
        self.assertEqual(result["detail"], "DNS_FAILED")
        self.assertNotIn("private internals", json.dumps(result))

    def test_probe_pins_public_address_and_does_not_follow_redirects(self):
        raw, secured, ctx = mock.MagicMock(), mock.MagicMock(), mock.MagicMock()
        raw.__enter__.return_value = raw
        secured.__enter__.return_value = secured
        ctx.wrap_socket.return_value = secured
        secured.recv.return_value = b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/secret\r\n\r\n"
        with mock.patch.object(s, "_resolve_public", return_value=["93.184.216.34"]), mock.patch.object(s.socket, "create_connection", return_value=raw) as connect, mock.patch.object(s.ssl, "create_default_context", return_value=ctx):
            result = s.probe_endpoint("https://bridge.example.com/mcp")
        connect.assert_called_once_with(("93.184.216.34", 443), timeout=3)
        ctx.wrap_socket.assert_called_once_with(raw, server_hostname="bridge.example.com")
        self.assertTrue(secured.sendall.call_args.args[0].startswith(b"HEAD /mcp HTTP/1.1"))
        self.assertEqual(result["status"], "warning")


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = s.ConfigStore(Path(self.temp.name) / "state")
        self.httpd = s.SetupServer(("127.0.0.1", 0), self.store)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True); self.thread.start()
        self.port = self.httpd.server_address[1]

    def tearDown(self):
        self.httpd.shutdown(); self.httpd.server_close(); self.thread.join(2); self.temp.cleanup()

    def request(self, method, path, payload=None, headers=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        all_headers = {"Host": f"127.0.0.1:{self.port}"}
        if method == "POST":
            all_headers.update({"Origin": self.httpd.origin, "X-Blazar-CSRF": self.httpd.csrf, "Content-Type": "application/json"})
        all_headers.update(headers or {})
        all_headers = {k: v for k, v in all_headers.items() if v is not None}
        data = raw if raw is not None else (json.dumps(payload).encode() if payload is not None else None)
        conn.request(method, path, body=data, headers=all_headers)
        response = conn.getresponse(); status, returned_headers, body = response.status, dict(response.getheaders()), response.read(); conn.close()
        return status, returned_headers, body

    def test_state_and_security_headers(self):
        status, headers, raw = self.request("GET", "/api/state")
        value = json.loads(raw); self.assertEqual(status, 200); self.assertEqual(value["csrf"], self.httpd.csrf)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertFalse(value["installed"])

    def test_assets_served_and_paths_restricted(self):
        for path in ["/", "/index.html", "/style.css", "/app.js"]:
            self.assertEqual(self.request("GET", path)[0], 200)
        for path in ["/../docs/SETUP.md", "/%2e%2e/config.json", "/api/state?x=1", "/config.json"]:
            self.assertEqual(self.request("GET", path)[0], 404)

    def test_host_origin_and_csrf(self):
        for headers in [{"Host": "attacker.example"}, {"Origin": "https://attacker.example"}, {"Origin": None}, {"X-Blazar-CSRF": "wrong"}, {"X-Blazar-CSRF": None}, {"Sec-Fetch-Site": "cross-site"}]:
            with self.subTest(headers=headers): self.assertEqual(self.request("POST", "/api/validate", {"config": config()}, headers)[0], 403)

    def test_read_cross_origin_denied(self):
        self.assertEqual(self.request("GET", "/api/state", headers={"Origin": "https://attacker.example"})[0], 403)

    def test_invalid_body(self):
        self.assertEqual(self.request("POST", "/api/validate", raw=b"not-json")[0], 400)
        self.assertEqual(self.request("POST", "/api/validate", raw=b"[]")[0], 400)
        self.assertEqual(self.request("POST", "/api/validate", raw=b"{}", headers={"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.request("POST", "/api/validate", raw=b" " * (s.MAX_BODY + 1))[0], 413)

    def test_save_conflict_http(self):
        status, _, raw = self.request("POST", "/api/save", {"config": config(), "expected_revision": None})
        self.assertEqual(status, 200); self.assertFalse(json.loads(raw)["applied"])
        self.assertEqual(self.request("POST", "/api/save", {"config": config(), "expected_revision": None})[0], 409)

    def test_working_policy_roundtrips_save_reload_and_export(self):
        value = config()
        value["automation"]["chrome"] = {"enabled": True, "executable_path": r"C:\Program Files\Google\Chrome\Application\chrome.exe"}
        status, _, saved = self.request("POST", "/api/save", {"config": value, "expected_revision": None})
        self.assertEqual(status, 200); self.assertFalse(json.loads(saved)["applied"])
        _, _, loaded = self.request("GET", "/api/state")
        self.assertEqual(json.loads(loaded)["config"], value)
        self.assertFalse(json.loads(loaded)["installed"])
        _, _, exported = self.request("POST", "/api/export", {"config": value, "kind": "config"})
        self.assertEqual(json.loads(exported), value)
        _, _, instructions = self.request("POST", "/api/export", {"config": value, "kind": "instructions"})
        text = instructions.decode()
        self.assertIn("--role operator", text); self.assertIn("--write", text)
        self.assertIn("--windows-sandbox unelevated", text)

    def test_commands_endpoint_is_guarded_validated_and_non_mutating(self):
        status, _, raw = self.request("POST", "/api/commands", {"config": config()})
        self.assertEqual(status, 200); value = json.loads(raw)["commands"]
        self.assertFalse(value["executed"])
        self.assertEqual(value["role"], "operator")
        self.assertFalse(self.store.file.exists())
        self.assertEqual(self.request("POST", "/api/commands", {"config": config()}, {"X-Blazar-CSRF": None})[0], 403)
        self.assertEqual(self.request("POST", "/api/commands", {"config": config(), "execute": True})[0], 400)
        invalid = config(); invalid["access"]["role"] = "admin"
        self.assertEqual(self.request("POST", "/api/commands", {"config": invalid})[0], 400)

    def test_explicit_drives_roundtrip_save_reload_export_is_not_applied(self):
        value = config(); value["agent"].update(scope="drives", allowed_roots=["C:\\", "D:\\", "E:\\"])
        status, _, saved = self.request("POST", "/api/save", {"config": value, "expected_revision": None})
        self.assertEqual(status, 200); self.assertFalse(json.loads(saved)["applied"])
        _, _, loaded = self.request("GET", "/api/state")
        self.assertEqual(json.loads(loaded)["config"]["agent"], value["agent"])
        _, _, exported = self.request("POST", "/api/export", {"config": value, "kind": "config"})
        self.assertEqual(json.loads(exported)["agent"], value["agent"])
        _, _, report = self.request("POST", "/api/export", {"config": value, "kind": "report"})
        self.assertEqual(json.loads(report)["agent_scope"], "drives")
        self.assertNotIn("allowed_roots\"", report.decode())

    def test_safe_report_after_check_omits_paths_and_commands(self):
        value = config(); value["agent"]["allowed_roots"] = [r"C:\Projects\PersonalSecretName"]
        value["automation"]["chrome"] = {"enabled": True, "executable_path": r"C:\Users\ChromeOwner\AppData\Local\Google\Chrome\Application\chrome.exe"}
        self.request("POST", "/api/check", {"config": value, "probe_endpoint": False})
        status, _, exported = self.request("POST", "/api/export", {"config": value, "kind": "report"})
        self.assertEqual(status, 200)
        raw = exported.decode()
        for secret in ["PersonalSecretName", "ChromeOwner", "--repo", "--out", "my-chat.token"]:
            self.assertNotIn(secret, raw)

    def test_corruption_blocks_get(self):
        self.store.file.write_bytes(b"null")
        self.assertEqual(self.request("GET", "/api/state")[0], 409)

    def test_check_reports_unverified_stages(self):
        status, _, raw = self.request("POST", "/api/check", {"config": config(), "probe_endpoint": False})
        self.assertEqual(status, 200); self.assertFalse(json.loads(raw)["mcp_verified"])
        _, _, exported = self.request("POST", "/api/export", {"config": config(), "kind": "report"})
        self.assertIsNotNone(json.loads(exported)["last_check"])
        changed = config(); changed["instance_name"] = "changed"
        _, _, exported = self.request("POST", "/api/export", {"config": changed, "kind": "report"})
        self.assertIsNone(json.loads(exported)["last_check"])

    def test_export_types(self):
        for kind, name in [("config", "setup-config.json"), ("instructions", "BLAZAR-next-steps.md"), ("report", "BLAZAR-safe-report.json")]:
            status, headers, raw = self.request("POST", "/api/export", {"config": config(), "kind": kind})
            self.assertEqual(status, 200); self.assertIn(name, headers["Content-Disposition"]); self.assertGreater(len(raw), 50)
        self.assertFalse(self.store.file.exists())

    def test_public_binding_forbidden(self):
        with self.assertRaises(ValueError): s.SetupServer(("0.0.0.0", 0), self.store)


if __name__ == "__main__":
    unittest.main()
