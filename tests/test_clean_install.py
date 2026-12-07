"""Opt-in real clean installation: no mocked installer, venv, HTTP or Agent.

Everything is created in a disposable directory. No system service or external
machine is changed. The Linux Agent intentionally has only stdlib dependencies.
Run separately from fast regression tests: python -m unittest discover -s tests
-p test_clean_install.py -v.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from installers import install, launch, pairing, manage_access
from setup.server import DEFAULT_CONFIG
from tools.build_bundle import source_files
from clients.check_connection import Client, check_connection


@unittest.skipUnless(sys.platform.startswith("linux"), "requires a real Linux installation")
class CleanInstallTests(unittest.TestCase):
    def test_real_server_venv_http_roles_revocation_and_restart(self):
        """Install pinned third-party dependencies into a genuinely fresh venv."""
        with tempfile.TemporaryDirectory(prefix="blazar-clean-bridge-") as temporary:
            base = Path(temporary)
            source, target = base / "source", base / "instance"
            source.mkdir()
            manifest = []
            for relative, data in source_files():
                path = source / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
                manifest.append(hashlib.sha256(data).hexdigest() + "  " + relative + "\n")
            (source / "SHA256SUMS").write_text("".join(manifest))
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0)); port = reservation.getsockname()[1]
            config = copy.deepcopy(DEFAULT_CONFIG)
            config["deployment"]["port"] = port
            config_file = base / "selected.json"
            config_file.write_text(json.dumps(config))
            plan = install.preflight("server", config_file, target, source=source)
            installed = install.apply_install(plan)
            self.assertEqual(installed["dependency_state"], "dependencies_installed_not_live_verified")
            self.assertFalse((target / "agents/windows/agent.py").exists())
            clients = {}
            for role in ("viewer", "operator"):
                output = base / (role + ".txt")
                issued = manage_access.issue(target, "clean-" + role, output, role)
                self.assertTrue(issued["ok"])
                token = pairing.token_bytes(output).decode("ascii")
                clients[role] = Client(f"http://127.0.0.1:{port}/mcp", token, loopback=True)
            checked = launch.launch(target, check=True)
            self.assertTrue(checked["dependency_import_probe"])
            self.assertFalse(checked["live_verified"])
            process = None
            try:
                for attempt in range(2):
                    process = subprocess.Popen([sys.executable, str(target / "installers/launch.py"), "--root", str(target)],
                                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    deadline = time.monotonic() + 20
                    while time.monotonic() < deadline:
                        if process.poll() is not None:
                            self.fail("installed Bridge exited before readiness")
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=.2):
                                break
                        except OSError:
                            time.sleep(.05)
                    smoke = check_connection(clients["viewer"])
                    self.assertTrue(smoke["ok"])
                    self.assertEqual(smoke["tool_count"], 100)
                    self.assertEqual(smoke["bridge_version"], "0.5.10+bundle.3")
                    denied = clients["viewer"].request({"jsonrpc": "2.0", "id": 201, "method": "tools/call", "params": {
                        "name": "terminal_exec", "arguments": {"command": "Write-Output VIEWER_MUST_NOT_EXECUTE"}}})
                    self.assertTrue(Client.payload(denied, 201)["isError"])
                    if attempt == 0:
                        self.assertTrue(check_connection(clients["operator"])["ok"])
                        self.assertTrue(manage_access.revoke(target, "clean-operator")["ok"])
                    revoked = clients["operator"].request({"jsonrpc": "2.0", "id": 202, "method": "tools/list", "params": {}})
                    self.assertEqual(revoked.status, 401)
                    process.terminate()
                    output, errors = process.communicate(timeout=10)
                    for client in clients.values():
                        self.assertNotIn(client.token.encode(), output + errors)
                    # Pinned Uvicorn restores and re-raises SIGTERM after its
                    # graceful shutdown; POSIX Popen therefore reports -15.
                    self.assertIn(process.returncode, (0, -signal.SIGTERM))
                    with self.assertRaises(OSError):
                        with socket.create_connection(("127.0.0.1", port), timeout=.2):
                            pass
                    process = None
            finally:
                if process is not None:
                    process.kill(); process.communicate(timeout=10)



if __name__ == "__main__":
    unittest.main(verbosity=2)
