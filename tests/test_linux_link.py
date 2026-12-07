"""Explicit launcher opt-in: actual signed health, no production node involved."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import secrets
import tempfile
import threading
import unittest

from bridge.server.agent_channel import AgentChannel, PROTOCOL, send_json
from installers.launch import check_linux_connection
from installers.safe_files import InstallError


@unittest.skipUnless(os.name == "posix", "Linux connection configuration")
class LinuxConnectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        directory = self.root / "bridge/secrets"
        directory.mkdir(parents=True, mode=0o700)
        self.token = directory / "am02.token"
        self.secret = secrets.token_urlsafe(48)
        self.token.write_text(self.secret)
        self.token.chmod(0o600)
        self.auth = AgentChannel(self.secret)
        self.peer = "blazar-linux-agent"
        self.calls = 0
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                fixture.calls += 1
                self._channel_context = fixture.auth.authorize("GET", self.path, self.headers)
                send_json(self, fixture.auth, 200, {"ok": True, "agent": fixture.peer,
                    "channel": {"protocol": PROTOCOL, "epoch": fixture.auth.epoch}})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()
        self.config = {"linux_agent": {"port": self.server.server_port}}

    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.worker.join(3)
        self.temp.cleanup()

    def test_matching_signed_linux_peer(self):
        endpoint = check_linux_connection(self.root, self.config)
        self.assertEqual(endpoint, f"http://127.0.0.1:{self.server.server_port}")
        self.assertEqual(self.calls, 1)

    def test_signed_windows_peer_is_not_accepted_as_linux(self):
        self.peer = "blazar-windows-agent"
        with self.assertRaises(InstallError) as error:
            check_linux_connection(self.root, self.config)
        self.assertEqual(error.exception.code, "LINUX_PEER_UNVERIFIED")
        self.assertEqual(self.calls, 1)

    def test_nonprivate_token_fails_before_network(self):
        self.token.chmod(0o644)
        with self.assertRaises(InstallError):
            check_linux_connection(self.root, self.config)
        self.assertEqual(self.calls, 0)

    def test_hardlinked_token_fails_before_network(self):
        os.link(self.token, self.root / "other.token")
        with self.assertRaises(InstallError):
            check_linux_connection(self.root, self.config)
        self.assertEqual(self.calls, 0)


if __name__ == "__main__":
    unittest.main()
