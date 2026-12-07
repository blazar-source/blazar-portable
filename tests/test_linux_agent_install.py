"""Real fresh Linux installation/launch; no service, SSH, AM02 or escalation."""
from __future__ import annotations

import hashlib
import importlib.util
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
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
if sys.platform.startswith("linux"):
    SPEC = importlib.util.spec_from_file_location("linux_install_fixture", ROOT / "installers/install-linux-agent.py")
    installer = importlib.util.module_from_spec(SPEC)
    SPEC.loader.exec_module(installer)
from bridge.server.agent_channel import AgentChannelClient, ChannelError


@unittest.skipUnless(sys.platform.startswith("linux") and os.getuid() != 0, "ordinary Linux installation fixture")
class InstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-linux-install-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source, self.work = self.root / "source", self.root / "work"
        self.source.mkdir(); self.work.mkdir()
        self.target = self.root / "installed"
        rows = []
        for name in sorted(installer.REQUIRED):
            target = self.source / name
            target.parent.mkdir(exist_ok=True, parents=True)
            data = (ROOT / name).read_bytes()
            target.write_bytes(data)
            rows.append(hashlib.sha256(data).hexdigest() + "  " + name)
        (self.source / "SHA256SUMS").write_text("\n".join(rows) + "\n")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.config = self.root / "linux-config.json"
        self.config.write_text(json.dumps({"allowed_roots": [str(self.work)], "port": self.port}))
        self.plan = installer.preflight(self.config, self.target, source=self.source)

    def launch(self):
        log = tempfile.TemporaryFile()
        self.addCleanup(log.close)
        process = subprocess.Popen([str(self.target / "launch.sh")], stdin=subprocess.DEVNULL,
                                   stdout=log, stderr=log, start_new_session=True)
        def stop():
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait(timeout=3)
        self.addCleanup(stop)
        secret = (self.target / "runtime/token.txt").read_text().strip()
        client = AgentChannelClient(secret)
        url = "http://127.0.0.1:" + str(self.port)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            try:
                health = client.request_json(url + "/health", timeout=0.3)
                return process, client, url, health
            except ChannelError:
                if process.poll() is not None:
                    log.seek(0)
                    self.fail("installed launcher exited: " + log.read().decode())
                time.sleep(0.03)
        self.fail("installed launcher did not answer signed health")

    def test_fresh_install_launch_and_signed_real_operation(self):
        self.assertFalse(self.target.exists(), "preflight must not create target")
        result = installer.apply(self.plan)
        self.assertFalse(result["service_changed"])
        self.assertFalse(result["remote_connection_verified"])
        self.assertEqual((self.target / "runtime").stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.target / "runtime/token.txt").stat().st_mode & 0o777, 0o600)
        for name in installer.REQUIRED:
            self.assertEqual((self.target / name).read_bytes(), (self.source / name).read_bytes())
        process, client, url, health = self.launch()
        self.assertEqual(health["agent"], "blazar-linux-agent")
        raw = json.dumps({"command": "printf installed > installed.txt", "job_id": "installed_once", "cwd": str(self.work), "timeout_s": 3}).encode()
        result = client.request_json(url + "/exec", data=raw, method="POST", timeout=8)
        self.assertTrue(result["result_verified"], result)
        self.assertEqual((self.work / "installed.txt").read_text(), "installed")
        # The detached Git worker imports its helper lazily. Exercise the
        # installed payload, so an omitted module cannot hide behind health.
        repo = self.work / "repository"
        repo.mkdir()
        def git(*args):
            return subprocess.run(["git", *args], cwd=repo, capture_output=True,
                                  text=True, check=True)
        git("init", "-q")
        git("config", "user.name", "Disposable fixture")
        git("config", "user.email", "fixture@example.invalid")
        (repo / "tracked.txt").write_text("before\n")
        git("add", "tracked.txt")
        git("commit", "-qm", "Installed Git fixture")
        (repo / "tracked.txt").write_text("after\n")
        query = "?" + urlencode({"repo": str(repo)})
        status = client.request_json(url + "/git/status" + query, timeout=8)
        self.assertTrue(status["ok"], status)
        self.assertIn("tracked.txt", status["stdout"])
        difference = client.request_json(url + "/git/diff" + query, timeout=8)
        self.assertTrue(difference["result_verified"], difference)
        self.assertIn("+after", difference["stdout"])
        process.send_signal(signal.SIGINT); self.assertEqual(process.wait(timeout=8), 0)
        _, restarted, restart_url, restarted_health = self.launch()
        self.assertNotEqual(health["channel"]["epoch"], restarted_health["channel"]["epoch"])
        recovered = restarted.request_json(restart_url + "/job/installed_once", timeout=3)
        self.assertTrue(recovered["job"]["result_verified"])

    def test_existing_or_intervening_target_is_preserved(self):
        self.target.mkdir()
        marker = self.target / "existing.txt"; marker.write_text("preserved")
        with self.assertRaises(ValueError):
            installer.apply(self.plan)
        self.assertEqual(marker.read_text(), "preserved")

    def test_changed_source_or_config_fails_before_installation(self):
        entry = self.source / "agents/linux/agent.py"
        entry.write_bytes(entry.read_bytes() + b"\n# changed\n")
        with self.assertRaises(installer.InstallError):
            installer.apply(self.plan)
        self.assertFalse(self.target.exists())
        entry.write_bytes((ROOT / "agents/linux/agent.py").read_bytes())
        self.config.write_text(json.dumps({"allowed_roots": [str(self.work)], "port": self.port + 1 if self.port < 65535 else self.port - 1}))
        with self.assertRaises(ValueError):
            installer.apply(self.plan)
        self.assertFalse(self.target.exists())

    def test_links_and_broad_roots_are_not_installable(self):
        alternate = self.root / "alternate"; alternate.mkdir()
        link = self.root / "linked"; link.symlink_to(alternate, target_is_directory=True)
        with self.assertRaises((ValueError, OSError, installer.InstallError)):
            installer.preflight(self.config, link / "new", source=self.source)
        for value in ("/", str(Path.home()), "/etc", str(self.target)):
            self.config.write_text(json.dumps({"allowed_roots": [value], "port": self.port}))
            with self.subTest(root=value), self.assertRaises(ValueError):
                installer.preflight(self.config, self.target, source=self.source)
        self.assertFalse(self.target.exists())

    def test_private_pairing_import_and_no_secret_output(self):
        pairing = self.root / "pairing.txt"
        secret = "disposable-pairing-only-" + "b" * 48
        pairing.write_text(secret); pairing.chmod(0o644)
        with self.assertRaises(ValueError):
            installer.preflight(self.config, self.target, source=self.source, pairing=pairing)
        pairing.chmod(0o600)
        plan = installer.preflight(self.config, self.target, source=self.source, pairing=pairing)
        result = installer.apply(plan)
        self.assertEqual((self.target / "runtime/token.txt").read_text().strip(), secret)
        self.assertNotIn(secret, json.dumps(plan))
        self.assertNotIn(secret, json.dumps(result))

    def test_pairing_hardlink_and_fifo_rejected_without_read(self):
        pairing = self.root / "pairing.txt"
        pairing.write_text("disposable-pairing-only-" + "c" * 48); pairing.chmod(0o600)
        os.link(pairing, self.root / "hardlink.txt")
        with self.assertRaises(ValueError):
            installer.preflight(self.config, self.target, source=self.source, pairing=pairing)
        fifo = self.root / "pipe"; os.mkfifo(fifo, 0o600)
        with self.assertRaises(ValueError):
            installer.preflight(self.config, self.target, source=self.source, pairing=fifo)

    def test_readonly_inspect_binds_actual_config_manifest_and_launcher(self):
        installer.apply(self.plan)
        result = installer.inspect(self.target)
        self.assertEqual(result["selected_manifest_sha256"], self.plan["selected_manifest_sha256"])
        self.assertEqual(result["runtime_config_sha256"], self.plan["runtime_config_sha256"])
        self.assertEqual(result["launch_sha256"], self.plan["launch_sha256"])
        self.assertEqual(result["runtime_config"], self.plan["config"])
        self.assertTrue(result["pairing_file_present_private"])
        self.assertFalse(result["live_verified"])
        self.assertFalse(result["dependency_import_verified"])
        raw = (self.target / "runtime/token.txt").read_text().strip()
        self.assertNotIn(raw, json.dumps(result))
        config = self.target / "runtime/agent_config.json"
        config.write_text(config.read_text() + "\n")
        with self.assertRaisesRegex(ValueError, "config changed"):
            installer.inspect(self.target)

    def test_inspect_rejects_unmanifested_source_and_pairing_links(self):
        installer.apply(self.plan)
        extra = self.target / "agents/__init__.py"
        extra.write_text("raise RuntimeError('unmanifested')\n")
        with self.assertRaisesRegex(ValueError, "unexpected"):
            installer.inspect(self.target)
        extra.unlink()
        token = self.target / "runtime/token.txt"
        os.link(token, self.root / "extra-token.txt")
        with self.assertRaisesRegex(ValueError, "pairing file"):
            installer.inspect(self.target)

    def test_inspect_rejects_unmanifested_root_module_shadowing(self):
        installer.apply(self.plan)
        self.assertTrue(installer.inspect(self.target)["ok"])
        # Both namespace packages and a standard-library module can be shadowed
        # from the root that launch.sh adds to the isolated interpreter's path.
        for filename in ("bridge.py", "agents.py", "selectors.py"):
            extra = self.target / filename
            extra.write_text("raise RuntimeError('unmanifested root module executed')\n")
            extra.chmod(0o600)
            try:
                with self.subTest(module=filename), self.assertRaisesRegex(ValueError, "root contains unexpected"):
                    installer.inspect(self.target)
            finally:
                extra.unlink()
        self.assertTrue(installer.inspect(self.target)["ok"])


if __name__ == "__main__":
    unittest.main()
