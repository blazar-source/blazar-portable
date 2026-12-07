"""Real Linux installation through the wizard; no dependency or installer mocks.

Temporary directories, ordinary current user, actual installer and exact payload
inspection. No services, SSH, external network or connection to AM02.
"""
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest import mock

from installers import install
from setup import server
from setup import linux_install_adapter as adapter
from setup.install_controller import CONFIRMATION, InstallController
from tools.build_bundle import source_files


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(sys.platform.startswith("linux") and os.getuid() != 0, "requires ordinary Linux user")
class LinuxWizardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source_temp = tempfile.TemporaryDirectory(prefix="blazar-wizard-linux-source-")
        cls.source = Path(cls.source_temp.name) / "source"
        cls.source.mkdir()
        rows = []
        for name, data in source_files(ROOT):
            target = cls.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            rows.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
        (cls.source / "SHA256SUMS").write_text("".join(rows))

    @classmethod
    def tearDownClass(cls):
        cls.source_temp.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-wizard-linux-")
        self.base = Path(self.temp.name)
        self.work = self.base / "private-project"
        self.work.mkdir(mode=0o700)
        self.parent = self.base / "destination"
        self.parent.mkdir(mode=0o700)
        self.target = self.parent / "linux-agent"
        self.store = server.ConfigStore(self.base / "state")
        self.config = copy.deepcopy(server.DEFAULT_CONFIG)
        self.config["instance_name"] = "private-fixture-name"
        self.config["agent"]["allowed_roots"] = [r"C:\Projects\windows-only"]
        self.config["linux_agent"] = {"allowed_roots": [str(self.work)], "port": 7107}
        self.config["features"]["am02"] = True
        self.revision = self.store.save(self.config, None)["revision"]
        self.controller = InstallController(self.store, source=self.source)

    def tearDown(self):
        for worker in self.controller.workers.values():
            worker.join(5)
        self.temp.cleanup()

    def preview(self):
        return self.controller.prepare("linux-agent", str(self.target), self.revision)["task"]

    def apply(self, task):
        response = self.controller.apply(task["task_id"], task["preview_hash"], self.revision, CONFIRMATION)
        worker = self.controller.workers.get(task["task_id"])
        if worker:
            worker.join(8)
            self.assertFalse(worker.is_alive())
        return self.controller.status(task["task_id"])["task"]

    def test_platform_capability_and_preflight_bind_exact_linux_payload(self):
        self.assertIn("linux-agent", self.controller.capabilities()["components"])
        self.assertNotIn("agent", self.controller.capabilities()["components"])
        task = self.preview()
        self.assertEqual(task["selected_roots"], [str(self.work)])
        self.assertEqual(task["local_port"], 7107)
        self.assertFalse(task["chrome_requested"])
        self.assertFalse(task["codex_write_requested"])
        native = self.controller.pending[task["task_id"]]["plan"]["linux_plan"]
        self.assertEqual(task["selected_manifest_sha256"], native["selected_manifest_sha256"])
        self.assertEqual(task["runtime_config_sha256"], native["runtime_config_sha256"])
        self.assertEqual(task["launch_sha256"], native["launch_sha256"])
        self.assertFalse(self.target.exists())

    def test_real_install_and_inspection_have_no_venv_or_automatic_launch(self):
        task = self.preview()
        native = adapter.native_installer()
        with mock.patch.object(native, "apply", wraps=native.apply) as applied, mock.patch.object(install, "apply_install") as unrelated:
            result = self.apply(task)
            self.apply(task)
            self.assertEqual(applied.call_count, 1)
            unrelated.assert_not_called()
        self.assertEqual(result["phase"], "created", result)
        self.assertEqual(result["dependency_state"], "stdlib_only")
        self.assertFalse((self.target / ".venv").exists())
        self.assertEqual(json.loads((self.target / "runtime/agent_config.json").read_text()), self.config["linux_agent"])
        self.assertEqual((self.target / "runtime/token.txt").stat().st_mode & 0o777, 0o600)
        self.assertTrue(result["inspection"]["pairing_file_present_private"])
        self.assertFalse(result["inspection"]["dependency_import_verified"])
        self.assertFalse(result["live_verified"])
        self.assertFalse(result["services_changed"])
        restarted = InstallController(self.store, source=self.source)
        self.assertEqual(restarted.inspect(task["task_id"])["task"]["phase"], "recovered")

    def test_linux_snapshot_change_is_rejected_before_claim(self):
        task = self.preview()
        path = self.store.path / task["task_id"] / "linux-config.json"
        changed = copy.deepcopy(self.config["linux_agent"])
        changed["port"] += 1
        path.write_text(json.dumps(changed))
        with self.assertRaises(server.SetupError) as caught:
            self.apply(task)
        self.assertEqual(caught.exception.code, "LINUX_CONFIG_CHANGED")
        self.assertFalse((path.parent / "accepted.json").exists())
        self.assertFalse(self.target.exists())

    def test_parent_identity_change_requires_new_preview(self):
        task = self.preview()
        self.parent.rename(self.base / "original-parent")
        self.parent.mkdir(mode=0o700)
        with self.assertRaises(server.SetupError) as caught:
            self.apply(task)
        self.assertEqual(caught.exception.code, "INSTALL_PLATFORM_CHANGED")
        self.assertFalse((self.store.path / task["task_id"] / "accepted.json").exists())
        self.assertFalse(self.target.exists())

    def test_rehashed_payload_cannot_replace_preview_identity(self):
        task = self.preview()
        self.assertEqual(self.apply(task)["phase"], "created")
        name = "agents/linux/README.md"
        changed = b"changed-but-self-consistent-source\n"
        (self.target / name).write_bytes(changed)
        manifest = self.target / "SHA256SUMS"
        manifest.write_text("".join(f"{hashlib.sha256(changed).hexdigest()}  {name}\n" if line.endswith(f"  {name}\n") else line
                                  for line in manifest.read_text().splitlines(keepends=True)))
        metadata_file = self.target / "installation.json"
        metadata = json.loads(metadata_file.read_text())
        metadata["selected_manifest_sha256"] = hashlib.sha256(manifest.read_bytes()).hexdigest()
        metadata_file.write_text(json.dumps(metadata))
        adapter.native_installer().inspect(self.target)  # Internally consistent only.
        result = self.controller.inspect(task["task_id"])["task"]
        self.assertEqual(result["phase"], "unknown_result")
        self.assertEqual(result["inspection_error"]["code"], "INSTALL_PAYLOAD_MISMATCH")

    def test_runtime_and_launcher_bound_independently_of_metadata(self):
        task = self.preview()
        self.assertEqual(self.apply(task)["phase"], "created")
        metadata_file = self.target / "installation.json"
        original_metadata = metadata_file.read_bytes()
        config_file = self.target / "runtime/agent_config.json"
        original_config = config_file.read_bytes()
        altered = copy.deepcopy(self.config["linux_agent"]); altered["port"] += 1
        config_file.write_text(json.dumps(altered, ensure_ascii=False, sort_keys=True) + "\n")
        metadata = json.loads(original_metadata)
        metadata["runtime_files"]["runtime/agent_config.json"] = hashlib.sha256(config_file.read_bytes()).hexdigest()
        metadata_file.write_text(json.dumps(metadata))
        result = self.controller.inspect(task["task_id"])["task"]
        self.assertEqual(result["inspection_error"]["code"], "INSTALL_RUNTIME_CONFIG_MISMATCH")
        config_file.write_bytes(original_config); metadata_file.write_bytes(original_metadata)
        launch = self.target / "launch.sh"
        launch.write_bytes(launch.read_bytes() + b"# changed\n")
        metadata = json.loads(original_metadata)
        metadata["launch_sha256"] = hashlib.sha256(launch.read_bytes()).hexdigest()
        metadata_file.write_text(json.dumps(metadata))
        result = self.controller.inspect(task["task_id"])["task"]
        self.assertEqual(result["inspection_error"]["code"], "INSTALL_LAUNCHER_MISMATCH")

    def test_unknown_after_restart_cannot_be_reapplied(self):
        task = self.preview()
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("lost launch")):
            self.controller.apply(task["task_id"], task["preview_hash"], self.revision, CONFIRMATION)
        restarted = InstallController(self.store, source=self.source)
        with mock.patch.object(adapter.native_installer(), "apply") as applied:
            result = restarted.apply(task["task_id"], task["preview_hash"], self.revision, CONFIRMATION)
            self.assertEqual(result["task"]["phase"], "unknown_result")
            with self.assertRaises(server.SetupError):
                restarted.prepare("linux-agent", str(self.target), self.revision)
            applied.assert_not_called()
        self.controller.workers.clear()

    def test_http_save_export_apply_and_safe_report(self):
        httpd = server.SetupServer(("127.0.0.1", 0), self.store, install_source=self.source)
        worker = threading.Thread(target=httpd.serve_forever, daemon=True)
        worker.start()
        def post(path, payload):
            connection = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=8)
            connection.request("POST", path, json.dumps(payload).encode(),
                               {"Origin": httpd.origin, "Content-Type": "application/json", "X-Blazar-CSRF": httpd.csrf})
            response = connection.getresponse(); result = (response.status, json.loads(response.read())); connection.close()
            return result
        try:
            status, exported = post("/api/export", {"config": self.config, "kind": "linux-config"})
            self.assertEqual(status, 200)
            self.assertEqual(exported, self.config["linux_agent"])
            status, reply = post("/api/install/preflight", {"component": "linux-agent", "target": str(self.target), "expected_revision": self.revision})
            self.assertEqual(status, 200, reply)
            task = reply["task"]
            self.assertEqual(post("/api/install/apply", {"task_id": task["task_id"], "preview_hash": task["preview_hash"],
                                                        "expected_revision": self.revision, "confirmation": CONFIRMATION})[0], 202)
            httpd.installation.workers[task["task_id"]].join(8)
            status, result = post("/api/install/inspect", {"task_id": task["task_id"]})
            self.assertEqual(status, 200)
            self.assertEqual(result["task"]["phase"], "recovered", result)
            _, report = post("/api/export", {"config": self.config, "kind": "report"})
            self.assertTrue(report["installed_by_wizard"])
            self.assertEqual(report["last_install"]["component"], "linux-agent")
            for private in (str(self.target), str(self.work), "private-fixture-name", "token.txt", "7107"):
                self.assertNotIn(private, json.dumps(report))
        finally:
            httpd.shutdown(); httpd.server_close(); worker.join(2)
            for thread in httpd.installation.workers.values(): thread.join(5)


if __name__ == "__main__":
    unittest.main()
