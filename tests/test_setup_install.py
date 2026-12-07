"""Real loopback/FS install workflow; dependency downloads are explicitly mocked.

The installer, manifest verification, file copying, atomic publication and HTTP
guards are real. A fake venv executable replaces only venv/pip subprocesses;
these tests are not a clean-install or dependency-import acceptance claim.
"""
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from installers import install
from installers.safe_files import json_bytes
from setup import server
from setup.install_controller import CONFIRMATION, InstallController
from tools.build_bundle import source_files


ROOT = Path(__file__).resolve().parents[1]


def dependency_fixture(argv, **kwargs):
    if argv[1:3] == ["-m", "venv"]:
        python = Path(argv[3]) / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        python.parent.mkdir(parents=True)
        python.write_text("dependency-subprocess-fixture; not executable\n")
    return subprocess.CompletedProcess(argv, 0, b"", b"")


@unittest.skipUnless(install.supports_component("server"), "New server installs are Linux-only")
class InstallWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source_temp = tempfile.TemporaryDirectory(prefix="blazar-wizard-source-")
        cls.source = Path(cls.source_temp.name) / "source"
        cls.source.mkdir()
        manifest = []
        for name, data in source_files(ROOT):
            target = cls.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            manifest.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
        (cls.source / "SHA256SUMS").write_text("".join(manifest))

    @classmethod
    def tearDownClass(cls):
        cls.source_temp.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-wizard-install-")
        self.base = Path(self.temp.name)
        self.store = server.ConfigStore(self.base / "state")
        self.config = copy.deepcopy(server.DEFAULT_CONFIG)
        self.config["instance_name"] = "Private fixture name"
        self.revision = self.store.save(self.config, None)["revision"]
        self.controller = InstallController(self.store, source=self.source)
        self.target = self.base / "new-instance"

    def tearDown(self):
        for worker in self.controller.workers.values():
            worker.join(5)
        self.temp.cleanup()

    def preview(self):
        return self.controller.prepare("server", str(self.target), self.revision)["task"]

    def apply(self, task):
        return self.controller.apply(task["task_id"], task["preview_hash"], self.revision, CONFIRMATION)

    def finished(self, task):
        worker = self.controller.workers.get(task["task_id"])
        if worker:
            worker.join(8)
            self.assertFalse(worker.is_alive(), "bounded fixture installer did not finish")
        return self.controller.status(task["task_id"])["task"]

    def test_preflight_is_real_saved_config_bound_and_noninstalling(self):
        task = self.preview()
        self.assertEqual(task["phase"], "ready")
        self.assertEqual(task["config_revision"], self.revision)
        self.assertEqual(task["manifest_sha256"], hashlib.sha256((self.source / "SHA256SUMS").read_bytes()).hexdigest())
        self.assertGreater(task["selected_files"], 20)
        self.assertFalse(self.target.exists())
        self.assertFalse((self.store.path / task["task_id"] / "accepted.json").exists())
        self.assertNotIn("config", task)

    def test_unsaved_or_stale_revision_cannot_prepare(self):
        for revision in (None, "0" * 64):
            with self.assertRaises(server.SetupError) as caught:
                self.controller.prepare("server", str(self.target), revision)
            self.assertEqual(caught.exception.code, "INSTALL_SAVE_REQUIRED")

    def test_real_apply_copies_manifest_and_config_then_duplicate_does_not_repeat(self):
        task = self.preview()
        with mock.patch.object(install.subprocess, "run", side_effect=dependency_fixture) as dependencies:
            self.apply(task)
            result = self.finished(task)
            self.apply(task)
        self.assertEqual(result["phase"], "created")
        self.assertEqual(dependencies.call_count, 2)
        self.assertEqual(json.loads((self.target / "setup-config.json").read_text()), self.config)
        self.assertTrue(result["inspection"]["manifest_verified"])
        self.assertTrue(result["inspection"]["approved_payload_verified"])
        self.assertTrue(result["inspection"]["runtime_settings_verified"])
        self.assertTrue(result["inspection"]["dependency_environment_present"])
        self.assertFalse(result["inspection"]["dependency_import_verified"])
        self.assertFalse(result["live_verified"])
        self.assertFalse(result["services_changed"])
        self.assertEqual(InstallController(self.store, source=self.source).status(task["task_id"])["task"]["phase"], "created")

    def test_confirmation_expiry_and_preview_identity_fail_before_install(self):
        task = self.preview()
        with mock.patch.object(install, "apply_install") as apply:
            for confirmation, preview_hash in ((False, task["preview_hash"]), (CONFIRMATION, "0" * 64)):
                with self.assertRaises(server.SetupError):
                    self.controller.apply(task["task_id"], preview_hash, self.revision, confirmation)
            self.controller.pending[task["task_id"]]["deadline"] = time.monotonic() - 1
            with self.assertRaises(server.SetupError):
                self.apply(task)
            apply.assert_not_called()
        self.assertFalse(self.target.exists())

    def test_changed_saved_config_rejects_confirmed_old_preview(self):
        task = self.preview()
        changed = copy.deepcopy(self.config)
        changed["access"]["role"] = "viewer"
        self.store.save(changed, self.revision)
        with self.assertRaises(server.SetupError) as caught:
            self.apply(task)
        self.assertEqual(caught.exception.code, "INSTALL_CONFIG_CHANGED")
        self.assertFalse(self.target.exists())

    def test_changed_release_blocks_before_claim(self):
        task = self.preview()
        with mock.patch.object(install, "preflight", wraps=install.preflight) as checked:
            original = self.controller.pending[task["task_id"]]["plan"]
            checked.side_effect = lambda *args, **kwargs: {**original, "manifest_sha256": "0" * 64}
            with self.assertRaises(server.SetupError) as caught:
                self.apply(task)
        self.assertEqual(caught.exception.code, "INSTALL_RELEASE_CHANGED")
        self.assertFalse((self.store.path / task["task_id"] / "accepted.json").exists())

    def test_restart_expires_unaccepted_preview_and_never_runs_it(self):
        task = self.preview()
        restarted = InstallController(self.store, source=self.source)
        self.assertEqual(restarted.status(task["task_id"])["task"]["phase"], "preview_expired")
        with mock.patch.object(install, "apply_install") as apply:
            with self.assertRaises(server.SetupError):
                restarted.apply(task["task_id"], task["preview_hash"], self.revision, CONFIRMATION)
            apply.assert_not_called()

    def test_accepted_without_result_is_unknown_and_new_id_cannot_bypass(self):
        task = self.preview()
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("interrupted")):
            self.apply(task)
        restarted = InstallController(self.store, source=self.source)
        self.assertEqual(restarted.status(task["task_id"])["task"]["phase"], "unknown_result")
        with mock.patch.object(install, "apply_install") as apply:
            self.assertEqual(restarted.apply(task["task_id"], task["preview_hash"], self.revision, CONFIRMATION)["task"]["phase"], "unknown_result")
            with self.assertRaises(server.SetupError) as caught:
                restarted.prepare("server", str(self.target), self.revision)
            self.assertEqual(caught.exception.code, "INSTALL_RESULT_UNKNOWN")
            apply.assert_not_called()
        self.controller.workers.clear()  # Deliberately never-started thread.

    def test_prepared_second_request_cannot_replay_unknown_target(self):
        first, second = self.preview(), self.preview()
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("interrupted")) as starts:
            self.assertEqual(self.apply(first)["task"]["phase"], "unknown_result")
            with self.assertRaises(server.SetupError) as caught:
                self.apply(second)
            self.assertEqual(caught.exception.code, "INSTALL_RESULT_UNKNOWN")
            self.assertEqual(self.apply(first)["task"]["phase"], "unknown_result")
            self.assertEqual(starts.call_count, 1)
        self.assertFalse((self.store.path / second["task_id"] / "accepted.json").exists())
        self.assertFalse(self.target.exists())
        self.controller.workers.clear()

    def test_separate_controller_cannot_claim_prepared_unknown_target(self):
        first = self.preview()
        other = InstallController(server.ConfigStore(self.store.path), source=self.source)
        second = other.prepare("server", str(self.target), self.revision)["task"]
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("interrupted")) as starts:
            self.apply(first)
            with self.assertRaises(server.SetupError) as caught:
                other.apply(second["task_id"], second["preview_hash"], self.revision, CONFIRMATION)
            self.assertEqual(caught.exception.code, "INSTALL_RESULT_UNKNOWN")
            self.assertEqual(starts.call_count, 1)
        self.assertFalse((self.store.path / second["task_id"] / "accepted.json").exists())
        self.controller.workers.clear()

    def test_shared_claim_lock_excludes_another_controller_at_publication(self):
        first = self.preview()
        other = InstallController(server.ConfigStore(self.store.path), source=self.source)
        second = other.prepare("server", str(self.target), self.revision)["task"]
        write_record = self.controller._write_record
        conflicts = []

        def publish(directory, name, value):
            if name == "accepted.json":
                with self.assertRaises(install.InstallError) as caught:
                    other.apply(second["task_id"], second["preview_hash"], self.revision, CONFIRMATION)
                conflicts.append(caught.exception.code)
                with self.assertRaises(install.InstallError) as caught:
                    other.prepare("server", str(self.base / "different-target"), self.revision)
                conflicts.append(caught.exception.code)
                changed = copy.deepcopy(self.config)
                changed["instance_name"] = "Concurrent plan must not replace the claim"
                with self.assertRaises(server.SetupError) as caught:
                    other.store.save(changed, self.revision)
                conflicts.append(caught.exception.code)
            return write_record(directory, name, value)

        with mock.patch.object(self.controller, "_write_record", side_effect=publish), mock.patch.object(
                threading.Thread, "start", side_effect=RuntimeError("interrupted")) as starts:
            self.apply(first)
        self.assertEqual(conflicts, ["LOCKED", "LOCKED", "CONFIG_LOCKED"])
        self.assertEqual(starts.call_count, 1)
        self.assertFalse((self.store.path / second["task_id"] / "accepted.json").exists())
        self.assertFalse((self.store.path / "install-requests.lock").exists())
        self.assertEqual(self.store.load(), (self.config, self.revision))
        self.controller.workers.clear()

    def test_corrupt_or_dangling_claim_never_permits_another_start(self):
        first, second = self.preview(), self.preview()
        directory = self.store.path / first["task_id"]
        receipt = directory / "accepted.json"
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("interrupted")) as starts:
            self.apply(first)
            original = receipt.read_bytes()
            for damage in ("invalid-json", "wrong-binding", "dangling-link"):
                with self.subTest(damage=damage):
                    if damage == "invalid-json":
                        receipt.write_text("not-json")
                    elif damage == "wrong-binding":
                        receipt.write_text(json.dumps({"task_id": first["task_id"], "preview_hash": "0" * 64}))
                    else:
                        receipt.unlink()
                        receipt.symlink_to(directory / "absent-receipt-target")
                        self.assertTrue(os.path.lexists(receipt))
                        self.assertFalse(receipt.exists())
                    try:
                        for action in (lambda: self.apply(first), lambda: self.apply(second),
                                       self.preview, lambda: self.controller.status(first["task_id"]),
                                       lambda: self.controller.inspect(first["task_id"])):
                            with self.assertRaises(server.SetupError) as caught:
                                action()
                            self.assertEqual(caught.exception.code, "INSTALL_RECORD_UNREADABLE")
                        self.assertEqual(starts.call_count, 1)
                        self.assertFalse((self.store.path / second["task_id"] / "accepted.json").exists())
                    finally:
                        receipt.unlink()
                        receipt.touch(mode=0o600)
                        receipt.write_bytes(original)
        self.controller.workers.clear()

    def test_malformed_result_cannot_clear_unknown_target_gate(self):
        first, second = self.preview(), self.preview()
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("interrupted")) as starts:
            self.apply(first)
            self.controller._write_record(self.store.path / first["task_id"], "result.json",
                                          {"phase": "not-a-known-outcome", "live_verified": False, "services_changed": False})
            with self.assertRaises(server.SetupError) as caught:
                self.apply(second)
            self.assertEqual(caught.exception.code, "INSTALL_RECORD_UNREADABLE")
            self.assertEqual(starts.call_count, 1)
        self.assertFalse((self.store.path / second["task_id"] / "accepted.json").exists())
        self.controller.workers.clear()

    def test_readonly_inspection_recovers_published_files_without_reexecution(self):
        task = self.preview()
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("interrupted")):
            self.apply(task)
        with mock.patch.object(install.subprocess, "run", side_effect=dependency_fixture):
            install.apply_install(self.controller.pending[task["task_id"]]["plan"])
        restarted = InstallController(self.store, source=self.source)
        with mock.patch.object(install, "apply_install") as apply:
            result = restarted.inspect(task["task_id"])
            self.assertEqual(result["task"]["phase"], "recovered")
            self.assertEqual(restarted.status(task["task_id"])["task"]["phase"], "recovered")
            apply.assert_not_called()
        self.controller.workers.clear()

    def test_dependency_failure_is_visible_no_target_no_secret_and_no_auto_retry(self):
        task = self.preview()
        with mock.patch.object(install.subprocess, "run", side_effect=subprocess.CalledProcessError(1, ["fixture"], stderr=b"private-secret-sentinel")) as dependencies:
            self.apply(task)
            result = self.finished(task)
            self.apply(task)
        self.assertEqual(result["phase"], "failed")
        self.assertEqual(dependencies.call_count, 1)
        self.assertFalse(self.target.exists())
        self.assertNotIn("private-secret-sentinel", json.dumps(result))
        self.assertEqual(result["error"]["cause"], "CalledProcessError")

    def test_existing_target_rejected_and_failed_preflight_does_not_poison_future(self):
        self.target.mkdir()
        with self.assertRaises(server.SetupError) as caught:
            self.preview()
        self.assertEqual(caught.exception.code, "TARGET_EXISTS")
        self.target = self.base / "another-new-instance"
        self.assertEqual(self.preview()["phase"], "ready")

    def test_changed_installed_files_fail_inspection(self):
        task = self.preview()
        with mock.patch.object(install.subprocess, "run", side_effect=dependency_fixture):
            self.apply(task)
            self.finished(task)
        (self.target / "bridge/server/gateway.py").write_text("changed")
        result = self.controller.inspect(task["task_id"])["task"]
        self.assertEqual(result["phase"], "unknown_result")
        self.assertEqual(result["inspection_error"]["code"], "MANIFEST_MISMATCH")
        self.assertEqual(InstallController(self.store, source=self.source).status(task["task_id"])["task"]["phase"], "unknown_result")

    def test_rehashed_modified_payload_is_not_the_approved_payload(self):
        task = self.preview()
        with mock.patch.object(install.subprocess, "run", side_effect=dependency_fixture):
            self.apply(task)
            self.assertEqual(self.finished(task)["phase"], "created")
        filename = "bridge/server/gateway.py"
        changed = b"# different executable payload\n"
        (self.target / filename).write_bytes(changed)
        manifest = self.target / "SHA256SUMS"
        manifest.write_text("".join(
            f"{hashlib.sha256(changed).hexdigest()}  {filename}\n" if line.endswith(f"  {filename}\n") else line
            for line in manifest.read_text().splitlines(keepends=True)))
        # It is internally consistent, but is not what the user confirmed.
        install.verify_manifest(self.target)
        result = self.controller.inspect(task["task_id"])["task"]
        self.assertEqual(result["phase"], "unknown_result")
        self.assertEqual(result["inspection_error"]["code"], "INSTALL_PAYLOAD_MISMATCH")

    def test_unmanifested_import_roots_are_rejected_without_importing(self):
        task = self.preview()
        with mock.patch.object(install.subprocess, "run", side_effect=dependency_fixture):
            self.apply(task)
            self.assertEqual(self.finished(task)["phase"], "created")
        for name in ("agents.py", "bridge.py", "selectors.py", "sitecustomize.py", "injected.pth"):
            with self.subTest(name=name):
                extra = self.target / name
                extra.write_text("raise AssertionError('inspection must not import target code')\n")
                try:
                    result = self.controller.inspect(task["task_id"])["task"]
                    self.assertEqual(result["phase"], "unknown_result")
                    self.assertEqual(result["inspection_error"]["code"], "INSTALL_ROOT_COMPOSITION_CHANGED")
                finally:
                    extra.unlink()
        extra = self.target / "unexpected-package"
        extra.mkdir()
        result = self.controller.inspect(task["task_id"])["task"]
        self.assertEqual(result["inspection_error"]["code"], "INSTALL_ROOT_COMPOSITION_CHANGED")
        extra.rmdir()
        result = self.controller.inspect(task["task_id"])["task"]
        self.assertEqual(result["phase"], "recovered")
        self.assertTrue(result["inspection"]["root_composition_verified"])
        self.assertFalse(result["inspection"]["dependency_import_verified"])
        self.assertFalse(result["inspection"]["live_verified"])

    def test_unapproved_namespace_initializer_is_rejected_without_importing(self):
        task = self.preview()
        with mock.patch.object(install.subprocess, "run", side_effect=dependency_fixture):
            self.apply(task)
            self.assertEqual(self.finished(task)["phase"], "created")
        extra = self.target / "agents/__init__.py"
        self.assertFalse(extra.exists())
        extra.write_text("raise AssertionError('inspection must not import target code')\n")
        result = self.controller.inspect(task["task_id"])["task"]
        self.assertEqual(result["phase"], "unknown_result")
        self.assertEqual(result["inspection_error"]["code"], "INSTALL_NAMESPACE_CHANGED")
        extra.unlink()
        self.assertEqual(self.controller.inspect(task["task_id"])["task"]["phase"], "recovered")

    def test_unapproved_modules_in_payload_import_parents_are_rejected(self):
        task = self.preview()
        with mock.patch.object(install.subprocess, "run", side_effect=dependency_fixture):
            self.apply(task)
            self.assertEqual(self.finished(task)["phase"], "created")
        for relative in ("agents/windows/ctypes.py", "bridge/server/subprocess.py",
                         "bridge/server/socket.pyc", "agents/windows/ctypes.pyd",
                         "bridge/server/socket.cpython-313-x86_64-linux-gnu.so"):
            with self.subTest(relative=relative):
                extra = self.target / relative
                extra.write_bytes(b"inert unapproved executable fixture; never import\n")
                try:
                    result = self.controller.inspect(task["task_id"])["task"]
                    self.assertEqual(result["phase"], "unknown_result")
                    self.assertEqual(result["inspection_error"]["code"], "INSTALL_EXECUTABLE_ADDED")
                finally:
                    extra.unlink()
        package = self.target / "bridge/server/socket"
        package.mkdir()
        (package / "__init__.py").write_text("raise AssertionError('never import')\n")
        result = self.controller.inspect(task["task_id"])["task"]
        self.assertEqual(result["phase"], "unknown_result")
        self.assertEqual(result["inspection_error"]["code"], "INSTALL_NAMESPACE_CHANGED")
        (package / "__init__.py").unlink()
        package.rmdir()
        self.assertEqual(self.controller.inspect(task["task_id"])["task"]["phase"], "recovered")

    def test_generated_root_files_cannot_be_replaced_by_directories(self):
        task = self.preview()
        with mock.patch.object(install.subprocess, "run", side_effect=dependency_fixture):
            self.apply(task)
            self.assertEqual(self.finished(task)["phase"], "created")
        launcher = self.target / "launch.sh"
        launcher.unlink()
        launcher.mkdir()
        result = self.controller.inspect(task["task_id"])["task"]
        self.assertEqual(result["phase"], "unknown_result")
        self.assertEqual(result["inspection_error"]["code"], "INSTALL_ROOT_COMPOSITION_CHANGED")

    def test_modified_generated_launchers_cannot_be_recovered(self):
        task = self.preview()
        with mock.patch.object(install.subprocess, "run", side_effect=dependency_fixture):
            self.apply(task)
            self.assertEqual(self.finished(task)["phase"], "created")
        for relative, expected in install.runtime_launcher_files("server").items():
            with self.subTest(relative=relative):
                launcher = self.target / relative
                self.assertEqual(launcher.read_bytes(), expected)
                launcher.write_bytes(expected + b"\n# unapproved launcher change\n")
                try:
                    result = self.controller.inspect(task["task_id"])["task"]
                    self.assertEqual(result["phase"], "unknown_result")
                    self.assertEqual(result["inspection_error"]["code"], "INSTALL_LAUNCHER_MISMATCH")
                    self.assertEqual(result["inspection_error"]["file"], relative)
                finally:
                    launcher.write_bytes(expected)
                result = self.controller.inspect(task["task_id"])["task"]
                self.assertEqual(result["phase"], "recovered")
                self.assertTrue(result["inspection"]["runtime_launchers_verified"])
                self.assertFalse(result["inspection"]["live_verified"])

    def test_runtime_settings_must_match_even_when_setup_snapshot_is_unchanged(self):
        task = self.preview()
        with mock.patch.object(install.subprocess, "run", side_effect=dependency_fixture):
            self.apply(task)
            self.assertEqual(self.finished(task)["phase"], "created")
        for filename in install.runtime_config_files("server", self.config):
            with self.subTest(filename=filename):
                path = self.target / filename
                original = path.read_bytes()
                path.write_text('{"fixture": "unapproved runtime change"}')
                result = self.controller.inspect(task["task_id"])["task"]
                self.assertEqual(result["phase"], "unknown_result")
                self.assertEqual(result["inspection_error"]["code"], "INSTALL_RUNTIME_CONFIG_MISMATCH")
                self.assertEqual(result["inspection_error"]["file"], filename)
                path.write_bytes(original)
        self.assertEqual(json.loads((self.target / "setup-config.json").read_text()), self.config)

    def test_payload_identity_uses_the_manifest_actually_verified(self):
        task = self.preview()
        with mock.patch.object(install.subprocess, "run", side_effect=dependency_fixture):
            self.apply(task)
            self.assertEqual(self.finished(task)["phase"], "created")
        verify = install.verify_manifest

        def concurrent_payload_change(root):
            filename = "bridge/server/gateway.py"
            changed = b"# concurrent payload replacement\n"
            (root / filename).write_bytes(changed)
            manifest = root / "SHA256SUMS"
            manifest.write_text("".join(
                f"{hashlib.sha256(changed).hexdigest()}  {filename}\n" if line.endswith(f"  {filename}\n") else line
                for line in manifest.read_text().splitlines(keepends=True)))
            return verify(root)

        with mock.patch.object(install, "verify_manifest", side_effect=concurrent_payload_change):
            result = self.controller.inspect(task["task_id"])["task"]
        self.assertEqual(result["phase"], "unknown_result")
        self.assertEqual(result["inspection_error"]["code"], "INSTALL_PAYLOAD_MISMATCH")

    def test_separate_pairing_and_client_registry_are_not_reset_by_inspection(self):
        task = self.preview()
        with mock.patch.object(install.subprocess, "run", side_effect=dependency_fixture):
            self.apply(task)
            self.assertEqual(self.finished(task)["phase"], "created")
        clients = self.target / "bridge/secrets/clients.json"
        changed = '{"version": 1, "clients": [{"id": "fixture-client"}]}'
        clients.write_text(changed)
        result = self.controller.inspect(task["task_id"])["task"]
        self.assertEqual(result["phase"], "recovered")
        self.assertTrue(result["inspection"]["runtime_settings_verified"])
        self.assertEqual(clients.read_text(), changed)

    def test_safe_report_has_no_target_name_or_config(self):
        task = self.preview()
        safe = json.dumps(self.controller.safe_report())
        for private in (str(self.target), "Private fixture name", self.revision, "selected_roots"):
            self.assertNotIn(private, safe)

    def test_real_http_install_boundary_guards_and_receipts(self):
        httpd = server.SetupServer(("127.0.0.1", 0), self.store, install_source=self.source)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        def post(path, value, *, csrf=True):
            connection = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=8)
            headers = {"Origin": httpd.origin, "Content-Type": "application/json"}
            if csrf:
                headers["X-Blazar-CSRF"] = httpd.csrf
            connection.request("POST", path, json.dumps(value).encode(), headers)
            response = connection.getresponse()
            result = (response.status, json.loads(response.read()))
            connection.close()
            return result
        try:
            payload = {"component": "server", "target": str(self.target), "expected_revision": self.revision}
            self.assertEqual(post("/api/install/preflight", payload, csrf=False)[0], 403)
            self.assertEqual(post("/api/install/preflight", {**payload, "source": "/tmp/arbitrary"})[0], 400)
            status, value = post("/api/install/preflight", payload)
            self.assertEqual(status, 200)
            task = value["task"]
            accepted = {"task_id": task["task_id"], "preview_hash": task["preview_hash"], "expected_revision": self.revision, "confirmation": CONFIRMATION}
            self.assertEqual(post("/api/install/apply", {**accepted, "skip_dependencies": True})[0], 400)
            with mock.patch.object(install.subprocess, "run", side_effect=dependency_fixture):
                self.assertEqual(post("/api/install/apply", accepted)[0], 202)
                httpd.installation.workers[task["task_id"]].join(8)
                status, value = post("/api/install/status", {"task_id": task["task_id"]})
            self.assertEqual(status, 200)
            self.assertEqual(value["task"]["phase"], "created")
            _, report = post("/api/export", {"config": self.config, "kind": "report"})
            self.assertTrue(report["installed_by_wizard"])
            self.assertNotIn(str(self.target), json.dumps(report))
            self.assertTrue(report["last_install"]["matches_current_config"])
            directory = self.store.path / task["task_id"]
            receipts = {name: (directory / name).read_bytes()
                        for name in ("request.json", "accepted.json", "result.json")}
            changed = copy.deepcopy(self.config)
            changed["instance_name"] = "A different uninstalled plan"
            _, exported = post("/api/export", {"config": changed, "kind": "report"})
            self.assertFalse(exported["installed_by_wizard"])
            self.assertFalse(exported["last_install"]["matches_current_config"])
            _, saved = post("/api/save", {"config": changed, "expected_revision": self.revision})
            self.assertNotEqual(saved["revision"], self.revision)
            connection = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=8)
            connection.request("GET", "/api/state")
            response = connection.getresponse()
            state = json.loads(response.read())
            connection.close()
            self.assertEqual(response.status, 200)
            self.assertFalse(state["installed"])
            self.assertEqual(state["installation"]["task"]["phase"], "created")
            self.assertEqual(state["installation"]["task"]["config_revision"], self.revision)
            _, exported = post("/api/export", {"config": changed, "kind": "report"})
            self.assertFalse(exported["installed_by_wizard"])
            self.assertEqual(exported["last_install"]["phase"], "created")
            for name, content in receipts.items():
                self.assertEqual((directory / name).read_bytes(), content)
        finally:
            httpd.shutdown(); httpd.server_close(); thread.join(3)
            for worker in httpd.installation.workers.values():
                worker.join(5)


if __name__ == "__main__":
    unittest.main()
