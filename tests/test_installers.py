"""Installation/access regression tests. Every write stays in TemporaryDirectory."""
from contextlib import redirect_stdout
import copy
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import venv

from installers import install, pairing, manage_access, safe_files, launch
from setup.server import DEFAULT_CONFIG


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.source = self.base / "bundle"; self.source.mkdir()
        self.target = self.base / "installed"
        self.workspace = self.base / "workspace"; self.workspace.mkdir()
        self.config = copy.deepcopy(DEFAULT_CONFIG)
        self.config["agent"]["allowed_roots"] = [str(self.workspace)]
        self.config_file = self.base / "input.json"
        self.config_file.write_text(json.dumps(self.config), "utf-8")
        for name in sorted(install.COMMON_REQUIRED | install.SERVER_REQUIRED | install.AGENT_REQUIRED):
            path = self.source / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_text("# fixture only\n", "utf-8")
        for name in ["requirements-server.txt", "requirements-windows.txt"]:
            (self.source / name).write_text("# offline fixture; no dependency install in test\n", "utf-8")
        (self.source / "README.md").write_text("Fixture\n", "utf-8")
        self.manifest()

    def tearDown(self): self.temporary.cleanup()

    def manifest(self):
        entries = []
        for path in sorted(self.source.rglob("*")):
            if path.is_file() and path.name != "SHA256SUMS":
                entries.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(self.source).as_posix()}\n")
        (self.source / "SHA256SUMS").write_text("".join(entries), "utf-8")

    def preflight(self, component="server", target=None):
        with mock.patch.object(install, "supports_component", return_value=True):
            return install.preflight(component, self.config_file, target or self.target, source=self.source)

    def create(self, component="server"):
        return install.apply_install(self.preflight(component), skip_dependencies=True)


class ManifestTests(Fixture):
    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO boundary")
    def test_fifo_payload_is_rejected_without_waiting_for_a_writer(self):
        path = self.source / "bridge/server/server.py"
        path.unlink()
        os.mkfifo(path)
        command = [sys.executable, "-c",
                   "from installers.safe_files import read_regular, InstallError\n"
                   "import sys\n"
                   "try: read_regular(sys.argv[1])\n"
                   "except InstallError as error:\n"
                   " print(error.code)\n"
                   "else: raise SystemExit(2)\n", str(path)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("REGULAR_FILE_REQUIRED", result.stdout)

    def test_manifest_verified(self):
        entries, digest = install.verify_manifest(self.source)
        self.assertEqual(len(entries), len(install.COMMON_REQUIRED | install.SERVER_REQUIRED | install.AGENT_REQUIRED) + 3)
        self.assertEqual(len(digest), 64)

    def test_default_preflight_is_read_only(self):
        before = {str(p): p.read_bytes() for p in self.base.rglob("*") if p.is_file()}
        result = self.preflight()
        after = {str(p): p.read_bytes() for p in self.base.rglob("*") if p.is_file()}
        self.assertEqual(before, after); self.assertFalse(self.target.exists())
        self.assertFalse(result["production_modified"]); self.assertEqual(result["phase"], "preflight")

    def test_tampered_file_fails(self):
        (self.source / "bridge/server/server.py").write_text("modified", "utf-8")
        with self.assertRaises(safe_files.InstallError) as error: self.preflight()
        self.assertEqual(error.exception.code, "MANIFEST_MISMATCH")

    def test_missing_file_fails(self):
        (self.source / "bridge/server/server.py").unlink()
        with self.assertRaises(safe_files.InstallError): self.preflight()

    def test_missing_manifest_fails(self):
        (self.source / "SHA256SUMS").unlink()
        with self.assertRaises(OSError): self.preflight()

    def test_bad_and_escaping_manifest_lines(self):
        for line in ["invalid", "0" * 64 + "  ../outside.py", "0" * 64 + "  /outside.py", "0" * 64 + "  C:\\outside.py", "0" * 64 + "  setup//server.py"]:
            (self.source / "SHA256SUMS").write_text(line + "\n", "utf-8")
            with self.subTest(line=line), self.assertRaises(safe_files.InstallError): self.preflight()

    def test_duplicates_casefold_rejected(self):
        original = (self.source / "SHA256SUMS").read_text("utf-8")
        (self.source / "SHA256SUMS").write_text(original + original.splitlines()[0] + "\n", "utf-8")
        with self.assertRaises(safe_files.InstallError) as error: self.preflight()
        self.assertEqual(error.exception.code, "DUPLICATE_MANIFEST_PATH")

    def test_secret_payload_rejected(self):
        path = self.source / "bridge/secrets/agent.token"; path.parent.mkdir(); path.write_text("fixture", "utf-8")
        self.manifest()
        with self.assertRaises(safe_files.InstallError) as error: self.preflight()
        self.assertEqual(error.exception.code, "PRIVATE_PAYLOAD")

    def test_unmanifested_files_not_copied(self):
        (self.source / "private.txt").write_text("not in release", "utf-8")
        self.create()
        self.assertFalse((self.target / "private.txt").exists())

    def test_license_decision_is_copied_when_manifested(self):
        (self.source / "LICENSE-DECISION.md").write_text("Fixture license decision\n", "utf-8")
        self.manifest(); self.create()
        self.assertEqual((self.target / "LICENSE-DECISION.md").read_text("utf-8"), "Fixture license decision\n")

    def test_required_source_missing_from_manifest(self):
        lines = (self.source / "SHA256SUMS").read_text("utf-8").splitlines()
        (self.source / "SHA256SUMS").write_text("\n".join(x for x in lines if not x.endswith("bridge/server/gateway.py")) + "\n", "utf-8")
        with self.assertRaises(safe_files.InstallError) as error: self.preflight()
        self.assertEqual(error.exception.code, "PAYLOAD_INCOMPLETE")

    def test_runtime_dependency_cannot_be_omitted(self):
        for filename in ["bridge/server/artifact_store.py", "installers/safe_files.py"]:
            self.manifest()
            lines = (self.source / "SHA256SUMS").read_text("utf-8").splitlines()
            (self.source / "SHA256SUMS").write_text("\n".join(x for x in lines if not x.endswith(filename)) + "\n", "utf-8")
            with self.subTest(filename=filename), self.assertRaises(safe_files.InstallError) as error: self.preflight()
            self.assertEqual(error.exception.code, "PAYLOAD_INCOMPLETE")

    def test_server_channel_helper_cannot_be_omitted(self):
        filename = "bridge/server/agent_channel.py"
        lines = (self.source / "SHA256SUMS").read_text("utf-8").splitlines()
        (self.source / "SHA256SUMS").write_text("\n".join(x for x in lines if not x.endswith(filename)) + "\n", "utf-8")
        with self.assertRaises(safe_files.InstallError) as error: self.preflight("server")
        self.assertEqual(error.exception.code, "PAYLOAD_INCOMPLETE")
        self.assertIn(filename, error.exception.details["missing"])
        self.assertFalse(self.target.exists())

    def test_agent_channel_helper_cannot_be_omitted(self):
        filename = "agents/windows/agent_channel.py"
        lines = (self.source / "SHA256SUMS").read_text("utf-8").splitlines()
        (self.source / "SHA256SUMS").write_text("\n".join(x for x in lines if not x.endswith(filename)) + "\n", "utf-8")
        with self.assertRaises(safe_files.InstallError) as error: self.preflight("agent")
        self.assertEqual(error.exception.code, "PAYLOAD_INCOMPLETE")
        self.assertIn(filename, error.exception.details["missing"])
        self.assertFalse(self.target.exists())

    def test_windows_job_keeper_cannot_be_omitted(self):
        filename = "agents/windows/windows_job_keeper.py"
        lines = (self.source / "SHA256SUMS").read_text("utf-8").splitlines()
        (self.source / "SHA256SUMS").write_text("\n".join(x for x in lines if not x.endswith(filename)) + "\n", "utf-8")
        with self.assertRaises(safe_files.InstallError) as error:
            self.preflight("agent")
        self.assertEqual(error.exception.code, "PAYLOAD_INCOMPLETE")
        self.assertIn(filename, error.exception.details["missing"])
        self.assertFalse(self.target.exists())

    def test_windows_job_keeper_is_copied_and_manifested(self):
        filename = "agents/windows/windows_job_keeper.py"
        expected = b"# synthetic keeper fixture; never execute during install\n"
        (self.source / filename).write_bytes(expected)
        self.manifest()
        self.create("agent")
        entries, _ = install.verify_manifest(self.target)
        self.assertEqual((self.target / filename).read_bytes(), expected)
        self.assertEqual(dict(entries)[filename], hashlib.sha256(expected).hexdigest())

    def test_channel_helpers_with_different_valid_hashes_rejected(self):
        (self.source / "agents/windows/agent_channel.py").write_text("# a different protocol revision\n", "utf-8")
        self.manifest()  # Both individual hashes are valid, but this is a mixed pair.
        for component in ("server", "agent"):
            with self.subTest(component=component), self.assertRaises(safe_files.InstallError) as error:
                self.preflight(component)
            self.assertEqual(error.exception.code, "AGENT_CHANNEL_MISMATCH")
        self.assertFalse(self.target.exists())

    def test_component_only_channel_manifest_remains_valid(self):
        for component, filename, other in (
                ("server", "bridge/server/agent_channel.py", "agents/windows/agent_channel.py"),
                ("agent", "agents/windows/agent_channel.py", "bridge/server/agent_channel.py")):
            with self.subTest(component=component):
                target = self.base / f"installed-{component}"
                plan = self.preflight(component, target=target)
                install.apply_install(plan, skip_dependencies=True)
                entries, _ = install.verify_manifest(target)
                names = {name for name, _ in entries}
                self.assertIn(filename, names)
                self.assertEqual((target / filename).read_bytes(), (self.source / filename).read_bytes())
                self.assertNotIn(other, names)
                self.assertFalse((target / other).exists())
                self.assertIn(filename, {name for name, _ in install.selected_files(entries, component)})

    def test_invalid_python_source_rejected_without_import(self):
        (self.source / "bridge/server/server.py").write_text("def invalid(\n", "utf-8"); self.manifest()
        with self.assertRaises(safe_files.InstallError) as error: self.preflight()
        self.assertEqual(error.exception.code, "SOURCE_SYNTAX_ERROR")

    def test_source_symlink_rejected(self):
        path = self.source / "README.md"; data = path.read_bytes(); path.unlink()
        other = self.base / "outside.md"; other.write_bytes(data)
        try: path.symlink_to(other)
        except (OSError, NotImplementedError): self.skipTest("symlink unavailable")
        with self.assertRaises(safe_files.InstallError): self.preflight()

    def test_dependency_url_rejected(self):
        (self.source / "requirements-server.txt").write_text("https://untrusted.example/pkg.whl", "utf-8"); self.manifest()
        with self.assertRaises(safe_files.InstallError) as error: self.preflight()
        self.assertEqual(error.exception.code, "UNEXPECTED_DEPENDENCY_SOURCE")


class InstallTests(Fixture):
    def drive_config(self):
        self.config["agent"].update(scope="drives", allowed_roots=["C:\\", "D:\\", "E:\\"])
        self.config_file.write_text(json.dumps(self.config), "utf-8")

    def test_drive_scope_server_plan_does_not_probe_windows_on_linux(self):
        from agents.windows import agent_settings
        self.drive_config()
        with mock.patch.object(agent_settings, "verify_drive_root") as verifier:
            result = self.create("server")
            verifier.assert_not_called()
        self.assertFalse(result["live_verified"])
        self.assertEqual(json.loads((self.target / "setup-config.json").read_text())["agent"], self.config["agent"])

    def test_drives_preflight_apply_and_runtime_config_are_connected(self):
        from agents.windows import agent_settings
        self.drive_config()
        roots = self.config["agent"]["allowed_roots"]
        with mock.patch.object(agent_settings, "verify_drive_root", side_effect=lambda root: root) as verifier:
            plan = self.preflight("agent")
            self.assertEqual(plan["agent_scope"], "drives")
            self.assertEqual(plan["selected_roots"], roots)
            result = install.apply_install(plan, skip_dependencies=True)
            self.assertEqual(verifier.call_args_list, [mock.call(root) for root in roots] * 2)
            runtime = self.target / "agents/windows"
            loaded = agent_settings.load_settings(runtime)
        self.assertEqual(loaded, {"scope": "drives", "allowed_roots": roots, "port": 7000})
        self.assertFalse(result["live_verified"])
        self.assertEqual(json.loads((runtime / "codex_policy.json").read_text())["allowed_projects"], roots)

    def test_unverified_virtual_or_unavailable_drive_stops_install(self):
        from agents.windows import agent_settings
        self.drive_config()
        with mock.patch.object(agent_settings, "verify_drive_root", side_effect=ValueError("virtual or missing metadata")):
            with self.assertRaises(safe_files.InstallError) as error: self.preflight("agent")
        self.assertEqual(error.exception.code, "DRIVE_SCOPE_UNVERIFIED")
        self.assertFalse(self.target.exists())

    def test_drive_type_rechecked_before_apply(self):
        from agents.windows import agent_settings
        self.drive_config()
        with mock.patch.object(agent_settings, "verify_drive_root", side_effect=lambda root: root):
            plan = self.preflight("agent")
        with mock.patch.object(agent_settings, "verify_drive_root", side_effect=ValueError("now virtual")):
            with self.assertRaises(safe_files.InstallError) as error: install.apply_install(plan, skip_dependencies=True)
        self.assertEqual(error.exception.code, "DRIVE_SCOPE_UNVERIFIED")
        self.assertFalse(self.target.exists())
        self.assertFalse(any(self.base.glob(".installed.staging-*")))

    def test_drive_scope_never_allows_runtime_install_at_root(self):
        self.drive_config()
        with self.assertRaises(safe_files.InstallError) as error: self.preflight("agent", target=Path("/"))
        self.assertEqual(error.exception.code, "INVALID_TARGET")

    def test_legacy_scope_is_materialized_as_folders(self):
        self.config["agent"].pop("scope")
        self.config_file.write_text(json.dumps(self.config), "utf-8")
        result = self.create("agent")
        self.assertTrue(result["ok"])
        self.assertEqual(json.loads((self.target / "agents/windows/agent_config.json").read_text())["scope"], "folders")

    def test_existing_target_never_modified(self):
        self.target.mkdir(); marker = self.target / "keep"; marker.write_text("user", "utf-8")
        with self.assertRaises(safe_files.InstallError) as error: self.preflight()
        self.assertEqual(error.exception.code, "TARGET_EXISTS"); self.assertEqual(marker.read_text(), "user")

    def test_bad_targets(self):
        for target in [Path("relative"), Path("/"), self.source / "inside", self.base / "missing-parent" / "install"]:
            with self.subTest(target=target), self.assertRaises(safe_files.InstallError): self.preflight(target=target)

    def test_target_junction_or_link(self):
        real = self.base / "real"; real.mkdir()
        link = self.base / "link"
        try: link.symlink_to(real, target_is_directory=True)
        except (OSError, NotImplementedError): self.skipTest("symlink unavailable")
        with self.assertRaises(safe_files.InstallError): self.preflight(target=link / "new")

    def test_copy_only_server_is_closed_and_unverified(self):
        with mock.patch.object(install.subprocess, "run") as run:
            result = self.create()
            run.assert_not_called()
        self.assertEqual(result["dependency_state"], "dependency_unverified")
        self.assertFalse(result["live_verified"])
        self.assertFalse((self.target / ".venv").exists())
        self.assertEqual(json.loads((self.target / "bridge/secrets/clients.json").read_text()), {"version": 1, "clients": []})
        self.assertFalse((self.target / "bridge/secrets/agent.token").exists())
        self.assertTrue((self.target / "launch.sh").is_file())
        self.assertTrue((self.target / "launch.ps1").is_file())
        self.assertTrue((self.target / "agents/linux/agent.py").is_file())
        self.assertTrue((self.target / "agents/windows/workspace_paths.py").is_file())
        self.assertFalse((self.target / "agents/windows/agent.py").exists())
        self.assertFalse((self.target / "agents/linux/runtime").exists())
        with self.assertRaises(safe_files.InstallError): install.apply_install(self.preflight(), skip_dependencies=True)

    def test_copy_only_agent_is_explicit_narrow_and_chrome_disabled(self):
        result = self.create("agent")
        base = self.target / "agents/windows"
        self.assertEqual(json.loads((base / "agent_config.json").read_text()), {"allowed_roots": [str(self.workspace)], "scope": "folders", "port": 7000})
        self.assertEqual(json.loads((base / "gui_apps.json").read_text()), {"version": 1, "chrome": {"enabled": False, "executable_paths": []}})
        self.assertEqual(json.loads((base / "codex_policy.json").read_text())["allowed_projects"], [str(self.workspace)])
        self.assertFalse((base / "token.txt").exists()); self.assertFalse(result["live_verified"])
        self.assertFalse((self.target / "bridge").exists())

    def test_legacy_config_defaults_to_viewer_and_read_only(self):
        self.config.pop("access"); self.config.pop("automation")
        self.config_file.write_text(json.dumps(self.config), "utf-8")
        plan = self.preflight("agent")
        self.assertEqual(plan["selected_role"], "viewer")
        self.assertFalse(plan["codex_write_requested"])
        self.assertFalse(plan["chrome_requested"])
        result = install.apply_install(plan, skip_dependencies=True)
        self.assertTrue(any("prepare без --write" in step for step in result["next"]))
        self.assertTrue(any("--role viewer" in step for step in result["next"]))

    def test_operator_and_codex_unelevated_are_explicit(self):
        plan = self.preflight("agent")
        self.assertEqual(plan["selected_role"], "operator")
        result = install.apply_install(plan, skip_dependencies=True)
        self.assertTrue(any("--role operator" in step for step in result["next"]))
        self.assertTrue(any("prepare --write" in step and "run --windows-sandbox unelevated" in step for step in result["next"]))

    def test_elevated_codex_not_auto_launched(self):
        self.config["automation"]["codex"]["windows_sandbox"] = "elevated"
        self.config_file.write_text(json.dumps(self.config), "utf-8")
        result = install.apply_install(self.preflight("agent"), skip_dependencies=True)
        self.assertTrue(any("отдельная настройка владельцем" in step and "команда не генерируется" in step for step in result["next"]))
        self.assertFalse(any("run --windows-sandbox elevated" in step for step in result["next"]))

    def test_chrome_disabled_never_inspects_browser(self):
        with mock.patch.object(install, "verify_google_chrome") as verifier:
            self.create("agent")
            verifier.assert_not_called()

    def test_chrome_requires_real_signature_before_preflight(self):
        self.config["automation"]["chrome"] = {"enabled": True, "executable_path": r"C:\Program Files\Google\Chrome\Application\chrome.exe"}
        self.config_file.write_text(json.dumps(self.config), "utf-8")
        with mock.patch.object(install, "verify_google_chrome", side_effect=safe_files.InstallError("CHROME_SIGNATURE_UNVERIFIED", "fixture")) as verifier:
            with self.assertRaises(safe_files.InstallError) as error: self.preflight("agent")
        self.assertEqual(error.exception.code, "CHROME_SIGNATURE_UNVERIFIED")
        verifier.assert_called_once()
        self.assertFalse(self.target.exists())

    def test_signed_chrome_exact_path_materialized_not_wildcard(self):
        selected = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        self.config["automation"]["chrome"] = {"enabled": True, "executable_path": selected}
        self.config_file.write_text(json.dumps(self.config), "utf-8")
        with mock.patch.object(install, "verify_google_chrome", return_value=selected) as verifier:
            result = self.create("agent")
        self.assertEqual(verifier.call_count, 2, "Signature must be checked at preflight and apply")
        self.assertTrue(result["ok"])
        policy = json.loads((self.target / "agents/windows/gui_apps.json").read_text("utf-8"))
        self.assertEqual(policy, {"version": 1, "chrome": {"enabled": True, "executable_paths": [selected]}})

    def test_chrome_signature_rechecked_on_apply(self):
        selected = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        self.config["automation"]["chrome"] = {"enabled": True, "executable_path": selected}
        self.config_file.write_text(json.dumps(self.config), "utf-8")
        with mock.patch.object(install, "verify_google_chrome", return_value=selected):
            plan = self.preflight("agent")
        with mock.patch.object(install, "verify_google_chrome", side_effect=safe_files.InstallError("CHROME_SIGNATURE_UNVERIFIED", "fixture")):
            with self.assertRaises(safe_files.InstallError) as error: install.apply_install(plan, skip_dependencies=True)
        self.assertEqual(error.exception.code, "CHROME_SIGNATURE_UNVERIFIED")
        self.assertFalse(self.target.exists())

    def test_mutated_config_refused_after_preflight(self):
        plan = self.preflight("agent")
        self.config["access"]["role"] = "viewer"
        self.config_file.write_text(json.dumps(self.config), "utf-8")
        with self.assertRaises(safe_files.InstallError) as error: install.apply_install(plan, skip_dependencies=True)
        self.assertEqual(error.exception.code, "CONFIG_CHANGED")
        self.assertFalse(self.target.exists())

    def test_agent_requires_workspace(self):
        self.config["agent"]["allowed_roots"] = []
        self.config_file.write_text(json.dumps(self.config), "utf-8")
        with self.assertRaises(safe_files.InstallError) as error: self.preflight("agent")
        self.assertEqual(error.exception.code, "ROOTS_REQUIRED")

    def test_linux_agent_request_is_reported_but_never_enabled_by_preflight(self):
        self.config["features"]["am02"] = True
        self.config_file.write_text(json.dumps(self.config), "utf-8")
        for component in ("server", "agent"):
            with self.subTest(component=component):
                plan = self.preflight(component)
                self.assertTrue(plan["linux_agent_requested"])
                self.assertFalse(plan["linux_agent_enabled"])
                self.assertIn("--enable-linux-agent", plan["linux_agent_next"])
        self.assertFalse(self.target.exists())

    def test_workspace_cannot_include_runtime(self):
        self.config["agent"]["allowed_roots"] = [str(self.base)]
        self.config_file.write_text(json.dumps(self.config), "utf-8")
        with self.assertRaises(safe_files.InstallError) as error: self.preflight("agent")
        self.assertEqual(error.exception.code, "RUNTIME_IN_WORKSPACE")

    def test_missing_workspace_rejected(self):
        self.workspace.rmdir()
        with self.assertRaises(safe_files.InstallError) as error: self.preflight("agent")
        self.assertEqual(error.exception.code, "WORKSPACE_MISSING")

    def test_platform_mismatch(self):
        with mock.patch.object(install, "supports_component", return_value=False):
            with self.assertRaises(safe_files.InstallError) as error: install.preflight("agent", self.config_file, self.target, source=self.source)
            self.assertEqual(error.exception.code, "WRONG_OS")

    def test_changed_release_after_preflight(self):
        plan = self.preflight()
        (self.source / "README.md").write_text("new release", "utf-8"); self.manifest()
        with self.assertRaises(safe_files.InstallError) as error: install.apply_install(plan, skip_dependencies=True)
        self.assertEqual(error.exception.code, "RELEASE_CHANGED"); self.assertFalse(self.target.exists())

    def test_dependency_failure_does_not_publish_or_restart(self):
        with mock.patch.object(install.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "fixture")):
            with self.assertRaises(safe_files.InstallError) as error: install.apply_install(self.preflight())
        self.assertEqual(error.exception.code, "INSTALL_INCOMPLETE")
        self.assertEqual(error.exception.details["failed_phase"], "venv_creation")
        self.assertEqual(error.exception.details["subprocess_exit_code"], 1)
        self.assertFalse(self.target.exists()); self.assertTrue(Path(error.exception.details["staging"]).is_dir())
        self.assertFalse((self.base / ".installed.install.lock").exists())

    def test_pip_failure_reports_safe_phase_without_subprocess_secrets(self):
        secret = "SYNTHETIC_PRIVATE_INDEX_CREDENTIAL"
        failure = subprocess.CalledProcessError(23, ["pip", secret], output=secret.encode(), stderr=secret.encode())
        with mock.patch.object(install.subprocess, "run", side_effect=[mock.Mock(returncode=0), failure]):
            with self.assertRaises(safe_files.InstallError) as error:
                install.apply_install(self.preflight())
        value = error.exception.as_dict()
        self.assertEqual(value["failed_phase"], "dependency_installation")
        self.assertEqual(value["subprocess_exit_code"], 23)
        self.assertNotIn(secret, json.dumps(value))
        self.assertFalse(self.target.exists())
        self.assertTrue(Path(value["staging"]).is_dir())

    def test_dependency_timeout_has_safe_phase_and_no_output(self):
        secret = "SYNTHETIC_TIMEOUT_OUTPUT"
        failure = subprocess.TimeoutExpired(["pip", secret], 600, output=secret.encode(), stderr=secret.encode())
        with mock.patch.object(install.subprocess, "run", side_effect=[mock.Mock(returncode=0), failure]):
            with self.assertRaises(safe_files.InstallError) as error:
                install.apply_install(self.preflight())
        value = error.exception.as_dict()
        self.assertEqual(value["failed_phase"], "dependency_installation")
        self.assertTrue(value["subprocess_timed_out"])
        self.assertNotIn("subprocess_exit_code", value)
        self.assertNotIn(secret, json.dumps(value))

    def test_unattended_dependency_install_has_no_input_and_windows_needs_wheels(self):
        for component in ("server", "agent"):
            with self.subTest(component=component), mock.patch.object(install.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
                plan = self.preflight(component, self.base / ("installed-" + component))
                result = install.apply_install(plan)
            self.assertTrue(result["ok"])
            self.assertEqual(len(run.call_args_list), 2)
            self.assertTrue(all(call.kwargs["stdin"] == subprocess.DEVNULL for call in run.call_args_list))
            command = run.call_args_list[1].args[0]
            self.assertIn("--no-input", command)
            self.assertIn("--no-cache-dir", command)
            self.assertEqual(command[command.index("--retries") + 1], "1")
            self.assertEqual("--only-binary=:all:" in command, component == "agent")

    def test_no_replace_atomic_publish(self):
        original = install.atomic_publish
        def race(stage, target):
            target.mkdir(); (target / "foreign").write_text("keep", "utf-8")
            return original(stage, target)
        with mock.patch.object(install, "atomic_publish", side_effect=race):
            with self.assertRaises(safe_files.InstallError): self.create()
        self.assertEqual((self.target / "foreign").read_text(), "keep")

    def test_foreign_install_lock_preserved(self):
        lock = self.base / ".installed.install.lock"; lock.write_text("foreign")
        with self.assertRaises(safe_files.InstallError) as error: self.create()
        self.assertEqual(error.exception.code, "LOCKED"); self.assertEqual(lock.read_text(), "foreign")

    def test_venv_interpreter_works_after_atomic_publish(self):
        # Offline stdlib-only venv; no pip, packages or network calls.
        stage = self.base / "venv-stage"; stage.mkdir()
        venv.EnvBuilder(with_pip=False, symlinks=False).create(stage / ".venv")
        destination = self.base / "venv-published"
        install.atomic_publish(stage, destination)
        python = destination / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        result = subprocess.run([str(python), "-I", "-c", "import sys; print(sys.prefix)"], capture_output=True, text=True, check=True, timeout=20)
        self.assertEqual(Path(result.stdout.strip()), destination / ".venv")

    def test_launcher_refuses_copy_only(self):
        self.create()
        with self.assertRaises(safe_files.InstallError) as error: launch.launch(self.target, check=True)
        self.assertEqual(error.exception.code, "DEPENDENCIES_MISSING")

    def test_launcher_imports_core_not_only_external_packages(self):
        # Self-contained fixture imports, real isolated interpreter, no network.
        (self.source / "bridge/server/server.py").write_text("import artifact_store\n", "utf-8")
        for module in ("mcp", "uvicorn"):
            (self.source / f"bridge/server/{module}.py").write_text("# empty fixture dependency\n", "utf-8")
        self.manifest(); self.create()
        venv.EnvBuilder(with_pip=False, symlinks=False).create(self.target / ".venv")
        self.assertTrue(launch.launch(self.target, check=True)["ok"])
        (self.target / "bridge/server/artifact_store.py").unlink()
        with self.assertRaises(safe_files.InstallError) as error: launch.launch(self.target, check=True)
        self.assertEqual(error.exception.code, "DEPENDENCIES_MISSING")

    def test_launcher_uses_argv_and_neutral_environment(self):
        self.config["features"]["am02"] = True
        self.config_file.write_text(json.dumps(self.config), "utf-8")
        self.create()
        python = self.target / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        python.parent.mkdir(parents=True); python.write_text("fixture", "utf-8")
        cwd = Path.cwd()
        try:
            with mock.patch.object(launch.subprocess, "run", return_value=mock.Mock(returncode=0)), mock.patch.object(launch.os, "execve") as execute, mock.patch.dict(os.environ, {"BLAZAR_AM02_ENABLED": "1", "BLAZAR_VPN_HOST": "personal.invalid"}):
                launch.launch(self.target)
                command, env = execute.call_args.args[1:]
                self.assertIsInstance(command, list)
                self.assertEqual(env["BLAZAR_AM02_ENABLED"], "0")
                self.assertNotIn("BLAZAR_VPN_HOST", env)
                self.assertEqual(env["BLAZAR_HOME"], str(self.target / "bridge"))
        finally:
            os.chdir(cwd)

    def test_linux_enable_requires_saved_request_and_explicit_verified_peer(self):
        self.create()
        with mock.patch.object(launch, "check_linux_connection") as connect:
            with self.assertRaises(safe_files.InstallError) as error:
                launch.launch(self.target, check=True, enable_linux_agent=True)
            self.assertEqual(error.exception.code, "LINUX_ENABLE_NOT_REQUESTED")
            connect.assert_not_called()

    def test_explicit_linux_enable_uses_checked_endpoint_only(self):
        self.config["features"]["am02"] = True
        self.config_file.write_text(json.dumps(self.config), "utf-8")
        self.create()
        python = self.target / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        python.parent.mkdir(parents=True); python.write_text("fixture", "utf-8")
        cwd = Path.cwd()
        try:
            with mock.patch.object(launch, "check_linux_connection", return_value="http://127.0.0.1:7100") as connect, mock.patch.object(launch.subprocess, "run", return_value=mock.Mock(returncode=0)), mock.patch.object(launch.os, "execve") as execute:
                launch.launch(self.target, enable_linux_agent=True)
                connect.assert_called_once()
                env = execute.call_args.args[2]
                self.assertEqual(env["BLAZAR_AM02_ENABLED"], "1")
                self.assertEqual(env["BLAZAR_AM02_URL"], "http://127.0.0.1:7100")
        finally:
            os.chdir(cwd)

    def test_selected_agent_loopback_port_reaches_runtime_settings(self):
        from agents.windows import agent_settings
        self.config["agent"]["url"] = "http://127.0.0.1:17128"
        self.config_file.write_text(json.dumps(self.config), "utf-8")
        self.create("agent")
        self.assertEqual(agent_settings.load_settings(self.target / "agents/windows")["port"], 17128)

    def test_agent_port_choice_does_not_allow_public_or_privileged_listener(self):
        for url in ("http://127.0.0.1:80", "http://0.0.0.0:17128", "http://host.example:17128", "http://127.0.0.1:65536"):
            self.config["agent"]["url"] = url
            self.config_file.write_text(json.dumps(self.config), "utf-8")
            with self.subTest(url=url), self.assertRaises(safe_files.InstallError) as error:
                self.preflight("agent")
            self.assertEqual(error.exception.code, "CONFIG_INVALID")
            self.assertFalse(self.target.exists())



class WindowsAclModelTests(unittest.TestCase):
    """Control-flow model only: this does not replace a native Windows run."""
    def check_owner(self, sid):
        adv, kernel = mock.Mock(), mock.Mock()
        def info(handle, object_type, flags, owner, group, acl, sacl, descriptor):
            self.assertEqual(flags, 5)  # OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
            self.assertEqual(handle, 123)
            owner._obj.value = 9; acl._obj.value = 10; descriptor._obj.value = 11
            return 0
        adv.GetSecurityInfo.side_effect = info
        adv.GetAclInformation.return_value = True  # Empty DACL: no grants.
        with mock.patch.object(safe_files, "_windows_api", return_value=(adv, kernel)), mock.patch.object(safe_files, "_current_sid", return_value="current-user"), mock.patch.object(safe_files, "_sid_text", return_value=sid):
            try:
                safe_files._assert_private_handle(123)
            finally:
                kernel.LocalFree.assert_called_once()

    def test_foreign_owner_rejected_even_with_restricted_dacl(self):
        with self.assertRaises(safe_files.InstallError) as error: self.check_owner("other-user")
        self.assertEqual(error.exception.code, "FILE_NOT_PRIVATE")

    def test_current_user_or_system_owner_permitted_in_model(self):
        for sid in ("current-user", "S-1-5-18"):
            with self.subTest(sid=sid): self.check_owner(sid)


class ChromeAuthenticodeModelTests(unittest.TestCase):
    """PowerShell command construction test; native signer verification pending."""

    def test_chrome_executable_passed_as_data_not_command(self):
        chrome = r"C:\Users\Fixture\Google Chrome\chrome.exe"
        with mock.patch.object(install.subprocess, "run", return_value=mock.Mock(returncode=0)) as command:
            install.check_google_authenticode(chrome)
        args, kwargs = command.call_args
        self.assertEqual(Path(args[0][0]).name, "powershell.exe")
        self.assertEqual(args[0][1:3], ["-NoProfile", "-NonInteractive"])
        if os.name == "nt":
            self.assertEqual(Path(args[0][0]), Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe")
        self.assertFalse(any(key.casefold() == "psmodulepath" for key in kwargs["env"]))
        script = args[0][4]
        self.assertNotIn(chrome, script)
        self.assertEqual(kwargs["env"]["BLAZAR_SIGNATURE_EXE"], chrome)
        self.assertIn("Get-AuthenticodeSignature -LiteralPath", script)
        self.assertIn("'Valid'", script)
        self.assertIn("Google LLC", script)
        self.assertFalse(kwargs["check"])

    def test_bad_signature_or_missing_powershell_rejected(self):
        for response in (mock.Mock(returncode=21), mock.Mock(returncode=22)):
            with self.subTest(returncode=response.returncode), mock.patch.object(install.subprocess, "run", return_value=response):
                with self.assertRaises(safe_files.InstallError) as error:
                    install.check_google_authenticode("fixture.exe")
                self.assertEqual(error.exception.code, "CHROME_SIGNATURE_UNVERIFIED")
        with mock.patch.object(install.subprocess, "run", side_effect=FileNotFoundError):
            with self.assertRaises(safe_files.InstallError) as error:
                install.check_google_authenticode("fixture.exe")
            self.assertEqual(error.exception.code, "CHROME_SIGNATURE_UNVERIFIED")


class PureAgentSettingsProbeTests(Fixture):
    def test_valid_roots_then_missing_roots_fail_without_importing_agent(self):
        # A real isolated interpreter; no winpty or Windows calls required.
        from agents.windows import agent_settings
        imported = Path(agent_settings.__file__)
        agent_root = self.base / "unprivileged-agent"
        agent_root.mkdir()
        (agent_root / "agent_settings.py").write_bytes(imported.read_bytes())
        (agent_root / "agent.py").write_text("raise RuntimeError('must not import agent.py')\n", "utf-8")
        config = {"allowed_roots": [str(self.workspace)], "port": 7000}
        (agent_root / "agent_config.json").write_text(json.dumps(config), "utf-8")
        launch.check_agent_settings(sys.executable, agent_root, os.environ.copy())
        self.workspace.rmdir()
        with self.assertRaises(safe_files.InstallError) as error:
            launch.check_agent_settings(sys.executable, agent_root, os.environ.copy())
        self.assertEqual(error.exception.code, "AGENT_SETTINGS_INVALID")

    def test_missing_agent_config_and_invalid_roots_fail(self):
        from agents.windows import agent_settings
        agent_root = self.base / "unprivileged-agent"
        agent_root.mkdir()
        (agent_root / "agent_settings.py").write_bytes(Path(agent_settings.__file__).read_bytes())
        with self.assertRaises(safe_files.InstallError):
            launch.check_agent_settings(sys.executable, agent_root, os.environ.copy())
        (agent_root / "agent_config.json").write_text(json.dumps({"allowed_roots": ["missing"], "port": 7000}), "utf-8")
        with self.assertRaises(safe_files.InstallError):
            launch.check_agent_settings(sys.executable, agent_root, os.environ.copy())


class PairingTests(Fixture):
    def test_generate_no_secret_output_and_private(self):
        out = self.base / "pair.token"
        with redirect_stdout(io.StringIO()) as captured:
            self.assertEqual(pairing.main(["generate", "--out", str(out)]), 0)
        secret = out.read_text().strip()
        self.assertGreaterEqual(len(secret), 43)
        self.assertNotIn(secret, captured.getvalue())
        self.assertEqual(json.loads(captured.getvalue())["fingerprint_sha256"], hashlib.sha256(secret.encode()).hexdigest())
        if os.name != "nt": self.assertEqual(out.stat().st_mode & 0o777, 0o600)

    def test_generate_refuses_existing_file(self):
        out = self.base / "pair.token"; out.write_text("keep")
        with self.assertRaises(safe_files.InstallError): pairing.generate(out)
        self.assertEqual(out.read_text(), "keep")

    def test_import_server_exact_destination_no_restart(self):
        self.create(); token = self.base / "pair.token"; generated = pairing.generate(token)
        result = pairing.import_token(self.target, "server", token)
        self.assertEqual(result["fingerprint_sha256"], generated["fingerprint_sha256"])
        self.assertEqual((self.target / "bridge/secrets/agent.token").read_bytes(), token.read_bytes())
        with self.assertRaises(safe_files.InstallError): pairing.import_token(self.target, "server", token)

    def test_import_agent_exact_destination(self):
        self.create("agent"); token = self.base / "pair.token"; pairing.generate(token)
        pairing.import_token(self.target, "agent", token)
        self.assertEqual((self.target / "agents/windows/token.txt").read_bytes(), token.read_bytes())

    def test_linux_pairing_has_separate_destination_and_never_replaces(self):
        self.create(); token = self.base / "pair.token"; pairing.generate(token)
        result = pairing.import_token(self.target, "server", token, peer="linux")
        self.assertEqual(result["peer"], "linux")
        self.assertFalse(result["live_verified"])
        self.assertEqual((self.target / "bridge/secrets/am02.token").read_bytes(), token.read_bytes())
        self.assertFalse((self.target / "bridge/secrets/agent.token").exists())
        with self.assertRaises(safe_files.InstallError):
            pairing.import_token(self.target, "server", token, peer="linux")

    def test_linux_peer_is_not_a_windows_agent_import(self):
        self.create("agent"); token = self.base / "pair.token"; pairing.generate(token)
        with self.assertRaises(safe_files.InstallError) as error:
            pairing.import_token(self.target, "agent", token, peer="linux")
        self.assertEqual(error.exception.code, "PAIRING_PEER_INVALID")
        self.assertFalse((self.target / "agents/windows/token.txt").exists())

    def test_unknown_target_and_wrong_component_denied(self):
        token = self.base / "pair.token"; pairing.generate(token)
        with self.assertRaises(safe_files.InstallError): pairing.import_token(self.workspace, "server", token)
        self.create()
        with self.assertRaises(safe_files.InstallError): pairing.import_token(self.target, "agent", token)

    def test_short_token_rejected(self):
        self.create(); token = self.base / "pair.token"; safe_files.private_new_file(token, b"short\n")
        with self.assertRaises(safe_files.InstallError): pairing.import_token(self.target, "server", token)

    @unittest.skipIf(os.name == "nt", "Unix mode check")
    def test_public_token_file_denied(self):
        token = self.base / "pair.token"; pairing.generate(token); token.chmod(0o644)
        with self.assertRaises(safe_files.InstallError) as error: pairing.token_bytes(token)
        self.assertEqual(error.exception.code, "FILE_NOT_PRIVATE")

    def test_token_symlink_denied(self):
        token = self.base / "pair.token"; pairing.generate(token)
        link = self.base / "link.token"
        try: link.symlink_to(token)
        except (OSError, NotImplementedError): self.skipTest("symlink unavailable")
        with self.assertRaises(safe_files.InstallError): pairing.token_bytes(link)

    def test_private_token_hardlink_is_rejected_without_mutation(self):
        token = self.base / "pair.token"; pairing.generate(token)
        before = token.read_bytes()
        other = self.base / "other.token"
        try:
            os.link(token, other)
        except (OSError, NotImplementedError):
            self.skipTest("hardlink unavailable on fixture filesystem")
        with self.assertRaises(safe_files.InstallError) as error:
            pairing.token_bytes(token)
        self.assertEqual(error.exception.code, "FILE_NOT_PRIVATE")
        self.assertEqual(token.read_bytes(), before)
        self.assertEqual(other.read_bytes(), before)

    @unittest.skipIf(os.name == "nt", "POSIX owner check model; Windows uses native SID")
    def test_private_token_foreign_owner_is_rejected(self):
        token = self.base / "pair.token"; pairing.generate(token)
        info = list(token.stat()); info[4] = os.getuid() + 1
        with mock.patch.object(safe_files.os, "fstat", return_value=os.stat_result(info)):
            with self.assertRaises(safe_files.InstallError) as error:
                pairing.token_bytes(token)
        self.assertEqual(error.exception.code, "FILE_NOT_PRIVATE")
        self.assertEqual(token.stat().st_uid, os.getuid())


class AccessTests(Fixture):
    def setUp(self):
        super().setUp(); self.create()
        self.registry = self.target / "bridge/secrets/clients.json"

    def test_issue_viewer_stores_hash_only(self):
        out = self.base / "viewer.token"; result = manage_access.issue(self.target, "reader", out)
        raw = out.read_text().strip()
        registry = self.registry.read_text()
        self.assertNotIn(raw, registry); self.assertNotIn(raw, json.dumps(result))
        value = json.loads(registry)["clients"][0]
        self.assertEqual(value["role"], "viewer"); self.assertEqual(value["token_sha256"], hashlib.sha256(raw.encode()).hexdigest())
        listed = manage_access.list_access(self.target)["clients"][0]
        self.assertNotIn("token_sha256", listed); self.assertEqual(len(listed["fingerprint"]), 16)

    def test_operator_requires_explicit_role(self):
        out = self.base / "operator.token"; result = manage_access.issue(self.target, "writer", out, "operator")
        self.assertEqual(result["role"], "operator")

    def test_duplicate_id_does_not_rotate(self):
        out = self.base / "viewer.token"; manage_access.issue(self.target, "reader", out)
        before = self.registry.read_bytes(); other = self.base / "new.token"
        with self.assertRaises(safe_files.InstallError) as error: manage_access.issue(self.target, "reader", other)
        self.assertEqual(error.exception.code, "CLIENT_EXISTS")
        self.assertFalse(other.exists()); self.assertEqual(self.registry.read_bytes(), before)

    def test_overlap_denied(self):
        with self.assertRaises(safe_files.InstallError) as error: manage_access.issue(self.target, "reader", self.registry)
        self.assertEqual(error.exception.code, "TOKEN_OVERLAP")

    def test_revoke_and_idempotency(self):
        manage_access.issue(self.target, "reader", self.base / "viewer.token")
        self.assertTrue(manage_access.revoke(self.target, "reader")["changed"])
        self.assertFalse(manage_access.revoke(self.target, "reader")["changed"])
        self.assertFalse(manage_access.list_access(self.target)["clients"][0]["enabled"])

    def test_missing_client_preserves_others(self):
        before = self.registry.read_bytes()
        with self.assertRaises(safe_files.InstallError): manage_access.revoke(self.target, "absent")
        self.assertEqual(self.registry.read_bytes(), before)

    def test_corrupt_registry_fail_closed(self):
        for value in [b"null", b"{broken", b"[]", b'{"version":true,"clients":[]}']:
            self.registry.write_bytes(value)
            with self.subTest(value=value), self.assertRaises(safe_files.InstallError): manage_access.issue(self.target, "reader", self.base / "not-issued.token")
            self.assertEqual(self.registry.read_bytes(), value)
            self.assertFalse((self.base / "not-issued.token").exists())

    def test_registry_malformed_role_fails_cleanly(self):
        value = {"version": 1, "clients": [{"id": "bad", "role": [], "enabled": True, "token_sha256": "0" * 64}]}
        self.registry.write_text(json.dumps(value))
        with self.assertRaises(safe_files.InstallError): manage_access.list_access(self.target)

    def test_duplicate_token_hashes_rejected_even_if_disabled(self):
        value = {"version": 1, "clients": [{"id": name, "role": "viewer", "enabled": enabled, "token_sha256": "0" * 64} for name, enabled in [("one", True), ("two", False)]]}
        self.registry.write_text(json.dumps(value))
        with self.assertRaises(safe_files.InstallError): manage_access.list_access(self.target)

    def test_concurrent_registry_change_not_overwritten(self):
        before = self.registry.read_bytes(); out = self.base / "viewer.token"
        with mock.patch.object(manage_access, "atomic_json", side_effect=safe_files.InstallError("CONCURRENT_CHANGE", "fixture")):
            with self.assertRaises(safe_files.InstallError) as error: manage_access.issue(self.target, "reader", out)
        self.assertEqual(error.exception.code, "ISSUE_INCOMPLETE")
        self.assertEqual(self.registry.read_bytes(), before); self.assertTrue(out.is_file())
        self.assertNotIn(out.read_text().strip(), json.dumps(error.exception.as_dict()))

    def test_foreign_registry_lock_not_removed(self):
        lock = self.registry.with_suffix(".lock"); lock.write_text("foreign")
        with self.assertRaises(safe_files.InstallError): manage_access.issue(self.target, "reader", self.base / "viewer.token")
        self.assertEqual(lock.read_text(), "foreign")

    def test_registry_symlink_denied(self):
        other = self.base / "outside.json"; other.write_bytes(self.registry.read_bytes()); self.registry.unlink()
        try: self.registry.symlink_to(other)
        except (OSError, NotImplementedError): self.skipTest("symlink unavailable")
        with self.assertRaises(safe_files.InstallError): manage_access.issue(self.target, "reader", self.base / "viewer.token")
        self.assertEqual(json.loads(other.read_text())["clients"], [])

    def test_cli_never_prints_issued_secret(self):
        out = self.base / "cli.token"
        with redirect_stdout(io.StringIO()) as stream:
            code = manage_access.main(["issue", "--target", str(self.target), "--client", "cli", "--out", str(out)])
        self.assertEqual(code, 0); self.assertNotIn(out.read_text().strip(), stream.getvalue())


if __name__ == "__main__":
    unittest.main()
