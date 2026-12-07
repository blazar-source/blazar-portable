"""Offline lifecycle regressions. All repositories/processes are disposable."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from codex_tasks.core import FileLock, TaskError, TaskStore, _codex_argv, _assert_windows_policy, _windows_preflight


FAKE_CODEX = r'''
import json, os, pathlib, sys, time
if "app-server" in sys.argv:
    for line in sys.stdin.buffer:
        message = json.loads(line)
        if "id" not in message:
            continue
        if message["method"] == "initialize":
            result = {}
        elif message["method"] == "config/read":
            result = {"config":{"windows":{"sandbox":"unelevated"}}}
        elif message["method"] == "configRequirements/read":
            result = {"requirements":None}
        else:
            raise RuntimeError("only read-only preflight RPCs are permitted")
        print(json.dumps({"id":message["id"],"result":result}),flush=True)
    sys.exit(0)
p = sys.stdin.buffer.read().decode("utf-8").strip()
if "--ignore-user-config" not in sys.argv or "--json" not in sys.argv:
    raise RuntimeError("expected safe flags")
if any(v in sys.argv for v in ["--full-auto", "--ignore-rules", "danger-full-access"]):
    raise RuntimeError("unsafe flags")
if 'approval_policy="never"' not in sys.argv or 'sandbox_workspace_write.network_access=false' not in sys.argv:
    raise RuntimeError("permissions must be explicit")
if os.name == "nt" and 'windows.sandbox="unelevated"' not in sys.argv:
    raise RuntimeError("native Windows implementation was lost with user config")
if sys.argv[-1] != "-":
    raise RuntimeError("prompt must use stdin")
print(json.dumps({"type":"thread.started", "thread_id":"offline-test"}), flush=True)
if p == "sleep":
    pathlib.Path("started.txt").write_text("started", encoding="utf-8")
    time.sleep(30)
elif p in ("edit", "edit readonly"):
    pathlib.Path("answer.txt").write_text("new answer\n", encoding="utf-8")
elif p == "new and delete":
    pathlib.Path("answer.txt").unlink()
    pathlib.Path("new.txt").write_text("new file\n", encoding="utf-8")
elif p == "binary":
    pathlib.Path("new.bin").write_bytes(bytes(range(256)))
elif p == "unicode":
    pathlib.Path("ответ.txt").write_text("Гена, тест пройден\n", encoding="utf-8")
elif p == "fail":
    print(json.dumps({"type":"turn.failed", "error":"offline test failure"}), flush=True)
    sys.exit(0)
elif p == "no event":
    sys.exit(0)
elif p == "exit error":
    sys.exit(7)
elif p == "check git env":
    if any(name.startswith("GIT_") for name in os.environ):
        raise RuntimeError("unexpected inherited Git redirect")
print(json.dumps({"type":"item.completed", "item":{"type":"agent_message", "text":"Offline fixture complete"}}), flush=True)
print(json.dumps({"type":"turn.completed", "usage":{"input_tokens":0,"output_tokens":0}}), flush=True)
'''


class LaunchPolicyTests(unittest.TestCase):
    def test_windows_write_keeps_sandbox_implementation(self):
        command, selected = _codex_argv(["codex.exe"], "workspace-write", platform="nt",
                                        windows_sandbox="unelevated")
        self.assertEqual(selected, "unelevated")
        self.assertIn('windows.sandbox="unelevated"', command)
        self.assertEqual(command[command.index("--sandbox") + 1], "workspace-write")
        self.assertIn('approval_policy="never"', command)
        self.assertIn("sandbox_workspace_write.network_access=false", command)
        self.assertIn("--ignore-user-config", command)
        self.assertNotIn("--ignore-rules", command)
        self.assertEqual(command[-1], "-")

    def test_windows_requires_explicit_selection_and_blocks_uac_setup(self):
        with self.assertRaisesRegex(TaskError, "requires explicit"):
            _codex_argv(["codex.exe"], "workspace-write", platform="nt")
        with self.assertRaisesRegex(TaskError, "owner-controlled"):
            _codex_argv(["codex.exe"], "workspace-write", platform="nt", windows_sandbox="elevated")

    def test_nonwindows_has_no_windows_override(self):
        command, selected = _codex_argv(["codex"], "read-only", platform="posix")
        self.assertIsNone(selected)
        self.assertFalse(any("windows.sandbox" in value for value in command))
        with self.assertRaises(TaskError):
            _codex_argv(["codex"], "workspace-write", platform="posix", windows_sandbox="elevated")

    def test_unsafe_policy_values_are_rejected(self):
        with self.assertRaises(TaskError):
            _codex_argv(["codex.exe"], "danger-full-access", platform="nt")
        with self.assertRaises(TaskError):
            _codex_argv(["codex.exe"], "workspace-write", platform="nt", windows_sandbox="disabled")

    def test_effective_policy_cannot_silently_choose_elevated(self):
        with self.assertRaisesRegex(TaskError, "owner-controlled"):
            _assert_windows_policy({"windows":{"sandbox":"elevated"}}, None, "workspace-write")

    def test_mandatory_requirements_are_not_bypassed(self):
        for denied in ({"allowedWindowsSandboxImplementations":["elevated"]},
                       {"allowedSandboxModes":["read-only"]}, {"allowedApprovalPolicies":["on-request"]},
                       {"allowedPermissionProfiles":["locked"]}, {"allowedWindowsSandboxImplementations":[]}):
            with self.assertRaises(TaskError):
                _assert_windows_policy({"windows":{"sandbox":"unelevated"}}, denied, "workspace-write")

    def test_policy_summary_contains_no_other_configuration(self):
        config = {"windows":{"sandbox":"unelevated"}, "example_private_setting":"must-not-export"}
        result = _assert_windows_policy(config, None, "workspace-write")
        self.assertEqual(result["windows_sandbox"], "unelevated")
        self.assertNotIn("must-not-export", json.dumps(result))


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-codex-tests-")
        self.root = Path(self.temp.name)
        self.repo = self.root / "source-repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Offline Test")
        self.git("config", "user.email", "offline@example.invalid")
        self.git("config", "core.autocrlf", "false")
        (self.repo / "answer.txt").write_text("original\n", encoding="utf-8")
        self.git("add", "answer.txt")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD").strip()
        self.store = TaskStore(self.root / "tasks")
        self.fake = self.root / "fake_codex.py"
        self.fake.write_text(FAKE_CODEX, encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        environment.update({"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"})
        return subprocess.check_output(["git", "-c", "core.hooksPath=" + os.devnull,
                                        "-c", "core.fsmonitor=false", "-C", str(self.repo), *args],
                                       stderr=subprocess.STDOUT, env=environment).decode()

    def prepare(self, prompt="edit", *, write=True, task_id="example"):
        return self.store.prepare(self.repo, task_id, prompt, write=write)

    def run_task(self, task_id="example"):
        return self.store.run(task_id, codex_command=[sys.executable, str(self.fake)],
                              windows_sandbox="unelevated" if os.name == "nt" else None)

    def ready(self, prompt="edit"):
        self.prepare(prompt)
        self.assertEqual(self.run_task()["status"], "needs_review")
        return self.store.review("example")

    def test_edit_review_explicit_apply(self):
        review = self.ready()
        self.assertEqual((self.repo / "answer.txt").read_text(), "original\n")
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertIn(b"+new answer", self.store.diff("example"))
        with self.assertRaises(TaskError):
            self.store.apply("example", review["review_hash"])
        result = self.store.apply("example", review["review_hash"], confirm=True)
        self.assertEqual(result["status"], "applied")
        self.assertEqual((self.repo / "answer.txt").read_text(), "new answer\n")
        self.assertEqual(self.git("rev-parse", "HEAD").strip(), self.base)
        self.assertEqual(self.git("status", "--porcelain"), "M  answer.txt\n")
        with self.assertRaises(TaskError):
            self.store.apply("example", review["review_hash"], confirm=True)

    def test_readonly_policy_preflight_protocol(self):
        policy = _windows_preflight([sys.executable, str(self.fake)], self.repo, "workspace-write")
        self.assertEqual(policy["windows_sandbox"], "unelevated")
        self.assertTrue(policy["managed_requirements_checked"])

    def test_new_and_deleted_files(self):
        review = self.ready("new and delete")
        self.store.apply("example", review["review_hash"], confirm=True)
        self.assertFalse((self.repo / "answer.txt").exists())
        self.assertEqual((self.repo / "new.txt").read_text(), "new file\n")

    def test_binary_patch(self):
        review = self.ready("binary")
        self.store.apply("example", review["review_hash"], confirm=True)
        self.assertEqual((self.repo / "new.bin").read_bytes(), bytes(range(256)))

    def test_utf8_prompt_and_filename(self):
        review = self.ready("unicode")
        self.store.apply("example", review["review_hash"], confirm=True)
        self.assertEqual((self.repo / "ответ.txt").read_text(encoding="utf-8"), "Гена, тест пройден\n")

    def test_readonly_default_no_changes(self):
        self.prepare("inspect", write=False)
        self.assertEqual(self.run_task()["sandbox"], "read-only")
        review = self.store.review("example")
        self.assertEqual(review["patch_bytes"], 0)

    def test_readonly_mutations_not_transferable(self):
        self.prepare("edit readonly", write=False)
        self.run_task()
        with self.assertRaisesRegex(TaskError, "Read-only"):
            self.store.review("example")

    def test_existing_id_never_reused(self):
        self.prepare()
        with self.assertRaisesRegex(TaskError, "already exists"):
            self.prepare()
        self.run_task()
        with self.assertRaisesRegex(TaskError, "may run once"):
            self.run_task()

    def test_corrupt_journal_reserves_id(self):
        self.prepare()
        path = self.store.root / "example" / "state.json"
        for content in ("{", "[]", "null"):
            path.write_text(content)
            with self.assertRaises(TaskError):
                self.run_task()
            with self.assertRaises(TaskError):
                self.prepare()

    def test_dirty_repo_refused(self):
        (self.repo / "user-edit.txt").write_text("belongs to user")
        with self.assertRaisesRegex(TaskError, "clean"):
            self.prepare()

    def test_dirty_repo_after_review_refused(self):
        review = self.ready()
        (self.repo / "answer.txt").write_text("user edit")
        with self.assertRaisesRegex(TaskError, "dirty"):
            self.store.apply("example", review["review_hash"], confirm=True)
        self.assertEqual((self.repo / "answer.txt").read_text(), "user edit")

    def test_source_head_change_refused(self):
        review = self.ready()
        self.git("commit", "--allow-empty", "-qm", "user commit")
        with self.assertRaisesRegex(TaskError, "HEAD changed"):
            self.store.apply("example", review["review_hash"], confirm=True)

    def test_task_change_after_review_refused(self):
        review = self.ready()
        (self.store.root / "example" / "worktree" / "answer.txt").write_text("unreviewed")
        with self.assertRaisesRegex(TaskError, "after review"):
            self.store.apply("example", review["review_hash"], confirm=True)

    def test_patch_tamper_refused(self):
        review = self.ready()
        (self.store.root / "example" / "review.patch").write_bytes(b"tampered")
        with self.assertRaisesRegex(TaskError, "patch changed"):
            self.store.apply("example", review["review_hash"], confirm=True)

    def test_review_record_tamper_refused(self):
        review = self.ready()
        path = self.store.root / "example" / "review.json"
        document = json.loads(path.read_text())
        document["tree"] = "0" * 40
        path.write_text(json.dumps(document))
        with self.assertRaisesRegex(TaskError, "record changed"):
            self.store.apply("example", review["review_hash"], confirm=True)

    def test_wrong_approval_hash_refused(self):
        self.ready()
        with self.assertRaisesRegex(TaskError, "matching approved"):
            self.store.apply("example", "0" * 64, confirm=True)

    def test_prompt_tamper_refused(self):
        self.prepare()
        (self.store.root / "example" / "prompt.txt").write_text("other instruction")
        with self.assertRaisesRegex(TaskError, "Prompt changed"):
            self.run_task()

    def test_child_does_not_inherit_git_redirect(self):
        self.prepare("check git env")
        with patch.dict(os.environ, {"GIT_DIR": str(self.repo / ".git"), "GIT_WORK_TREE": str(self.repo)}):
            self.assertEqual(self.run_task()["status"], "needs_review")

    def test_unknown_result_is_not_success(self):
        self.prepare("no event")
        self.assertEqual(self.run_task()["status"], "unknown_result")
        with self.assertRaises(TaskError):
            self.store.review("example")

    def test_failed_event_is_not_success(self):
        self.prepare("fail")
        self.assertEqual(self.run_task()["status"], "failed")

    def test_nonzero_exit_is_failed(self):
        self.prepare("exit error")
        self.assertEqual(self.run_task()["exit_code"], 7)
        self.assertEqual(self.store.status("example")["status"], "failed")

    def test_orphan_recovery_and_no_pid_kill(self):
        self.prepare()
        state = self.store._load("example")
        state.update(status="running", supervisor_pid=os.getpid())
        self.store._save(state)
        self.assertEqual(self.store.status("example", recover=True)["status"], "unknown_result")
        with self.assertRaisesRegex(TaskError, "stored PID"):
            self.store.cancel("example")
        with self.assertRaises(TaskError):
            self.run_task()

    def test_interrupted_apply_never_repeated(self):
        self.prepare()
        state = self.store._load("example")
        state["status"] = "applying"
        self.store._save(state)
        self.assertEqual(self.store.status("example", recover=True)["status"], "unknown_apply")

    def test_cancel_owned_supervisor(self):
        self.prepare("sleep")
        outcome = {}
        errors = []
        def worker():
            try:
                outcome.update(self.run_task())
            except Exception as exc:
                errors.append(exc)
        thread = threading.Thread(target=worker)
        thread.start()
        deadline = time.monotonic() + 10
        while not (self.store.root / "example" / "worktree" / "started.txt").exists():
            if time.monotonic() > deadline or errors:
                self.fail("offline runner did not start: " + str(errors))
            time.sleep(0.03)
        self.assertTrue(self.store.status("example", recover=True)["supervisor_present"])
        self.assertFalse(self.store.cancel("example")["confirmed"])
        thread.join(12)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(outcome["status"], "cancelled")

    def test_directory_traversal_and_bad_ids(self):
        for bad in ("../x", "a/b", "a\\b", "", ".git", "CON:bad", "a" * 81):
            with self.assertRaises(TaskError):
                self.prepare(task_id=bad)

    def test_state_inside_source_refused(self):
        nested = TaskStore(self.repo / "tasks")
        with self.assertRaisesRegex(TaskError, "separate trees"):
            nested.prepare(self.repo, "a", "test")

    def test_tracked_secret_refused(self):
        (self.repo / ".env").write_text("TOKEN=not-a-real-secret")
        self.git("add", ".env")
        self.git("commit", "-qm", "fixture secret")
        with self.assertRaisesRegex(TaskError, "Protected path"):
            self.prepare()

    def test_tracked_filter_refused(self):
        self.git("config", "filter.example.clean", "echo should-not-run")
        with self.assertRaisesRegex(TaskError, "external Git filters"):
            self.prepare()

    @unittest.skipIf(os.name == "nt", "Creating symbolic links requires explicit Windows permissions")
    def test_symlink_payload_refused(self):
        self.prepare()
        self.run_task()
        work = self.store.root / "example" / "worktree"
        (work / "outside").symlink_to(self.repo / "answer.txt")
        with self.assertRaisesRegex(TaskError, "Symlink"):
            self.store.review("example")

    @unittest.skipIf(os.name == "nt", "Creating symbolic links requires explicit Windows permissions")
    def test_metadata_symlink_refused(self):
        self.prepare()
        path = self.store.root / "example" / "prompt.txt"
        path.unlink()
        path.symlink_to(self.repo / "answer.txt")
        with self.assertRaisesRegex(TaskError, "Symlink"):
            self.run_task()

    def test_lock_excludes_second_runner(self):
        self.prepare()
        with FileLock(self.store.root / "example" / "runner.lock"):
            with self.assertRaisesRegex(TaskError, "busy"):
                self.run_task()

    def test_codex_config_added_by_task_refused(self):
        self.prepare()
        self.run_task()
        config = self.store.root / "example" / "worktree" / ".codex"
        config.mkdir()
        (config / "config.toml").write_text("sandbox_mode='read-only'")
        with self.assertRaisesRegex(TaskError, "Protected path"):
            self.store.review("example")

    def test_git_marker_tamper_refused(self):
        self.prepare()
        work = self.store.root / "example" / "worktree"
        try:
            (work / ".git").write_text("gitdir: " + str(self.repo / ".git") + "\n")
        except PermissionError:
            if os.name == "nt":
                self.skipTest("Windows already protects worktree .git; do not bypass its permissions")
            raise
        with self.assertRaises(TaskError):
            self.run_task()

    def test_existing_ignored_destination_not_overwritten(self):
        (self.repo / ".gitignore").write_text("private.txt\n")
        self.git("add", ".gitignore")
        self.git("commit", "-qm", "ignore fixture")
        self.prepare("inspect")
        self.run_task()
        work = self.store.root / "example" / "worktree"
        (work / ".gitignore").write_text("")
        (work / "private.txt").write_text("task data")
        review = self.store.review("example")
        (self.repo / "private.txt").write_text("user data")
        with self.assertRaises(TaskError):
            self.store.apply("example", review["review_hash"], confirm=True)
        self.assertEqual((self.repo / "private.txt").read_text(), "user data")


if __name__ == "__main__":
    unittest.main(verbosity=2)
