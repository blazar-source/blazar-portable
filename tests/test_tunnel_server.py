"""Scope, config shadowing, collision and rollback fault injection.

All files and sshd -T/-t checks use an isolated temporary configuration. No
system account, live sshd, actual service or production configuration is changed.
"""
from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from installers import tunnel_server as server


SSHD = shutil.which("sshd") or "/usr/sbin/sshd"


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux server policy component")
class ProfileTests(unittest.TestCase):
    def value(self):
        return {"schema_version": 1, "profile_id": "workstation-a", "user": "blazar-win-a", "public_key_file": "/root/win.pub", "remote_ports": [2222, 7000], "probe_remote_port": 7000}

    def test_default_lock_uses_dedicated_protected_directory(self):
        profile = server.parse_profile(self.value())
        with patch.object(server.os, "geteuid", return_value=0), patch.object(
                server, "ensure_directory", side_effect=server.TunnelServerError("test_stop_before_lock")) as ensure:
            with self.assertRaisesRegex(server.TunnelServerError, "test_stop_before_lock"):
                server.apply_profile(profile)
        ensure.assert_called_once_with(Path("/run/blazar-tunnel-lock"), 0o755)

    def test_reject_malformed_scope_and_implicit_profile_expansion(self):
        invalid = [dict(user="tunneld"), dict(user="root"), dict(remote_ports=[7000, 7000]),
                   dict(remote_ports=[True]), dict(remote_ports=[{}]), dict(probe_remote_port=7100),
                   dict(keepalive_count=0), dict(keepalive_interval_s=90), dict(extra=True),
                   dict(profile_id="a\nMatch all"), dict(managed_dir="/etc/../tmp"), dict(ssh_service="ssh;reboot.service")]
        for change in invalid:
            with self.subTest(change=change), self.assertRaises(server.TunnelServerError):
                server.parse_profile({**self.value(), **change})

    def test_exact_key_scope_no_new_remote_execution_or_general_forwarding(self):
        p = server.parse_profile(self.value())
        key = server.render_keys(p, "ssh-ed25519 public-test-data").decode()
        self.assertIn('restrict,port-forwarding,command="/bin/false"', key)
        self.assertIn('permitopen="127.0.0.1:7000"', key)
        self.assertIn('permitlisten="127.0.0.1:2222"', key)
        self.assertNotIn("*", key)
        fragment = server.render_fragment(p).decode()
        self.assertTrue(fragment.startswith("# Managed BLAZAR"))
        self.assertIn("Match User blazar-win-a\n", fragment)
        self.assertNotIn("ChannelTimeout ", fragment)
        self.assertNotIn("UnusedConnectionTimeout ", fragment)
        self.assertNotIn("tunneld", fragment)


@unittest.skipUnless(sys.platform.startswith("linux") and Path(SSHD).is_file() and shutil.which("ssh-keygen"), "Requires Linux OpenSSH for native parsing")
class NativeConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-server-test-")
        self.root = Path(self.temp.name)
        self.fragments = self.root / "sshd_config.d"; self.fragments.mkdir()
        self.config = self.root / "sshd_config"
        for name in ("host", "client"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.root / name)], check=True)
        self.config.write_text(f"HostKey {self.root}/host\nInclude {self.fragments}/*.conf\nUsePAM no\nPasswordAuthentication no\nClientAliveInterval 0\n")
        self.profile = server.Profile("workstation-a", "blazar-win-a", self.root / "client.pub", (22222, 27000), 27000,
                                      sshd_config=self.config, fragment_dir=self.fragments, managed_dir=self.root / "managed", sshd_binary=SSHD)
        self.original = self.config.read_bytes()

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def missing(_): raise KeyError()

    def check(self, profile=None, **kwargs):
        return server.preflight(profile or self.profile, root_owned=False, lookup=self.missing, ports_reader=lambda _: [], **kwargs)

    def test_native_candidate_policy_and_unrelated_users_unchanged(self):
        result = self.check()
        self.assertEqual(result["effective_keepalive"], {"interval_s": 20, "count": 3})
        self.assertEqual(result["isolation_audit_users"], ["root", "nobody", "tunneld"])
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertFalse(self.profile.fragment.exists())
        self.assertFalse(self.profile.keys.exists())

    def test_exact_include_after_existing_match_all(self):
        text = self.original.decode().replace(f"Include {self.fragments}/*.conf\n", "")
        text += "Match User blazar-android-relay\n AllowTcpForwarding remote\nMatch all\n"
        text += f"Include {self.profile.fragment}\n"
        self.config.write_text(text)
        (self.fragments / "unrelated-inactive.conf").write_text("not-a-valid-option yes\n")
        profile = replace(self.profile, audit_users=("root", "nobody", "tunneld", "blazar-android-relay"))
        result = self.check(profile)
        self.assertTrue(result["ok"])
        self.assertEqual(result["isolation_audit_users"], list(profile.audit_users))
        self.assertEqual(self.config.read_text(), text)
        self.assertFalse(profile.fragment.exists())

    def test_earlier_match_policy_shadowing_refuses_install(self):
        (self.fragments / "10-existing.conf").write_text("Match User blazar-win-a\n AllowTcpForwarding remote\nMatch all\n")
        with self.assertRaisesRegex(server.TunnelServerError, "effective_policy_shadowed"):
            self.check()
        self.assertFalse(self.profile.fragment.exists())

    def test_bad_include_and_symlink_refused_without_writes(self):
        self.config.write_text("Include relative/*.conf\n")
        with self.assertRaisesRegex(server.TunnelServerError, "unsupported_relative"):
            self.check()
        self.config.write_bytes(self.original)
        outside = self.root / "elsewhere.conf"; outside.write_text("ClientAliveInterval 1\n")
        (self.fragments / "10-link.conf").symlink_to(outside)
        with self.assertRaisesRegex(server.TunnelServerError, "symlink"):
            self.check()

    def test_repeated_include_not_silently_flattened(self):
        extra = self.root / "empty.conf"; extra.write_text("# empty\n")
        with self.config.open("a") as f: f.write(f"Include {extra}\nInclude {extra}\n")
        with self.assertRaisesRegex(server.TunnelServerError, "duplicate_sshd_include"):
            self.check()

    def test_new_concurrent_include_is_detected_even_for_another_user(self):
        plan = self.check()
        (self.fragments / "20-concurrent-admin.conf").write_text("Match User unrelated-service\n AllowTcpForwarding no\nMatch all\n")
        original_regular = server.regular
        with patch.object(server, "regular", lambda p, **kw: original_regular(p, root_owned=False)):
            with self.assertRaisesRegex(server.TunnelServerError, "include_inventory_changed"):
                server.verify_sources(self.profile, plan)

    def test_shared_unmanaged_account_never_adopted(self):
        with self.assertRaisesRegex(server.TunnelServerError, "existing_unmanaged_or_shared"):
            server.preflight(self.profile, root_owned=False, lookup=lambda _: SimpleNamespace(pw_uid=1000), ports_reader=lambda _: [])

    def test_foreign_listener_and_other_reserved_profile_are_not_displaced(self):
        with self.assertRaisesRegex(server.TunnelServerError, "reverse_port_collision"):
            server.preflight(self.profile, root_owned=False, lookup=self.missing, ports_reader=lambda _: [{"port": 27000, "uid": 99}])
        folder = self.profile.managed_dir / "profiles"; folder.mkdir(parents=True)
        (folder / "other.json").write_text(json.dumps({"schema_version": 1, "user": "blazar-other", "remote_ports": [27000]}))
        with self.assertRaisesRegex(server.TunnelServerError, "another_profile_reserves"):
            self.check()

    def test_existing_admission_rule_is_not_overridden(self):
        with self.config.open("a") as f: f.write("AllowUsers someone-else\n")
        with self.assertRaisesRegex(server.TunnelServerError, "admission_policy"):
            self.check()

    def test_group_admission_is_not_inferred_from_username(self):
        for directive in ("AllowGroups blazar-win-a", "DenyGroups unrelated-group"):
            with self.subTest(directive=directive):
                self.config.write_bytes(self.original + (directive + "\n").encode())
                with self.assertRaisesRegex(server.TunnelServerError, "group_admission_policy_requires_operator_review"):
                    self.check()

    def test_public_key_options_or_private_key_are_rejected(self):
        data = self.profile.key_file.read_bytes()
        for bad in (b'restrict ' + data, (self.root / "client").read_bytes(), data + data):
            self.profile.key_file.write_bytes(bad)
            with self.assertRaises(server.TunnelServerError): self.check()
        self.profile.key_file.write_bytes(data)

    def transaction_preflight(self):
        # Account and service mutations are simulated by these tests.
        # Do not let unrelated live listeners contaminate their fixtures.
        # Collision handling has a separate dedicated preflight test.
        original = server.preflight
        return patch.object(server, "preflight",
                            side_effect=lambda p, **kw: original(p, ports_reader=lambda _: [], **kw))

    def test_transaction_reload_failure_restores_exact_owned_files(self):
        # Simulate root/account/service boundaries only. Actual files, atomic
        # rename, hash guards and native OpenSSH validation stay in the path.
        original_regular = server.regular
        original_future = server.future_path
        accounts = {}
        calls = []
        fail_reload = [False]
        def regular(path, *, root_owned=True, limit=1_000_000):
            return original_regular(path, root_owned=False, limit=limit)
        def directory(path, mode):
            path.mkdir(parents=True, exist_ok=True, mode=mode)
        def lookup(name):
            if name not in accounts: raise KeyError()
            return accounts[name]
        def runner(args, timeout=15):
            if args[0] == "useradd":
                accounts[args[-1]] = SimpleNamespace(pw_uid=os.getuid()); calls.append("useradd"); return ""
            if args[0] == "systemctl":
                calls.append(" ".join(args))
                if args[1] == "reload" and fail_reload[0]:
                    fail_reload[0] = False
                    raise server.TunnelServerError("injected_reload_failure")
                return ""
            return server.run(args, timeout)
        with self.transaction_preflight(), patch.object(server, "regular", regular), patch.object(server, "ensure_directory", directory), \
             patch.object(server, "future_path", lambda p, **kw: original_future(p, root_owned=False)), \
             patch.object(server.os, "geteuid", return_value=0), patch.object(server.pwd, "getpwnam", lookup):
            server.apply_profile(self.profile, runner=runner, lock_directory=self.root / "locks")
            targets = (self.profile.fragment, self.profile.keys, self.profile.receipt)
            before = {p: p.read_bytes() for p in targets}
            fail_reload[0] = True
            with self.assertRaisesRegex(server.TunnelServerError, "apply_failed_rollback_restored;account_created=false"):
                server.apply_profile(replace(self.profile, interval=15), runner=runner, lock_directory=self.root / "locks")
            self.assertEqual({p: p.read_bytes() for p in targets}, before)
            self.assertEqual(self.config.read_bytes(), self.original)
            self.assertEqual(calls.count("useradd"), 1)
            self.assertFalse(any("restart" in x or "kill" in x for x in calls))
            self.assertEqual(sum(x.startswith("systemctl reload") for x in calls), 3)

    def test_partial_useradd_has_durable_receipt_and_is_never_adopted(self):
        original_regular, original_future = server.regular, server.future_path
        accounts, calls = {}, []
        def lookup(name):
            if name not in accounts: raise KeyError()
            return accounts[name]
        def runner(args, timeout=15):
            if args[0] == "systemctl": calls.append(args[1]); return ""
            if args[0] == "useradd":
                # Simulates a command timeout AFTER the system account appeared.
                accounts[args[-1]] = SimpleNamespace(pw_uid=os.getuid())
                calls.append("useradd")
                raise server.TunnelServerError("injected_partial_useradd_timeout")
            return server.run(args, timeout)
        with self.transaction_preflight(), patch.object(server, "regular", lambda p, **kw: original_regular(p, root_owned=False)), \
             patch.object(server, "ensure_directory", lambda p, mode: p.mkdir(parents=True, exist_ok=True, mode=mode)), \
             patch.object(server, "future_path", lambda p, **kw: original_future(p, root_owned=False)), \
             patch.object(server.os, "geteuid", return_value=0), patch.object(server.pwd, "getpwnam", lookup):
            with self.assertRaisesRegex(server.TunnelServerError, "apply_failed_rollback_restored;account_created=false;observed_uid="):
                server.apply_profile(self.profile, runner=runner, lock_directory=self.root / "locks")
            transactions = list((self.profile.managed_dir / "backups").glob("*/transaction.json"))
            self.assertEqual(len(transactions), 1)
            record = json.loads(transactions[0].read_bytes())
            self.assertEqual(record["phase"], "failed")
            self.assertEqual(record["failed_phase"], "creating_account")
            self.assertTrue(record["useradd_attempted"])
            self.assertFalse(record["account_creation_confirmed"])
            self.assertEqual(record["observed_uid"], os.getuid())
            self.assertEqual(record["rollback"], "restored")
            self.assertFalse(self.profile.fragment.exists())
            self.assertFalse(self.profile.keys.exists())
            self.assertFalse(self.profile.receipt.exists())
            with self.assertRaisesRegex(server.TunnelServerError, "existing_unmanaged_or_shared_user_audit_only"):
                server.apply_profile(self.profile, runner=runner, lock_directory=self.root / "locks")
            self.assertEqual(calls.count("useradd"), 1)
            self.assertNotIn("reload", calls)

    def test_transaction_receipt_failure_prevents_account_creation(self):
        original_regular, original_future, original_atomic = server.regular, server.future_path, server.atomic_file
        calls = []
        def atomic(path, data, mode=0o644):
            if path.name == "transaction.json": raise OSError("injected_receipt_disk_failure")
            return original_atomic(path, data, mode)
        def runner(args, timeout=15):
            if args[0] in ("systemctl", "useradd"):
                calls.append(args[0]); return ""
            return server.run(args, timeout)
        with self.transaction_preflight(), patch.object(server, "regular", lambda p, **kw: original_regular(p, root_owned=False)), \
             patch.object(server, "ensure_directory", lambda p, mode: p.mkdir(parents=True, exist_ok=True, mode=mode)), \
             patch.object(server, "future_path", lambda p, **kw: original_future(p, root_owned=False)), \
             patch.object(server.os, "geteuid", return_value=0), patch.object(server.pwd, "getpwnam", self.missing), \
             patch.object(server, "atomic_file", atomic):
            with self.assertRaisesRegex(OSError, "injected_receipt_disk_failure"):
                server.apply_profile(self.profile, runner=runner, lock_directory=self.root / "locks")
        self.assertNotIn("useradd", calls)
        self.assertFalse(self.profile.fragment.exists())
        self.assertFalse(self.profile.keys.exists())


if __name__ == "__main__":
    unittest.main()
