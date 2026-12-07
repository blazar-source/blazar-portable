"""Scoped OpenSSH server provisioning for BLAZAR self-healing tunnels.

No daemon, remote command, PID killing, global policy edit or sshd restart.
Existing unmanaged accounts (including shared ``tunneld``) are audit-only.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import fnmatch
import glob
import hashlib
import json
import os
from pathlib import Path
try:
    import pwd
except ImportError:  # Shared release can be inspected/compiled on Windows.
    pwd = None
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import uuid


class TunnelServerError(ValueError):
    pass


def fail(code: str) -> None:
    raise TunnelServerError(code)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def regular(path: Path, *, root_owned: bool = True, limit: int = 1_000_000) -> bytes:
    """No symlink traversal or writable control files, including their parents."""
    for item in [path, *path.parents]:
        st = item.lstat()
        if stat.S_ISLNK(st.st_mode):
            fail("symlink_control_path")
        if root_owned and (st.st_uid != 0 or st.st_mode & 0o022):
            fail("untrusted_control_path")
    st = path.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
        fail("invalid_control_file")
    return path.read_bytes()


def absent_or_regular(path: Path, *, root_owned: bool = True) -> bytes | None:
    if not os.path.lexists(path):
        return None
    return regular(path, root_owned=root_owned)


def future_path(path: Path, *, root_owned: bool = True) -> None:
    for item in [path, *path.parents]:
        if not os.path.lexists(item): continue
        st = item.lstat()
        if stat.S_ISLNK(st.st_mode) or (root_owned and (st.st_uid != 0 or st.st_mode & 0o022)):
            fail("unsafe_future_control_path")
        if item != path and not stat.S_ISDIR(st.st_mode):
            fail("control_parent_not_directory")


def public_input(path: Path, limit: int = 1_000_000) -> bytes:
    """Accept the invoking owner's input, not another account's mutable file."""
    owners = {0, os.getuid()}
    if os.geteuid() == 0 and os.environ.get("SUDO_UID", "").isdigit():
        owners.add(int(os.environ["SUDO_UID"]))
    for item in [path, *path.parents]:
        st = item.lstat()
        sticky_system_directory = stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and st.st_mode & stat.S_ISVTX
        if stat.S_ISLNK(st.st_mode) or st.st_uid not in owners or (st.st_mode & 0o022 and not sticky_system_directory):
            fail("untrusted_owner_input")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in owners or st.st_mode & 0o022 or st.st_size > limit:
            fail("untrusted_owner_input")
        body = stream.read(limit + 1)
        if len(body) > limit: fail("owner_input_too_large")
        return body


def public_key(value: bytes) -> tuple[str, str]:
    try:
        fields = value.decode("ascii").strip().split()
        if len(fields) < 2 or fields[0] not in {"ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"}:
            fail("unsupported_public_key")
        raw = base64.b64decode(fields[1], validate=True)
        n = int.from_bytes(raw[:4], "big")
        if not 0 < n < 128 or raw[4:4+n].decode("ascii") != fields[0] or len(raw) < n + 12:
            fail("invalid_public_key")
        if len(value) > 8192 or b"\n" in value.rstrip(b"\r\n") or b"\r" in value.rstrip(b"\r\n"):
            fail("invalid_public_key")
        canonical = fields[0] + " " + fields[1]
    except (UnicodeError, ValueError, IndexError):
        fail("invalid_public_key")
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
    return canonical, fingerprint


def port(value: object) -> int:
    if type(value) is not int or not 1024 <= value <= 65535:
        fail("invalid_unprivileged_port")
    return value


def absolute(value: object) -> Path:
    if not isinstance(value, str) or not value.startswith("/") or any(c.isspace() or c in "\x00\"%" for c in value):
        fail("invalid_absolute_path")
    p = Path(value)
    if ".." in p.parts or str(p) != value.rstrip("/"):
        fail("invalid_absolute_path")
    return p


@dataclass(frozen=True)
class Profile:
    profile_id: str
    user: str
    key_file: Path
    remote_ports: tuple[int, ...]
    probe_remote_port: int
    interval: int = 20
    count: int = 3
    sshd_config: Path = Path("/etc/ssh/sshd_config")
    fragment_dir: Path = Path("/etc/ssh/sshd_config.d")
    managed_dir: Path = Path("/etc/blazar-tunnel")
    sshd_binary: str = "/usr/sbin/sshd"
    ssh_service: str = "ssh.service"
    audit_users: tuple[str, ...] = ("root", "nobody", "tunneld")

    @property
    def fragment(self) -> Path:
        return self.fragment_dir / ("60-blazar-tunnel-" + self.profile_id + ".conf")

    @property
    def keys(self) -> Path:
        return self.managed_dir / "keys" / (self.profile_id + ".pub")

    @property
    def receipt(self) -> Path:
        return self.managed_dir / "profiles" / (self.profile_id + ".json")


def parse_profile(value: object) -> Profile:
    allowed = {"schema_version", "profile_id", "user", "public_key_file", "remote_ports", "probe_remote_port", "keepalive_interval_s", "keepalive_count", "sshd_config", "fragment_dir", "managed_dir", "sshd_binary", "ssh_service", "audit_users"}
    if not isinstance(value, dict) or set(value) - allowed or value.get("schema_version") != 1:
        fail("invalid_profile_schema")
    name, user = value.get("profile_id"), value.get("user")
    if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", name):
        fail("invalid_profile_id")
    if not isinstance(user, str) or not re.fullmatch(r"blazar-[a-z0-9][a-z0-9-]{0,23}", user):
        fail("dedicated_blazar_user_required")
    ports = value.get("remote_ports")
    if not isinstance(ports, list) or not 1 <= len(ports) <= 16 or any(type(x) is not int for x in ports) or len(ports) != len(set(ports)):
        fail("invalid_remote_ports")
    ports = tuple(sorted(port(p) for p in ports))
    probe = port(value.get("probe_remote_port"))
    if probe not in ports:
        fail("probe_must_be_existing_reverse_forward")
    interval, count = value.get("keepalive_interval_s", 20), value.get("keepalive_count", 3)
    if type(interval) is not int or not 5 <= interval <= 30 or type(count) is not int or not 1 <= count <= 3 or interval * count > 90:
        fail("invalid_keepalive_budget")
    users = value.get("audit_users", ["root", "nobody", "tunneld"])
    if not isinstance(users, list) or not 1 <= len(users) <= 16 or any(not isinstance(u, str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", u) or u == user for u in users):
        fail("invalid_isolation_audit_users")
    service = value.get("ssh_service", "ssh.service")
    if not isinstance(service, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}\.service", service):
        fail("invalid_ssh_service")
    return Profile(name, user, absolute(value.get("public_key_file")), ports, probe, interval, count,
                   absolute(value.get("sshd_config", "/etc/ssh/sshd_config")), absolute(value.get("fragment_dir", "/etc/ssh/sshd_config.d")),
                   absolute(value.get("managed_dir", "/etc/blazar-tunnel")), str(absolute(value.get("sshd_binary", "/usr/sbin/sshd"))), service, tuple(users))


def render_fragment(p: Profile) -> bytes:
    # sshd preserves the caller's Match context across Include file boundaries.
    lines = ["# Managed BLAZAR tunnel profile: " + p.profile_id,
             "# Only this dedicated account; no ChannelTimeout/UnusedConnectionTimeout.",
             "Match User " + p.user,
             "    ClientAliveInterval " + str(p.interval), "    ClientAliveCountMax " + str(p.count),
             "    AllowTcpForwarding yes", "    GatewayPorts no",
             "    PermitOpen 127.0.0.1:" + str(p.probe_remote_port),
             "    PermitListen " + " ".join("127.0.0.1:" + str(x) for x in p.remote_ports),
             "    AllowStreamLocalForwarding no", "    AllowAgentForwarding no", "    X11Forwarding no",
             "    PermitTTY no", "    PermitUserRC no", "    ForceCommand /bin/false",
             "    PasswordAuthentication no", "    KbdInteractiveAuthentication no", "    PubkeyAuthentication yes",
             "    AuthenticationMethods publickey", "    AuthorizedKeysCommand none",
             '    AuthorizedKeysFile "' + str(p.keys) + '"', "Match all", ""]
    return "\n".join(lines).encode()


def render_keys(p: Profile, key: str) -> bytes:
    options = ["restrict", "port-forwarding", 'command="/bin/false"',
               'permitopen="127.0.0.1:' + str(p.probe_remote_port) + '"']
    options += ['permitlisten="127.0.0.1:' + str(x) + '"' for x in p.remote_ports]
    return (",".join(options) + " " + key + " blazar:" + p.profile_id + "\n").encode()


def run(args: list[str], timeout: int = 15) -> str:
    try:
        r = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        fail("command_failed_or_timed_out:" + Path(args[0]).name)
    if r.returncode:
        # Never return arbitrary config diagnostics, which may contain secrets.
        fail("command_failed:" + Path(args[0]).name + ":" + str(r.returncode))
    return r.stdout.decode("utf-8", "strict")


def effective(binary: str, config: Path, user: str, runner=run) -> dict[str, str]:
    text = runner([binary, "-T", "-f", str(config), "-C", "user=" + user + ",host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22"])
    return dict(line.split(" ", 1) for line in text.splitlines() if " " in line)


def validate_effective(p: Profile, values: dict[str, str]) -> None:
    exact = {"allowtcpforwarding": "yes", "gatewayports": "no", "allowstreamlocalforwarding": "no", "allowagentforwarding": "no", "x11forwarding": "no", "permittty": "no", "permituserrc": "no", "forcecommand": "/bin/false", "passwordauthentication": "no", "kbdinteractiveauthentication": "no", "pubkeyauthentication": "yes", "authenticationmethods": "publickey", "authorizedkeyscommand": "none", "authorizedkeysfile": str(p.keys)}
    if any(values.get(k) != v for k, v in exact.items()):
        fail("effective_policy_shadowed_or_unsupported")
    if values.get("permitopen", "").split() != ["127.0.0.1:" + str(p.probe_remote_port)] or set(values.get("permitlisten", "").split()) != {"127.0.0.1:" + str(x) for x in p.remote_ports}:
        fail("effective_forward_policy_mismatch")
    try:
        interval, count = int(values["clientaliveinterval"]), int(values["clientalivecountmax"])
    except (KeyError, ValueError):
        fail("effective_keepalive_unavailable")
    if not 0 < interval <= p.interval or not 0 < count <= p.count:
        fail("effective_keepalive_not_bounded")
    # Existing admission restrictions belong to the administrator, not this installer.
    # Group admission cannot be inferred from a username (especially for a
    # not-yet-created account). Do not silently create memberships or relax it.
    if values.get("allowgroups") or values.get("denygroups"):
        fail("group_admission_policy_requires_operator_review")
    for name in ("allowusers",):
        if values.get(name) and p.user not in values[name].split():
            fail("existing_admission_policy_requires_review:" + name)
    for name in ("denyusers",):
        if any(fnmatch.fnmatchcase(p.user, word.split("@", 1)[0]) for word in values.get(name, "").split()):
            fail("existing_admission_policy_denies_profile:" + name)


def pattern_matches(path: Path, pattern: str) -> bool:
    parts, patterns = path.parts, Path(pattern).parts
    return len(parts) == len(patterns) and all(fnmatch.fnmatchcase(a, b) for a, b in zip(parts, patterns))


@contextmanager
def candidate_config(p: Profile, *, root_owned: bool = True):
    """Clone Include closure, retaining native Include/Match boundaries.

    No production file is written. Native sshd parses the cloned configuration.
    Relative Include patterns are refused instead of guessing compiled SSHDIR.
    """
    with tempfile.TemporaryDirectory(prefix="blazar-sshd-preflight-") as temp:
        base, snapshots, inventory, clones, injecting = Path(temp), {}, {}, {}, 0
        def clone(path: Path, stack: tuple[Path, ...] = ()) -> Path:
            nonlocal injecting
            if path in stack or len(stack) > 16 or len(clones) > 128:
                fail("sshd_include_cycle_or_limit")
            if path in clones:
                fail("duplicate_sshd_include_requires_review")
            body = regular(path, root_owned=root_owned) if path != p.fragment else absent_or_regular(path, root_owned=root_owned)
            snapshots[str(path)] = None if body is None else digest(body)
            output = base / (str(len(clones)).zfill(4) + ".conf")
            clones[path] = output
            if path == p.fragment:
                injecting += 1
                output.write_bytes(render_fragment(p)); output.chmod(0o600)
                return output
            lines = []
            for line in body.decode("utf-8").splitlines():
                try:
                    fields = shlex.split(line, comments=True, posix=True)
                except ValueError:
                    fail("sshd_config_parse_failed")
                if not fields or fields[0].lower() != "include":
                    lines.append(line); continue
                if len(fields) < 2:
                    fail("empty_sshd_include")
                selected = []
                for pattern in fields[1:]:
                    if not pattern.startswith("/") or "**" in pattern or "\n" in pattern:
                        fail("unsupported_relative_or_recursive_include")
                    paths = sorted(Path(x) for x in glob.glob(pattern))
                    inventory[pattern] = [str(x) for x in paths]
                    if pattern_matches(p.fragment, pattern) and p.fragment not in paths:
                        paths.append(p.fragment); paths.sort()
                    selected.extend(clone(item, (*stack, path)) for item in paths)
                # An unmatched Include is a native no-op, preserve that behavior.
                lines.append("Include " + " ".join('"' + str(x) + '"' for x in selected) if selected else "# Empty Include")
            output.write_text("\n".join(lines) + "\n", encoding="utf-8"); output.chmod(0o600)
            return output
        main = clone(p.sshd_config)
        if injecting != 1:
            fail("managed_fragment_not_included_exactly_once")
        yield main, snapshots, inventory


def listening_ports(ports: tuple[int, ...]) -> list[dict]:
    """Read-only collision evidence; never decide to kill a PID from a port."""
    found = []
    for filename, version in (("/proc/net/tcp", 4), ("/proc/net/tcp6", 6)):
        try:
            rows = Path(filename).read_text().splitlines()[1:]
        except OSError:
            continue
        for row in rows:
            fields = row.split()
            if len(fields) < 10 or fields[3] != "0A":
                continue
            address, number = fields[1].split(":")
            number = int(number, 16)
            if number in ports:
                found.append({"port": number, "ip_version": version, "kernel_address": address,
                              "uid": int(fields[7]), "socket_inode": fields[9]})
    return found


def managed_state(p: Profile, *, root_owned: bool = True) -> dict | None:
    raw = absent_or_regular(p.receipt, root_owned=root_owned)
    if raw is None:
        return None
    try:
        state = json.loads(raw)
    except ValueError:
        fail("managed_receipt_invalid")
    if state.get("schema_version") != 1 or state.get("profile_id") != p.profile_id or state.get("user") != p.user:
        fail("managed_receipt_identity_mismatch")
    for name, path in (("fragment", p.fragment), ("keys", p.keys)):
        body = regular(path, root_owned=root_owned)
        if state.get(name + "_sha256") != digest(body):
            fail("managed_file_drift:" + name)
    return state


def reserved_ports(p: Profile, *, root_owned: bool = True) -> None:
    directory = p.managed_dir / "profiles"
    if not directory.exists(): return
    for filename in directory.glob("*.json"):
        if filename == p.receipt: continue
        try:
            value = json.loads(regular(filename, root_owned=root_owned))
            other = value["remote_ports"]
            if value.get("schema_version") != 1 or not isinstance(other, list) or any(type(x) is not int for x in other):
                fail("invalid_existing_profile_reservation")
        except (ValueError, KeyError):
            fail("invalid_existing_profile_reservation")
        if set(other) & set(p.remote_ports) or value.get("user") == p.user:
            fail("another_profile_reserves_user_or_ports")


def preflight(p: Profile, *, root_owned: bool = True, runner=run, lookup=None, ports_reader=listening_ports) -> dict:
    if pwd is None or not sys.platform.startswith("linux"): fail("server_policy_requires_linux")
    lookup = lookup or pwd.getpwnam
    for path in (p.fragment, p.keys, p.receipt): future_path(path, root_owned=root_owned)
    key_bytes = public_input(p.key_file) if root_owned else regular(p.key_file, root_owned=False, limit=8192)
    key, fingerprint = public_key(key_bytes)
    runner(["ssh-keygen", "-l", "-E", "sha256", "-f", str(p.key_file)])
    state = managed_state(p, root_owned=root_owned)
    reserved_ports(p, root_owned=root_owned)
    try:
        account = lookup(p.user)
    except KeyError:
        account = None
    if account is not None and state is None:
        fail("existing_unmanaged_or_shared_user_audit_only")
    if state is not None and (account is None or account.pw_uid != state.get("uid")):
        fail("managed_account_identity_drift")
    if state is None and (os.path.lexists(p.fragment) or os.path.lexists(p.keys)):
        fail("unowned_target_exists")
    collisions = ports_reader(p.remote_ports)
    # New registrations never take over another process's listener. An existing
    # managed profile may be active, but changing its port set needs an idle cutover.
    if collisions and (state is None or tuple(state.get("remote_ports", ())) != p.remote_ports):
        fail("reverse_port_collision_requires_coordinated_cutover")
    with candidate_config(p, root_owned=root_owned) as (candidate, snapshots, inventory):
        runner([p.sshd_binary, "-t", "-f", str(candidate)])
        policy = effective(p.sshd_binary, candidate, p.user, runner)
        validate_effective(p, policy)
        isolation, isolation_hashes = [], {}
        for user in p.audit_users:
            before, after = effective(p.sshd_binary, p.sshd_config, user, runner), effective(p.sshd_binary, candidate, user, runner)
            if before != after:
                fail("unrelated_principal_policy_changed:" + user)
            isolation.append(user)
            isolation_hashes[user] = digest(json.dumps(before, sort_keys=True).encode())
    return {"ok": True, "mode": "preflight", "profile_id": p.profile_id, "user": p.user,
            "create_dedicated_account": account is None, "public_key_fingerprint": fingerprint,
            "remote_ports": list(p.remote_ports), "probe_remote_port": p.probe_remote_port,
            "fragment": str(p.fragment), "authorized_keys": str(p.keys), "source_snapshot": snapshots,
            "include_inventory": inventory,
            "key_sha256": digest(key_bytes),
            "effective_keepalive": {"interval_s": int(policy["clientaliveinterval"]), "count": int(policy["clientalivecountmax"])},
            "nominal_stale_transport_detection_s": int(policy["clientaliveinterval"]) * int(policy["clientalivecountmax"]),
            "isolation_audit_users": isolation, "isolation_policy_sha256": isolation_hashes, "occupied_owned_ports": collisions,
            "reload_only": p.ssh_service, "existing_sessions_terminated": False,
            "live_signed_roundtrip": "pending Windows supervisor acceptance"}


def verify_sources(p: Profile, plan: dict, *, installed_fragment: bool = False) -> None:
    for filename, expected in plan["source_snapshot"].items():
        body = absent_or_regular(Path(filename))
        if installed_fragment and Path(filename) == p.fragment:
            expected = digest(render_fragment(p))
        if (None if body is None else digest(body)) != expected:
            fail("sshd_source_changed_after_preflight")
    for pattern, original in plan["include_inventory"].items():
        expected = list(original)
        if installed_fragment and pattern_matches(p.fragment, pattern) and str(p.fragment) not in expected:
            expected.append(str(p.fragment)); expected.sort()
        if sorted(glob.glob(pattern)) != expected:
            fail("sshd_include_inventory_changed_after_preflight")


def ensure_directory(path: Path, mode: int) -> None:
    if not path.exists():
        ensure_directory(path.parent, 0o755)
        path.mkdir(mode=mode)
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        fail("unsafe_managed_directory")


def atomic_file(path: Path, data: bytes, mode: int = 0o644) -> None:
    ensure_directory(path.parent, 0o755)
    absent_or_regular(path)
    fd, name = tempfile.mkstemp(prefix=".blazar-", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(directory)
        finally: os.close(directory)
    finally:
        if os.path.exists(name): os.unlink(name)


# /run/lock is a shared sticky directory (01777 on Ubuntu). Do not
# weaken its permissions or relax our managed-directory ownership checks.
def apply_profile(p: Profile, *, runner=run, lock_directory: Path = Path("/run/blazar-tunnel-lock")) -> dict:
    if pwd is None or not sys.platform.startswith("linux"): fail("server_policy_requires_linux")
    if os.geteuid() != 0:
        fail("root_required_for_apply")
    import fcntl
    ensure_directory(lock_directory, 0o755)
    lock = lock_directory / "blazar-tunnel-install.lock"
    if os.path.lexists(lock): regular(lock)
    fd = os.open(lock, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    with os.fdopen(fd, "r+") as holder:
        try: fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: fail("another_tunnel_install_running")
        plan = preflight(p, runner=runner)
        runner(["systemctl", "is-active", "--quiet", p.ssh_service])
        shell = next((str(x) for x in (Path("/usr/sbin/nologin"), Path("/sbin/nologin")) if x.is_file()), None)
        if plan["create_dedicated_account"] and shell is None: fail("nologin_shell_missing")
        # Complete all read-only checks and durable backup before useradd. A
        # partially successful useradd must never become an invisible orphan.
        key_bytes = public_input(p.key_file, limit=8192)
        key, fingerprint = public_key(key_bytes)
        if digest(key_bytes) != plan["key_sha256"]:
            fail("public_key_changed_after_preflight")
        verify_sources(p, plan)
        before = {path: absent_or_regular(path) for path in (p.fragment, p.keys, p.receipt)}
        ensure_directory(p.managed_dir, 0o755)
        backup = p.managed_dir / "backups" / (p.profile_id + "-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8])
        ensure_directory(backup, 0o700)
        for index, (path, body) in enumerate(before.items()):
            if body is not None: atomic_file(backup / (str(index) + "-" + path.name), body, 0o600)
        atomic_file(backup / "before.json", (json.dumps({str(k): None if v is None else digest(v) for k, v in before.items()}, indent=2) + "\n").encode(), 0o600)
        fragment, keys = render_fragment(p), render_keys(p, key)
        transaction_path = backup / "transaction.json"
        transaction = {"schema_version": 1, "profile_id": p.profile_id, "user": p.user,
                       "started_at_utc": datetime.now(timezone.utc).isoformat(),
                       "new_account_planned": plan["create_dedicated_account"],
                       "phase": "prepared", "useradd_attempted": False,
                       "account_creation_confirmed": False, "observed_uid": None,
                       "rollback": "not_needed", "backup": str(backup),
                       "recovery": "Inspect this receipt and docs/TUNNEL_SERVER.md; no automatic account adoption or deletion."}
        def record_transaction():
            atomic_file(transaction_path, (json.dumps(transaction, indent=2) + "\n").encode(), 0o600)
        record_transaction()  # If this fails, no account or sshd file was changed.
        expected_new = {p.keys: keys, p.fragment: fragment}
        reload_attempted, account_created = False, False
        try:
            if plan["create_dedicated_account"]:
                transaction.update(phase="creating_account", useradd_attempted=True)
                record_transaction()
                runner(["useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", shell, "--password", "*", p.user])
                account_created = True
            account = pwd.getpwnam(p.user)
            transaction.update(phase="account_ready", account_creation_confirmed=account_created, observed_uid=account.pw_uid)
            record_transaction()
            verify_sources(p, plan)
            receipt = {"schema_version": 1, "profile_id": p.profile_id, "user": p.user, "uid": account.pw_uid,
                       "public_key_fingerprint": fingerprint, "fragment_sha256": digest(fragment), "keys_sha256": digest(keys),
                       "remote_ports": list(p.remote_ports), "probe_remote_port": p.probe_remote_port,
                       "installed_at_utc": datetime.now(timezone.utc).isoformat(), "backup": str(backup)}
            receipt_bytes = (json.dumps(receipt, indent=2) + "\n").encode()
            expected_new[p.receipt] = receipt_bytes
            transaction.update(phase="writing_profile"); record_transaction()
            atomic_file(p.keys, keys)
            atomic_file(p.fragment, fragment)
            runner([p.sshd_binary, "-t", "-f", str(p.sshd_config)])
            validate_effective(p, effective(p.sshd_binary, p.sshd_config, p.user, runner))
            for user, expected in plan["isolation_policy_sha256"].items():
                if digest(json.dumps(effective(p.sshd_binary, p.sshd_config, user, runner), sort_keys=True).encode()) != expected:
                    fail("unrelated_policy_changed_before_reload")
            verify_sources(p, plan, installed_fragment=True)
            transaction.update(phase="reloading"); record_transaction()
            reload_attempted = True
            runner(["systemctl", "reload", p.ssh_service], timeout=20)
            atomic_file(p.receipt, receipt_bytes, 0o600)
            transaction.update(phase="complete", finished_at_utc=datetime.now(timezone.utc).isoformat())
            record_transaction()
        except Exception as error:
            rollback_ok = True
            try:
                for path, body in before.items():
                    current = absent_or_regular(path)
                    if current != body and current != expected_new.get(path):
                        fail("rollback_target_changed_by_another_operator")
                    if current == body: continue
                    if body is None:
                        if os.path.lexists(path): regular(path); path.unlink()
                    else: atomic_file(path, body, 0o600 if path == p.receipt else 0o644)
                if reload_attempted:
                    verify_sources(p, plan)
                    runner([p.sshd_binary, "-t", "-f", str(p.sshd_config)])
                    runner(["systemctl", "reload", p.ssh_service], timeout=20)
            except Exception:
                rollback_ok = False
            # useradd can time out after creating its account. Record observed
            # state without treating that as permission to delete/adopt it.
            try:
                observed_uid = pwd.getpwnam(p.user).pw_uid
            except KeyError:
                observed_uid = None
            transaction.update(failed_phase=transaction["phase"], phase="failed",
                               observed_uid=observed_uid, account_creation_confirmed=account_created,
                               rollback="restored" if rollback_ok else "requires_operator_review",
                               error=str(error) if isinstance(error, TunnelServerError) else type(error).__name__,
                               finished_at_utc=datetime.now(timezone.utc).isoformat())
            try: record_transaction()
            except Exception: pass  # The durable prepared/last-phase record remains.
            fail("apply_failed_rollback_" + ("restored" if rollback_ok else "requires_operator_review") +
                 ";account_created=" + str(account_created).lower() + ";observed_uid=" + str(observed_uid) +
                 ";transaction=" + str(transaction_path))
        return {"ok": True, "mode": "applied", **receipt, "reload_only": True,
                "existing_sessions_terminated": False, "live_signed_roundtrip": "pending Windows supervisor acceptance"}


def audit(user: str, ports: tuple[int, ...], probe: int, binary: str, config: Path) -> dict:
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user): fail("invalid_audit_user")
    values = effective(binary, config, user)
    selected = {k: values.get(k) for k in ("allowtcpforwarding", "permitopen", "permitlisten", "gatewayports", "clientaliveinterval", "clientalivecountmax", "forcecommand", "authorizedkeysfile", "allowusers", "denyusers", "allowgroups", "denygroups")}
    return {"ok": True, "mode": "audit_only", "user": user, "effective": selected,
            "probe_remote_port": probe, "listeners": listening_ports(ports),
            "authorized_key_options": "not modified; must independently permit exact local health destination",
            "shared_principal": "not automatically adopted or modified", "changes": False}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="BLAZAR scoped SSH recovery policy. No global edits, process kills or restart.")
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("preflight", "apply"):
        command = sub.add_parser(name); command.add_argument("--config", required=True, type=Path)
    command = sub.add_parser("audit")
    command.add_argument("--user", required=True)
    command.add_argument("--remote-ports", nargs="+", type=int, required=True)
    command.add_argument("--probe-remote-port", type=int, required=True)
    command.add_argument("--sshd-binary", default="/usr/sbin/sshd")
    command.add_argument("--sshd-config", type=Path, default=Path("/etc/ssh/sshd_config"))
    args = parser.parse_args(argv)
    try:
        if pwd is None or not sys.platform.startswith("linux"): fail("server_policy_requires_linux")
        if args.mode == "audit":
            result = audit(args.user, tuple(port(x) for x in args.remote_ports), port(args.probe_remote_port), args.sshd_binary, args.sshd_config)
        else:
            profile = parse_profile(json.loads(public_input(args.config.absolute())))
            result = apply_profile(profile) if args.mode == "apply" else preflight(profile)
        print(json.dumps(result, ensure_ascii=False, indent=2)); return 0
    except (TunnelServerError, OSError, ValueError, KeyError) as error:
        print(json.dumps({"ok": False, "mode": args.mode, "error": str(error) if isinstance(error, TunnelServerError) else type(error).__name__})); return 1


if __name__ == "__main__":
    raise SystemExit(main())
