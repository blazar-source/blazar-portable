# Scoped server policy for automatic tunnel recovery

## The server's part of the failure

A Windows process or an open TCP port does not establish that an SSH reverse
forward can exchange authenticated application data. After a blackholed
connection, the old sshd connection can continue holding its remote listeners.
A new SSH connection then correctly fails its reverse binds.

The product uses two complementary mechanisms. The Windows supervisor checks a
fresh HMAC-v1 Agent `/health` response through the same SSH connection's local
and reverse forwards. OpenSSH on the server checks whether the SSH peer still
responds to encrypted `ClientAlive` requests. The server closes an abandoned
connection and releases its forwarding resources. The supervisor can then bind
again. Neither mechanism identifies a process for termination by port number.

The server policy deliberately uses mature `ClientAliveInterval` and
`ClientAliveCountMax`, not `ChannelTimeout` or `UnusedConnectionTimeout`. A
healthy `ssh -N` connection may have listeners without an active application
channel. Channel inactivity must not be used to discard that connection.
`TCPKeepAlive` is inherited from the administrator's global policy; it is not a
valid Match-block setting on the tested OpenSSH version and is not required
for the encrypted ClientAlive checks.

## Exact forward contract

For a profile whose remote Agent port is `7000`, the Windows SSH process carries:

```text
-R 127.0.0.1:7000:127.0.0.1:<local-agent-port>
-L 127.0.0.1:<temporary-local-probe-port>:127.0.0.1:7000
```

The same process may carry the profile's other explicitly configured reverse
forwards. Windows sends a fresh signed request into its temporary local probe
port. The complete path is Windows -> SSH -> VPS loopback -> reverse SSH ->
Windows Agent. The existing Agent channel verifier checks the signed response,
nonce and epoch. A generic HTTP 401, an SSH process or a listening port is not
accepted as this health proof. The HMAC secret stays in the existing Windows
runtime; the server configuration contains only an SSH public key.

The server permits both forward directions, but constrains local forwarding to
the exact remote Agent destination with `PermitOpen`. `PermitListen` constrains
reverse binds to the listed loopback ports. The selected key repeats those
restrictions and disables shell/command, PTY, agent and X11 access. Host-key
checking remains strict on Windows. No remote helper command or extra server
daemon is introduced.

Names and port numbers are profile data, not built-in personal values. Each
installation/profile uses a dedicated server principal. A shared legacy
`tunneld` account can also serve AM02 or another project; it is not silently
adopted, expanded or given a new ForceCommand by this installer.

## Owner-root server installer

The shared main and Portable payload includes:

- `installers/tunnel_server.py` and `installers/install-tunnel-server.py`
- `templates/tunnel-server.example.json`
- the Windows supervisor and its independent profile configuration

The existing ordinary server installer remains a user-space installer. This
separate, explicit server action requires root for its dedicated system account,
root-managed authorized key, sshd drop-in and reload. It never restarts sshd,
kills an SSH session, changes firewall/VPN configuration, or edits another
principal's authorized keys.

First inspect an existing legacy principal without changing it:

```sh
sudo python3 installers/install-tunnel-server.py audit \
  --user tunneld --remote-ports 2222 7000 --probe-remote-port 7000
```

Audit reports selected effective sshd policy and read-only listener evidence.
It does not claim to have verified per-key restrictions or authenticate a live
Agent connection. The exact authorized-key options require review too: for
example, `permitlisten="localhost:7000"` is not silently assumed equivalent to
the explicit `127.0.0.1` bind used by the supervisor.

For a new dedicated profile, copy the template and set the public key path,
unique account name, ports, paths and ssh service unit for that host. The input
public key must be a single ordinary public-key line, not a private key or an
already option-prefixed authorized_keys line. The invoking owner's protected
input files are accepted under sudo; another user's mutable file is refused.

```sh
sudo python3 installers/install-tunnel-server.py preflight --config /path/to/tunnel-server.json
sudo python3 installers/install-tunnel-server.py apply --config /path/to/tunnel-server.json
```

Preflight creates only a temporary private copy of the sshd Include closure,
retaining native Include/Match boundaries. The native `sshd -t` and `sshd -T`
commands validate the candidate. Relative/recursive or repeated Includes are
refused when their semantics cannot be preserved safely. The intended fragment
must already be covered by one Include path, normally
`/etc/ssh/sshd_config.d/*.conf`; the main configuration is not rewritten.

The candidate must yield the exact loopback forward policy and bounded
keepalives. An earlier Match block that shadows it, an incompatible global
admission policy, an unowned account/file, a symlink, a foreign listener, or a
port reserved by another managed profile stops the operation. Selected unrelated
principals' complete effective policies are compared before and after. Source
hashes and Include membership are checked again before reload, including newly
appearing configuration files. No foreign listener is evicted automatically.

Admission rules remain an administrator decision. `AllowUsers` is accepted only
when it explicitly lists the new account; unsupported patterns require review.
Any `AllowGroups` or `DenyGroups` rule stops provisioning with
`group_admission_policy_requires_operator_review`. A username is not treated as
proof of group membership, and the installer does not modify group admission.
The native effective-config checks use a loopback connection context. Hosts
with source-address/host-dependent Match rules must also review the real
Windows peer's effective context; the later live signed roundtrip is required.

Apply creates a dedicated `blazar-*` system account with a nologin shell and
disabled password authentication, writes only that profile's managed files,
validates the real configuration, and calls `systemctl reload` on the explicitly
selected SSH unit. It records exact ownership and content hashes. An update of
an existing managed profile must match that receipt. A failed reload restores
the exact prior owned files; concurrent operator changes are not overwritten.
If a newly created account remains after an initial installation failure, the
error reports its observed UID and transaction path. A durable
`backups/<profile>-<timestamp>-<id>/transaction.json` exists **before** `useradd`.
It records the last attempted phase, whether account creation was confirmed,
the observed UID and the rollback outcome. A timeout after `useradd` created the
account is therefore recorded even if the command did not report success.
Account creation and all later writes are inside the rollback boundary. If
the initial transaction receipt cannot be saved, `useradd` is not invoked.

The installer never runs `userdel` and never silently adopts a leftover account
on retry. For an interrupted first install, preserve its backup/transaction
receipt, compare the exact UID and account attributes using `getent passwd`
and `id`, check for processes/connections under that exact UID, and verify the
profile files match the recorded rollback outcome. An administrator may remove
only the confirmed, newly created, dormant account with `userdel <exact-name>`
without `--force` or `--remove`, then rerun preflight/apply. Keep the original
receipt for the audit trail. If UID ownership or file restoration is uncertain,
leave the account in place for explicit review. Existing managed profiles
retain their original receipt after a successful rollback and can be retried
after the reported cause is corrected.

## Initial migration and recovery bounds

A reload applies the new policy to **new SSH connections**. Existing sessions
keep the policy under which they were accepted. This change cannot retroactively
repair a previously orphaned connection that had no effective keepalive.

Initial migration uses an independent administrative connection. When the
legacy profile still occupies the final ports, stage the dedicated principal
on a separate set of verified-free, reserved loopback ports. Map the staged
remote Agent port to the same local Agent, configure the local health forward
for that staged port, and prove a fresh signed roundtrip with the new supervisor
and host pin while the legacy tunnel keeps running. The installer does not
temporarily authorize somebody else's occupied ports.

After the staged channel passes, perform a coordinated cutover of this exact
profile: stop its healthy legacy controller/SSH child, verify the final ports
are free, stop the staged test controller, update the managed dedicated profile
to the final port set, and run preflight/apply plus the new final Windows profile.
Verify a fresh signed roundtrip and the product's authenticated MCP checks.
Preserve the old profile until acceptance so its configuration can be restored
through the independent administrative connection if necessary.

If a legacy listener is already stale, identify its exact connection and arrange
an explicit maintenance action. The installer reports the collision and does
not guess a PID or kill a whole username. AM02, Android and VPN sessions remain
outside that action. This initial migration is separate from subsequent
automatic recovery, which uses the new per-connection policy without operator
intervention.

The normal server policy is interval 20 seconds, count 3: nominally about 60
seconds to detect an unresponsive SSH peer after it stops answering. This is
not a universal hard deadline. Scheduling, traffic, TCP state and the client's
backoff affect the complete recovery time. A responsive SSH peer with a broken
forwarded application is detected by the Windows signed roundtrip, not by
ClientAlive alone. A locally unhealthy Agent is reported separately so the
supervisor does not claim that reconnecting SSH repaired the application.

## Evidence and repeatable tests

On 27 November 2026 **15 isolated Linux tests passed** with **OpenSSH 10.0p2,
Debian-7+deb13u4, OpenSSL 3.5.9**. The native parser verified the policy, Match
shadowing/admission failures, unrelated-user isolation, invalid input/Includes,
shared-account refusal, port collisions/reservations, concurrent Include changes
and exact file restoration after injected service reload failure. Additional
faults cover a partially successful `useradd`, durable failure reporting,
receipt-write failure before account creation, and group-admission refusal.
The root,
account-creation and service calls in the transaction test are simulated; real
temporary files and native sshd parsing remain in that test.

```sh
python3 -m unittest discover -s tests -p test_tunnel_server.py -v
python3 tools/smoke_tunnel_server.py
```

The native fault fixture launches an unprivileged sshd on an ephemeral loopback
port, generates temporary keys and exact host pins, and starts two independent
SSH connections. It blackholes both directions for one connection while leaving
the client process and TCP sockets alive. With a scaled **1 second / count 2**
server keepalive, the observed abandoned reverse listener release was **2.948
seconds** in the first accepted run. An unrelated tunnel passed **24** fresh
signed probes during that interval. A replacement connection rebound the same
remote port and passed a fresh signed roundtrip. A duplicate remote bind and an
attempt to use one key for the other profile's destination were refused.

The fixture's standalone HTTP nonce/HMAC service is synthetic. Import
`OpenSSHFixture(agent_port=...)` to run the same SSH faults against the real
BLAZAR Agent HMAC client in the supervisor integration suite. Temporary processes
are cleaned up by the exact handles returned at creation, not by names or PID
files. No live interface, firewall, server account, VPS or user SSH connection is
modified. Machine-readable results are in
`docs/evidence/TUNNEL_SERVER_RECOVERY_2026-11-27.json`.

A target host must still pass its own effective-config preflight, and its real
signed roundtrip must be accepted after migration. The Linux fixture does not
claim that a Windows network adapter was physically switched or that a real
machine was put to sleep.

## Primary references

- https://man.openbsd.org/sshd_config — ClientAliveInterval/CountMax, Match,
  AllowTcpForwarding, PermitOpen, PermitListen and Include semantics.
- https://man.openbsd.org/sshd — per-connection sshd processes, -t/-T checks,
  SIGHUP reload and authorized_keys options.

## Ubuntu lock-directory compatibility

The root-owned installer lock uses /run/blazar-tunnel-lock. On Ubuntu,
the shared /run/lock directory can be mode 01777; it is deliberately not
accepted as a trusted managed directory. Do not change system-directory
permissions. The dedicated path is recreated as needed after reboot.

A host without any active sshd Include requires an explicit administrator
migration. Stage the exact managed fragment Include (not a blanket wildcard),
validate native sshd syntax and compare all unrelated effective policies,
back up the original main configuration, and retain rollback. Do not silently
activate unrelated dormant drop-ins.
