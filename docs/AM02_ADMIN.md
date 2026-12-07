# Optional AM02 administrative access (1.0.0)

Default: disabled. The ordinary Linux Agent and its systemd unit, including
NoNewPrivileges, are unchanged. The only additional Agent route is POST /admin,
protected by the existing authenticated HMAC channel. It relays an opaque signed
envelope over a Unix-domain socket, verifies the root peer, and cannot sign.

## Trust and enrollment

The root broker is a separate, owner-installed systemd service. It accepts
only the configured owner's local UID and a fresh Ed25519 SSH signature from
the explicitly enrolled Bridge key. The public key is installed under /etc;
the private signing key stays on the authenticated Bridge host, in its private
secrets directory, owned by the Bridge service user (0600). Do not reuse a VPN,
SSH-login or Agent pairing key. Never print or send private keys or sudo passwords.

The Bridge's existing operator authorization is also required. Enabling this
module delegates FULL ROOT administrative authority to the configured Bridge's
authenticated operator clients; do not grant operator access to untrusted
clients. Ordinary AM02 shell code does not receive the signing key. This is
not a shell sandbox or a restricted package-management allowlist. Root commands
can change the system, including its security configuration; audit records are
not tamper-proof against an already authorized root command.

Use OpenSSH 8.2+ with ssh-keygen -Y sign/verify. One unique signing key per
installation. On the Bridge host, as its service account, in its protected
secrets directory, generate a dedicated unencrypted signing key:
    ssh-keygen -q -t ed25519 -N '' -f am02-admin-signing
Retain the private file locally (0600); transfer only am02-admin-signing.pub.
For two Bridge transports on the same owner host, securely provision the same
dedicated key into both private service secrets directories. No key belongs
in a distribution archive. Do not enroll an old or shared key silently.

On AM02, as the local owner, use the reviewed release and the approved public
key file:
    sudo /usr/bin/python3 -I -S -B installers/install-am02-admin.py enable --public-key /absolute/path/am02-admin-signing.pub
The installer verifies the broker bytes against its embedded hash and installs
only /opt/blazar-am02-admin, /etc/blazar-am02-admin, its root-only journal in
/var/lib/blazar-am02-admin and the dedicated unit blazar-am02-admin.service.
The password is entered locally in the user's sudo prompt. No sudoers change,
existing user-service edit, public network listener, or tunnel modification.
The root installer must be invoked through the owner's independent local terminal,
not the restricted Agent. Verify the package manifest and provenance before sudo.
Use a reviewed upgrade of the unprivileged Agent and both Bridge transports to
make the new route/tool available. Older Agents fail closed.

## MCP usage

am02_sudo_exec supports:
- action=probe: enrolled service and execution UID; no shell command.
- action=exec: start an operation with a stable job_id; wait briefly for result.
- action=start: start a long command immediately; timeout_s from 1 to 86400.
- action=status / logs / cancel: same job_id.
- action=list: latest 100 records, total count, no command text.

Example arguments: {"command":"id -u","job_id":"admin-acceptance-id","timeout_s":10}.
Default working directory is /; cwd may be an absolute Linux path. The command
is executed by noninteractive Bash with root rights. A successful command returns
state, exit_code, stdout, stderr, and result_verified. A command returning
nonzero is an execution result, not a request replay. Long jobs keep running
through an Agent or MCP connection interruption. Never repeat an uncertain
command under a new ID: inspect status/logs and actual side effects.

The journal reserves IDs durably before spawn and stores input, state, output,
time and authenticated principal in root-private files. A reused ID never
re-executes, conflicting input is rejected. If the broker itself crashes, an
unfinished record is unknown, not automatically replayed. Output is bounded to
1 MiB per stream on disk and 40,000 bytes per stream per response, with truncation
flags. Two commands may run concurrently; no automatic deletion of history.
Cancel/timeout terminates the owned command process group, not independent
systemd services deliberately launched by an administrative command. It does
not reverse side effects (e.g. package installation). Journal requires disk space.

## Disable

From the local owner terminal:
    sudo /usr/bin/python3 -I -S -B installers/install-am02-admin.py disable

This sets the root policy disabled, disables and stops its service, and preserves
the journal. The owner can also use systemctl disable --now blazar-am02-admin.service
to stop the service independently. Running privileged operations can have
already changed the system; stopping a service is not transaction rollback.
The ordinary Agent and MCP tools continue working. Remove or revoke the dedicated
signing key on the Bridge host when retiring enrollment.

## Tests

On Linux with native OpenSSH:
    python3 -B -m unittest discover -s tests -p test_am02_admin.py -v

The fixture runs an actual Unix socket, native cryptographic signatures, and
real harmless commands under the test user's UID. It does not install a live
root unit or modify the host's packages, networking or services. Root service
activation and an authorized UID=0 probe are separate deployment acceptance.

The focused source kit is built with tools/build_am02_admin.py. The historical
99-tool Bridge patch in the older full-computer builder is retained only for
legacy ordinary Agent compatibility, not as an administrative Gateway update.
The reviewed legacy owner-only secure-stdio patch additionally requires the
private service-owned am02-admin-stdio-owner.json grant. It is not enabled
implicitly when the tool is registered. HTTP uses the existing role adapter.

## Candidate acceptance, 2026-11-27

Both focused candidate archives were transferred to the owner's AM02 and
verified against the original SHA-256 and internal manifests. Native test
discovery on the extracted Personal kit passed 104/104 (53.291 seconds);
Portable passed 70/70 (42.113 seconds). Each included 15 new administrative
tests. The test executor was ordinary UID 1000, with real OpenSSH signatures,
a disposable Unix socket and harmless shell jobs. No root service was
installed or enabled. Existing live Agent and tunnel remained active.

Offline import of the candidate Gateway and secure-stdio source against the
actual deployed SDK and service-user environments proved 179 -> 180 tools,
exact equality of all previous tool contracts and parity of the two new
catalogs. This was read-only; live source, authorization and services were
not changed. The legacy stdio grant remains opt-in and must not be installed
until the owner-only transport is verified. The signing key and root policy
must be explicitly enrolled before live use. No UID=0 acceptance has yet
been performed, and this source kit is not a frozen desktop release.

Tested candidate archive SHA-256:
- Personal: f653fc7299333b9e611c30912503fc06031f51bb1444b55abbb21345ccd628f1
- Portable: 856b4a6d217748f964824fd299fc810f1f9bf0d59a5c3df1adfad40461deef34

These candidates were built before commit; the final committed kits are
rebuilt from the recorded revision and differ in provenance/docs only.
