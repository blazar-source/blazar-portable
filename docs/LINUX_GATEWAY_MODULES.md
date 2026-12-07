# Linux Agent and HTTPS Gateway - local transport alpha

Two independently selectable embedded adapters in the shared module manager.
They are not a new deployment of the production BLAZAR Agent or VPS.

## Linux peer

Use the existing reviewed Linux Agent distribution and its installation guide
(setup/LINUX-AGENT.md). Configure a protected SSH tunnel separately; the
Portable adapter only connects to its explicit 127.0.0.1 port. HMAC v1 authenticates
each request and response, checks the Linux peer identity in the same epoch,
and never negotiates down to legacy Bearer or automatically replays mutations.
HMAC is authentication, not encryption: the external SSH/TLS tunnel is mandatory
when the peer is on another computer.

First save a Core configuration. Import a private pairing file locally:
    python -m portable --config PATH pair-linux --from PRIVATE_FILE --confirm PAIR-LINUX

Do not paste its contents into a chat, CLI argument, or graphical wizard.
The import creates a new private file and refuses replacement. Then select
Linux Agent, its tunnel port and dedicated remote project folders in the wizard.
The Agent separately enforces its own workspace policy. Explicit terminal
permission is off by default. With it enabled Bash jobs run with the Linux
owner's rights, not a sandbox; use only trusted commands.
Eight tools cover health, list/read/info/write, job start/status/logs. Stable
caller job IDs are deterministically namespaced to the enrolled configuration.
A lost response to a mutation is not safe to retry blindly. Disabling the
module denies subsequent calls; it does not cancel previously submitted jobs.
No automatic remote Agent installation, SSH configuration or service changes.
Existing Agent retains its own fuller Git, PTY and job API.

## Authenticated Gateway

Save a Core configuration first. Create the initial local client:
    python -m portable --config PATH gateway-init CLIENT --role viewer --confirm MANAGE-GATEWAY-CLIENT

The returned credential_file is a private local file, never the actual token.
Give the intended client its token through an authorized secure channel.
Add/revoke clients via gateway-add-client CLIENT --role operator or
gateway-revoke-client CLIENT (both require --confirm MANAGE-GATEWAY-CLIENT).
Each client has a separate key; the registry contains SHA-256 hashes.
Revocation disables future requests without restarting the service.
Select Gateway in the wizard and choose the loopback port and optionally the
exact public HTTPS URL. Then launch locally:
    python -m portable --config PATH gateway

Frozen builds support the same arguments. No service or system listener is
installed; the process binds 127.0.0.1 only. No TLS certificate, public DNS,
reverse proxy, OAuth or VPS deployment is performed automatically. To expose
it outside the host, the owner must configure an existing HTTPS reverse proxy
with the approved Host and valid TLS, and verify it independently. Clients
must support a Bearer header; OAuth-only clients are not accepted by this
transport yet. No public availability claim follows from a successful local test.

Initial HTTP scope: Core, Diagnostics, Gateway status, explicitly selected
Linux Agent. Local Windows desktop/files/audio/mail modules are intentionally
not exposed in this alpha. The viewer can call status/diagnostic tools, not
file reads, writes or job tools; operator may call the enrolled Linux tools.
A configuration change denies further HTTP requests until a deliberate restart.
Audit stores decisions and tool names, not arguments, credentials or output.
Client revocation and module disable do not roll back in-flight operations.
Owner-local credential storage is not protection against an already privileged
same-user process. Individual embedded modules use application repair;
disabling does not delete external programs, peer pairing or client data.
A dedicated profile removal and full installer workflow remain future work.

## Acceptance scope, 2026-11-26

Three integration tests pass against a disposable signed synthetic peer,
including identity mismatch, workspace/terminal denial, stable job mapping,
authenticated HTTP, invalid host refusal, role separation, client revocation,
and no credential or payload in audit. Actual source and frozen Windows SDK
HTTP process tests pass with the same signed fixture. No actual native Linux
filesystem/job behavior or real SSH tunnel was exercised by these new adapter
tests. AM02 returned "job history limit reached; owner archival required";
its history, services and data were not changed. Independent native Linux
peer, new device onboarding, real HTTPS/VPS and cloud-client acceptance are
still pending. This is transport alpha, not a public release.

Regression receipt: portable-linux-gateway-frozen-20261126-01 exit 0.
Portable regression: 63 tests, 60 passed, 3 skipped. Additional legacy
Gateway suite on Windows: 12 tests, 5 passed, 1 failed, 6 errors; the failures
involve the existing Linux-only fcntl dependency and Windows symlink
privileges. Native Linux regression remains required; no full-suite PASS
is claimed.
