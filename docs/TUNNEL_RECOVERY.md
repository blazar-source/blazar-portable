# Automatic reverse SSH recovery

The supervisor recovers the **configured profile** after lost connectivity, a
dead SSH child, a stalled worker, or a stalled controller. It is the same
stdlib implementation in the main source tree and the frozen portable EXE.
The portable runtime needs Windows OpenSSH, but does not need an installed
Python interpreter, pip, or a Python entry on PATH.

## What proves a working channel

One owned SSH process carries the profile's existing reverse forwards and one
additional loopback local forward. For the Agent forward, the route is:

```mermaid
flowchart TD
    P["Fresh signed health request"] --> L["Windows loopback probe port"]
    L --> V["VPS loopback Agent port"]
    V --> A["Windows Agent /health"]
    A --> S["Verified nonce, signature and Agent epoch"]
```

The local forward and reverse forward run through the **same SSH process**.
The established HMAC v1 client makes a fresh `/health` request with a new nonce
and verifies the response. The Agent secret stays in its existing private
pairing file; it is never sent as a bearer token, passed in a process command
line, printed, or stored in supervisor state.

A separate signed local request distinguishes an unavailable Agent from a
broken tunnel. When the local Agent is unavailable, the supervisor reports
`agent_unavailable` and waits for it. It does not restart the Agent, cycle an
otherwise working SSH transport, alter VPN routes, or manage other projects.
A listening port, an HTTP 401, or an existing `ssh.exe` is not an acceptance
test. Profiles without an HMAC Agent may explicitly use `transport-only`;
their state is `transport_unverified`, never `healthy`.

## Three ownership levels

The persistent guard owns an OS lock for one private profile state directory.
It starts the worker suspended, assigns it to a Windows Job Object with
`KILL_ON_JOB_CLOSE`, then resumes its primary thread. The worker uses the same
mechanism for SSH and HMAC probe children. ProxyCommand descendants therefore
belong to the same exact owned process tree. No process is selected by name,
username, command-line substring, listening port, or PID alone.

The worker sends heartbeats from its actual control loop. There is no separate
heartbeat thread which could conceal a blocked control loop. Each probe runs
in a separate owned process with a parent-enforced deadline; a server that
drips bytes indefinitely cannot extend that deadline. The guard replaces a
worker whose main loop stops progressing. On guard exit, the Job Object closes
and terminates its worker and descendants.

The independent scheduled watchdog observes the guard. It verifies both PID
creation time and executable identity on a retained process handle before
terminating a stale guard. PID reuse cannot authorize a kill. The profile lock
is an OS-held lock, automatically released by process exit. Its persistent
filename is never deleted as a way to force a second controller.

There is one narrow startup window before the first durable state is written.
If a lock is held without provable current owner state, the watchdog records
two observations separated by the configured guard deadline. It returns
`needs_task_stop=true`, without selecting a PID. Only the separately installed
wrapper, after verifying the exact task, owner, action and installation
receipt again, may stop that one registered Run task. It starts the task only
after a subsequent watchdog check confirms the lock is free. See
[TUNNEL_TASKS.md](TUNNEL_TASKS.md).

## Server half is required

The VPS must retire dead SSH transports itself. The server installer sets
bounded native SSH keepalives and exact loopback forwarding permissions for
the dedicated product principal. It does not kill all sessions of `tunneld`
or clear ports belonging to another project. The server defaults use
`ClientAliveInterval 20` and `ClientAliveCountMax 3`; scheduling and network
conditions affect exact elapsed cleanup time. See
[TUNNEL_SERVER.md](TUNNEL_SERVER.md).

A shared principal that serves AM02 or another project must not be widened
blindly from remote-only forwarding to unrestricted local forwarding. The
same-transport health probe needs one exact `PermitOpen 127.0.0.1:AGENT_PORT`.
Use the server installer's dedicated principal and explicit key restrictions.
The supervisor continues retrying while a stale server listener is being
retired. `ExitOnForwardFailure=yes` prevents a connection with missing reverse
listeners from being accepted as success.

## Profile and runtime commands

Copy [tunnel-profile.example.json](../templates/tunnel-profile.example.json)
into the current user's private local configuration directory and replace the
placeholder paths and remote port allocations. Each installation chooses its
own profile identity and exact ports. Configuration, state, SSH config and
pairing files must be on a fixed local disk, with no symlink/reparse traversal.
Configuration/state/pairing files require the current owner and SYSTEM only;
the runtime does not silently take ownership or relax ACLs. A mapped network
drive is rejected even if it has a drive letter.

The SSH configuration is a dedicated bounded file. Existing connection, key,
known-host and explicit ProxyCommand/ProxyJump route directives are supported.
`Include`, `Match`, `LocalCommand`, `RemoteCommand`, additional
`RemoteForward`/`LocalForward`/`DynamicForward`, and unknown directives are
rejected before SSH is started. This avoids executing `Match exec` while
preflighting and prevents inherited forwards from touching another project.
All forwards come from the reviewed profile. Host verification is explicitly
`StrictHostKeyChecking=yes`, including when an old SSH config used `accept-new`.
The known-host pin must already be installed by the owner.
For `ProxyJump`, the dedicated config must additionally start with an
unconditional `StrictHostKeyChecking yes` **before its first Host block**, and
may not contain a weaker explicit value anywhere. The jump client does not
inherit the primary client's command-line host-pin policy. Existing configs
with `accept-new` therefore require an explicit reviewed copy for this route;
the active legacy config is not edited automatically.

Frozen runtime:

```powershell
& 'C:\PATH\BLAZAR-Portable.exe' --tunnel-supervisor check --config 'C:\PRIVATE\profile.json'
& 'C:\PATH\BLAZAR-Portable.exe' --tunnel-supervisor status --config 'C:\PRIVATE\profile.json'
```

Source runtime:

```powershell
& 'C:\PATH\python.exe' -I -S -B -u 'C:\REPO\agents\windows\tunnel_runtime.py' check --config 'C:\PRIVATE\profile.json'
```

`check` is read-only, performs no network requests, and permits a missing
state directory so the installer can show its plan. `run` and `watchdog`
require the private directory to exist. `status` reports `healthy=true` only
with a live guard, fresh heartbeat and the worker's authenticated round-trip
result. `watchdog` is bounded and returns `needs_start`; it never spawns the
persistent guard as a child of a short-lived watchdog task.

Source launch uses both `-I` and `-S`: it ignores Python environment/user-site
injection and disables global site-packages, `.pth` processing and
`sitecustomize` before supervisor code runs. All runtime dependencies are
standard-library or explicitly pinned product source files.

The installer creates separate Run and Watchdog tasks. Run has no execution
time limit; Watchdog is bounded and repeats independently. Healthy Run tasks
are not periodically restarted. The private installation receipt pins config
bytes, normalized profile, runtime executable, source dependency files when
applicable, owner SID and exact task actions. The runtime also validates these
pins on direct AtLogon starts, so the scheduled launch cannot bypass the
wrapper's drift checks.

`tools/blazar-tunnel.ps1` retains the older `-TunnelProfile`, `-ConfigPath`,
backoff, `-DirectOnly` and `-Route` parameter names for a migrated installation.
Explicit legacy values must match the reviewed immutable profile; otherwise
the wrapper stops with a migration explanation. It does not silently reinterpret
old settings or overwrite the active ProgramData script. The new profile
format is separate from existing portable/Agent configuration.

## Recovery timing and diagnostics

Defaults use a 1-second control tick, 4-second socket timeout, 8-second hard
probe deadline, 20-second worker watchdog, and 60-second guard deadline.
Three failed authenticated round-trip attempts trigger replacement after an
initial 25-second connection grace. Detection, remote dead-session cleanup,
backoff and task scheduling each contribute to elapsed recovery; these are
bounded components rather than a promise of one universal recovery time.

Reconnect delays start at 2 seconds and cap at 60 seconds, including bounded
jitter. At most six launches occur per rolling minute. Attempts are persisted
**before** starting SSH, so restarting the worker or guard does not reset the
rate budget. Backoff resets after 120 seconds of authenticated healthy
operation. A long scheduling gap, clock rollback or sleep/resume gap discards
old health and recreates the profile's owned transport. A network switch that
does not produce such a gap is detected by the regular signed probes and SSH
keepalives. The application never disables a network adapter or changes VPN
configuration.

`state.json` contains identities, heartbeat timestamps and fixed diagnostic
enums; `events.jsonl` records transitions and rotates at 1 MiB with one backup.
Neither stores raw SSH output, private keys, pairing secrets or HTTP bodies.
Useful states are `checking`, `healthy`, `agent_unavailable`, `backoff`,
`recovering`, `transport_unverified`, `stopped` and `stale`.

## Initial migration is separate from later automatic recovery

Initial setup chooses the dedicated VPS principal, pins its host key, installs
the matching permissions, enrolls the profile with the Task Scheduler installer,
and then retires exactly the previously identified task during a coordinated
cutover. A currently running legacy tunnel is not borrowed or killed by the
new runtime. An old shared principal is not modified implicitly. Until this
one-time migration is complete, copying new source files alone does not make
an existing legacy scheduled task self-healing.

For an installation with several profiles, migrate one profile at a time with
its own reviewed ports, state path and task receipt. Keep the other profiles,
Agent, VPN, AM02, Android Bridge and parallel projects running. After cutover,
require a fresh authenticated full round trip and an actual MCP call before
claiming end-to-end product acceptance. The watchdog then performs later
outage recovery without user involvement.

## Fault-injection tests

```text
python -B -m unittest discover -s tests -p test_tunnel_recovery.py
python -B tools/smoke_tunnel_recovery.py
python -B tools/smoke_tunnel_recovery.py --exe ABSOLUTE_FROZEN_EXE
python -B tools/smoke_tunnel_recovery.py --openssh-fixture tools/smoke_tunnel_server.py
```

The native lifecycle suite runs only isolated owned processes and private
temporary profile directories. It kills its SSH child, suspends its worker,
suspends/resumes its guard to inject a scheduling gap, suspends the guard past
its watchdog deadline, tests creation-time mismatch, verifies abandoned-lock
recovery, emulates the pre-state startup stall, and serves a continuously
dripping health response. On Windows it also verifies the Job Object has no
remaining descendants. `--exe` uses the frozen application for every runtime
child with an empty PATH; the test harness may itself use Python.

The real OpenSSH suite runs an unprivileged private loopback sshd, synthetic
keys/pairing and strict known-host verification. Its TCP proxy drops both
directions while leaving sockets open. A fresh signed HMAC request must work
again through the configured alternate SSH route, while an unrelated
key/profile/port remains usable. It separately checks that local Agent failure
does not churn the SSH connection. Failure is a failing exit status, not a
skip counted as success.

Sleep and network change are simulated through scheduling gaps and transport
faults; tests do not physically sleep Windows or change an adapter. The POSIX
process backend exists for direct-SSH integration fixtures and does not claim
Windows Job Object guarantees for arbitrary ProxyCommand grandchildren.
Production Windows descendant cleanup is tested with native Job Objects.
