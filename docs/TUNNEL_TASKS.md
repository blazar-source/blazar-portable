# Windows tunnel tasks

`installers/install-tunnel.ps1` installs two tasks for one current-user tunnel
profile. It uses the same supervisor as the portable executable. It does not
register a machine-wide service, edit a VPN, change SSH configuration, or discover
and stop other projects' processes.

## Why there are two tasks

| Task | Action | Trigger | Time limit |
| --- | --- | --- | --- |
| `BLAZAR-Tunnel-<profile>-<owner/profile hash>-Run` | Native executable directly, `run --config ...` | Current owner's logon; explicit installer/watchdog start | Unlimited (`PT0S`) |
| `BLAZAR-Tunnel-<profile>-<owner/profile hash>-Watchdog` | Fixed private PowerShell script, then bounded runtime `watchdog` | Owner's logon and every minute | 30 seconds |

Both use `IgnoreNew`. The watchdog never hosts the persistent supervisor as its
child. When runtime reports `needs_start: true`, it starts the **Run task through
Task Scheduler**. The Run process therefore does not inherit the watchdog's
30-second scheduler job. Re-running a healthy watchdog does not kill the Run
process or open another tunnel.

The runtime checks authenticated channel health and manages exact SSH/worker
identities. The scheduler layer only handles the owner's registered Run task.
The runtime also covers the small startup window in which its OS lock exists but
the initial durable identity has not yet been written: it records a private
observation and only requests `needs_task_stop: true` after that condition is
stale. The wrapper asks runtime to confirm the condition again, verifies the
registered task again, stops that exact task, waits at most five seconds for it
to stop, and asks runtime to verify the lock has been released. It starts a new
Run task only after `needs_start: true`. It never guesses a PID from a process
name or terminates every `ssh.exe`.

There is no network-available condition on either task. That would prevent the
supervisor from observing and recovering a network transition. The tasks can
run on battery and do not wake a sleeping computer. Runtime's resume detection
and the next scheduler tick handle wake-up; the installer does not change the
computer's power policy.

## Preflight and installation

Use Windows PowerShell 5.1 and an absolute, current-owner private profile JSON.
The profile schema and local/HMAC health requirements are validated by runtime
`check`; the installer does not implement a second profile parser. The profile
must already exist. A missing `state_directory` is allowed if its parent exists;
only `Install` creates that directory with a private ACL. Private ACL means
current owner and SYSTEM, without access granted to unrelated users/groups.

Frozen portable distribution:

```powershell
$runtimeRoot = Join-Path $env:LOCALAPPDATA 'Blazar\Runtime'
& (Join-Path $runtimeRoot '_internal\installers\install-tunnel.ps1') `
  -Mode Preflight `
  -Config 'C:\Users\Me\BlazarPrivate\tunnel-profile.json' `
  -RuntimePath (Join-Path $runtimeRoot 'BLAZAR-Portable.exe')

# Repeat the same verified arguments with -Mode Install.
```

Source distribution:

```powershell
$sourceRoot = Join-Path $env:LOCALAPPDATA 'Blazar\Source'
& (Join-Path $sourceRoot 'installers\install-tunnel.ps1') `
  -Mode Preflight `
  -Config 'C:\Users\Me\BlazarPrivate\tunnel-profile.json' `
  -RuntimePath (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe') `
  -SourceScript (Join-Path $sourceRoot 'agents\windows\tunnel_runtime.py')
```

The source action uses Python `-I -S -B -u` and an absolute script path. `-S`
disables site, `.pth`, and `sitecustomize` startup execution; runtime's dependencies
are the standard library and its pinned BLAZAR sources. The frozen
action uses `--tunnel-supervisor` before the same subcommand and profile argument.
No `PYTHONPATH`, shell command string, or execution-policy override is required.

`Preflight` performs runtime `check`, verifies files/ACLs and the current owner's
task names, then calls Task Scheduler's `TASK_VALIDATE_ONLY`. It creates no
state directory, receipt, task, key, or SSH session. Its JSON result lists the
exact two task names and receipt location.

`Install` creates `<state_directory>\task-scheduler`, copies the unchanged
watchdog script there, creates both tasks disabled, and writes a private receipt.
After rechecking the complete installation it enables the tasks and requests the
Run task. Success means the tasks were installed and the start was requested;
channel readiness still comes from runtime status/authenticated health checks.
Repeating an identical installation returns `already_installed`. A changed or
unrecognized pre-existing task is refused. Registration uses create-only mode,
so a concurrent task cannot be overwritten.

On failure, rollback considers only tasks created by that transaction and
requires the same private ownership/action proof before stopping/deleting them.
If all such tasks are removed, the private diagnostic stage is renamed to
`task-scheduler-failed-<installation id>`. Runtime state is retained. A task that
changed independently is left untouched and requires investigation.

## Ownership, integrity, and execution policy

The private `receipt.json` binds owner SID, installation id, profile name and
digest, original profile bytes, runtime executable/source files, task actions,
and complete task definitions. The source import closure includes package
`__init__.py` files; an absent package initializer is pinned as absent, so adding
one later also fails closed. Product/config/receipt files must be regular,
single-link files without reparse points in their paths. Pinned files are held
open without write/delete sharing during validation and scheduling operations.

Hash checks alone cannot protect an interpreter that has already been replaced.
Before the first runtime call, all executable/source files must have a trusted
owner and allow write/delete/permission changes only to the current owner,
SYSTEM, Administrators, or TrustedInstaller. Code directories must also prevent
other users from adding imports or replacing entries. Ancestor checks prevent
renaming/deleting the selected installation through a writable parent; a root
permission to create unrelated directories is permitted, and `InheritOnly` ACEs
are not treated as permissions on the object itself.

The full frozen `_internal` tree is checked for protected owners/ACLs and reparse
points. Source mode checks existing bytecode-cache directories for `agents`,
`agents.windows`, and `installers`, the colocated Python `Lib` and `DLLs` trees, and pins
root native DLLs; only `Lib\site-packages` is excluded because `-S` prevents its
startup execution. A venv/interpreter whose base-library layout cannot be
confirmed is refused. Each dependency-tree inspection is bounded to 4,096
entries and three seconds across the inspected trees. An oversized, slow, or
unverified installation fails preflight explicitly; the watchdog keeps its
30-second task limit. The check is repeated before recovery launches.
Source and legacy bytecode forms of package `__init__` are pinned or required
absent. Unrelated agent subprojects and their `node_modules` are not scanned.

Extract the product into an owner-controlled application directory, such as a
private application folder under `%LOCALAPPDATA%`. A shared download/checkout
with `Authenticated Users: Modify` is not a suitable persistent execution
location. The installer reports the failed protection check; it never repairs
shared directories' ACLs automatically. A trusted owner or administrator
deliberately replacing code remains outside this integrity boundary; a
self-hash is not a defense against that actor.

Before launch or stop, the wrapper checks the task's principal, private task
DACL, exact executable/arguments/working directory, registration id, time limit,
and definition fingerprint. Only the enabled/paused field may change. Runtime
also checks the installed receipt before `run`, covering a direct logon trigger.

The fixed Windows PowerShell executable is an OS component: Windows servicing
legitimately hardlinks it into WinSxS. It uses a separate check for the exact
System32 path, regular non-reparse file, trusted OS owner, and write permissions
restricted to SYSTEM, Administrators, or TrustedInstaller. This exception does
not apply to a BLAZAR file, Python executable, profile, or receipt. The OS binary
is not pinned to an old servicing hash.

The installer respects MachinePolicy, UserPolicy, CurrentUser, and LocalMachine
execution policies. It supplies no `Bypass` argument. A policy requiring signed
scripts must accept the distribution's script before installation; an origin
`Zone.Identifier` stream is preserved when copying. The installer does not
unblock scripts or change policy.

Default logon mode is **InteractiveToken** for the caller's SID, with limited
run level. The owner must be logged on. `-LogonType S4U` is an explicit advanced
option: preflight must confirm the owner's effective batch-logon right and no
deny right using read-only LSA queries. If rights cannot be confirmed, it refuses
the request. It never assigns rights, prompts for/stores a password, switches to
SYSTEM, or elevates the tasks. S4U does not provide Windows network credentials
or access to EFS-protected files; validate the selected account's local SSH-key
and Agent-token access before choosing it. S4U is not the acceptance-test default.

## Check, pause, restart, remove, and upgrade

Use the exact receipt returned by installation:

```powershell
$receiptPath = 'C:\Users\Me\BlazarPrivate\state\task-scheduler\receipt.json'
& '.\installers\install-tunnel.ps1' -Mode Check -Receipt $receiptPath
& '.\installers\install-tunnel.ps1' -Mode Stop -Receipt $receiptPath
& '.\installers\install-tunnel.ps1' -Mode Start -Receipt $receiptPath
& '.\installers\install-tunnel.ps1' -Mode Remove -Receipt $receiptPath
```

`Stop` disables the watchdog and Run tasks before stopping them. A paused task is
not restarted by watchdog. `Start` revalidates runtime and task definitions,
enables both tasks and requests Run. `Remove` stops/deletes only the two verified
tasks, archives their private receipt/script directory as
`task-scheduler-removed-<installation id>`, and leaves profile/runtime state/logs
for diagnosis. The same profile can then be installed again.

Because product/source hashes and raw profile bytes are pinned, stop and remove
the old scheduler installation **before** changing its runtime or profile. Then
run the new preflight/install. A hash mismatch is not an invitation to overwrite
the receipt or bypass checks. Migration from a legacy tunnel task is a separate
reviewed cutover; these scripts never disable an unknown legacy task by name.

`task-scheduler\watchdog.jsonl` contains UTC, profile, action, and sanitized
error code. It is capped at approximately 256 KiB by truncating the same private
file before the next append. Runtime has its own channel/state diagnostics.
Neither log contains subprocess stderr, key material, tokens, or HMAC contents.

## Native acceptance fixtures

`tests/test_tunnel_tasks.py` parses both PowerShell scripts on Windows. Its
explicit native fixture uses a new private UUID directory and exactly two new
profile/SID-derived tasks. The fake runtime opens no network connection, does
not invoke SSH, and never accesses an Agent token.

```powershell
$env:BLAZAR_RUN_TASK_SCHEDULER_TESTS = '1'
$env:BLAZAR_TASK_TEST_PARENT = $env:LOCALAPPDATA
py -3.11 -B .\tests\test_tunnel_tasks.py
```

The fixture checks Windows argument round trips, private ACL/hash/hardlink
rejection, read-only preflight, native task identity/settings, idempotent
installation, Run survival beyond 30 seconds, healthy watchdog behavior,
missing-controller and stale-startup recovery, wrong-owner/config/import/action
refusal, pause behavior, and exact cleanup. It deliberately changes only its
own fixture action to verify an unrecognized task is not stopped or overwritten.
It reports task names and cleanup status. Linux discovery skips these native
checks; a skip is not Windows acceptance. The runtime's separate fault suite
covers SSH/channel failures and network/resume simulation; this scheduler fixture
does not disconnect the computer, suspend Windows, or test S4U network behavior.

Microsoft references:

- [Task registration and validation flags](https://learn.microsoft.com/en-us/windows/win32/taskschd/taskfolder-registertaskdefinition)
- [ExecutionTimeLimit: PT0S is unlimited](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasksettings-executiontimelimit)
- [Repetition interval: minimum one minute](https://learn.microsoft.com/en-us/windows/win32/taskschd/taskschedulerschema-interval-repetitiontype-element)
- [Task security contexts and batch-logon rights](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)

## Quiet watchdog launcher

For a new installation, the owner can explicitly choose the reviewed Windows
GUI-subsystem launcher built from installers/tunnel-watchdog-quiet.cs. It runs
only the sibling tunnel-task-watchdog.ps1 and its sibling receipt.json using
Windows PowerShell without a console window; no elevated principal or
execution-policy override is introduced. Compile the reviewed source locally
with the installed .NET Framework C# compiler, target winexe, and review the
resulting SHA-256. Pass the exact absolute launcher path and digest as
-QuietLauncher and -QuietLauncherSha256 on both Preflight and Install.
The installer copies the verified bytes into the private task directory,
pins the launcher in the receipt, and retains normal task identity checks.
Check/Stop/Start/Remove use the receipt; they do not need the build inputs.
The ordinary PowerShell task remains the default when no launcher is selected.
Do not supply an arbitrary downloaded executable. No silent policy or access
change is required. Existing quiet installations are recognized by exact
receipt-pinned launcher path and fixed --watchdog argument.
