# Files & Terminal - local Windows alpha

Enabled independently via the common manager and wizard. Six file tools reuse
the existing handle-bound WorkspacePaths core. Only selected existing dedicated
local folders are accepted. Links, hardlinks, protected roots, common secret
paths and the Portable configuration/application paths are denied. Disabling
blocks subsequent calls from an existing MCP session; reconnect to refresh
its advertised tools. File operations are text-oriented and bounded.

Two terminal tools list and run exact command grants. A local owner must
enroll the absolute executable, exact argv and cwd explicitly. The recorded
executable SHA-256 is checked at execution; an update requires re-enrollment.
This is not arbitrary shell or a sandbox: approved processes retain OS rights.
Do not grant commands that process untrusted scripts or data without understanding
their effects. No MCP grant creation or arbitrary command string. Timeout and
output capped; Windows Job Object cleanup for directly owned child trees.

The wizard exposes explicit roots; local CLI also supports:
    workspace PATH [PATH ...] --confirm ALLOW-WORKSPACE
    grant-command ID --cwd PATH --argv-json JSON --confirm ALLOW-COMMAND
    revoke-command ID

Use the existing --config option before the verb to select a separate profile.
Changing workspace roots clears prior terminal grants. Disable retains settings
and files. The module is embedded Python code, like Diagnostics; individual
binary removal is not applicable. Independent Ubuntu acceptance remains future work. See the R5 shared terminal guide for the separate interactive mode. No production Agent change.

Local Windows unit tests and real MCP SDK stdio smoke passed on disposable
folders, including six file calls, exact terminal grant, protected path denial,
revocation, and reconnect to Core only.

Acceptance: regression job portable-files-terminal-regression-20261126-01
exit 0 (44 tests, 41 passed, 3 skipped). Frozen job
portable-files-terminal-frozen-20261126-01 exit 0: real SDK file/terminal
smoke, revocation, Core reconnect and frozen Core regression passed.

## Durable terminal jobs (alpha.2)

Five additional tools: terminal_job_start, terminal_job_status,
terminal_job_logs, terminal_job_cancel and terminal_jobs. Start the
owner-local runner explicitly using the same configuration:

    BLAZAR-Portable.exe --config PATH terminal-job-runner

Source equivalent: python -m portable --config PATH terminal-job-runner.
The runner is deliberately independent of the MCP client process tree,
serially dispatches exact enrolled commands, and is not an automatically
installed service. Without a live runner, new submissions are rejected.
The queue stores no argv, only a permission digest and stable ID. Closed
private receipts are published atomically. The worker checks permissions
and cancellation, limits execution to 1-3600 seconds and retains bounded
final stdout/stderr. It uses a Windows Job Object for directly owned child
cleanup. This is not an OS sandbox and the existing spawn/assignment
boundary is not a suspended-launch implementation.

A repeated ID never submits again. A changed timeout or command for an
occupied ID is rejected. Dispatch claims are immutable. If a runner or
worker is lost without a verified result, status is outcome_unknown;
no automatic replay. Undispatched reservations from a previous runner
are retired as not_submitted, never executed by a new runner. Disable or
permission changes cancel subsequent execution cooperatively; an in-flight
operation cannot be rolled back. Logs are final-only and hidden if original
permissions have changed. Journal is limited to 1000 jobs; owner archival
and crash recovery of a stale submission lock remain manual. This describes the alpha.2 baseline; R5 adds a separate enrolled interactive PTY mode.

Acceptance, 2026-11-26: the first native SDK smoke demonstrated that the
SDK closes its owned process tree; the independent owner-started runner is
the resulting design, not an attempt to evade that cleanup. A second smoke
found an incomplete receipt publication race and was corrected by publishing
closed private files. Final job portable-terminal-jobs-frozen-20261126-01
exit 0: actual source and frozen MCP sessions, worker liveness, completion
after client reconnect, stable ID reuse (one file append), conflicting ID
rejection, active cancellation, timeout, denied ungranted command/path and
revocation. Existing frozen file/terminal smoke also passed. Previous runner
reservation retirement is implemented but not independently fault-injected.
No production Agent or user service changes.

## Shared terminal (R5)

See [RU/EN setup and scope](SHARED_TERMINAL_R5.md).
