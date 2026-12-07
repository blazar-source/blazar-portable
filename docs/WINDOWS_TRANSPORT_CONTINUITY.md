# Windows transport-only maintenance: ownership evidence and acceptance

Status: native continuity evidence accepted; production transport-only
cutover is NOT implemented/authorized by this evidence. The existing
complete-empty active-job maintenance gate remains in force.

## Separation

Windows Agent jobs use a named Job Object and a separate Job Keeper.
The tunnel supervisor owns a different native process tree. Replacing an
owned tunnel tree is not the same operation as restarting Agent, its job
keeper, network adapters, VPN or Windows itself. A local process surviving
does not establish that its network-dependent work completed.

The owner-local read-only inspector is
installers/inspect-windows-job-continuity.py. It reads one exact running
receipt through WorkspacePaths, opens QUERY/SYNCHRONIZE handles for exact
PID/creation-filetime identities, opens the recorded named Job Object
with JOB_OBJECT_QUERY only, confirms membership and active accounting,
and rechecks identities and receipt bytes. It neither terminates
processes nor mutates receipts. Its result explicitly states
maintenance_authorized=false. No tool schema or maintenance policy is
changed by this diagnostic.

An unknown result is not a running receipt. Use the existing
installers/close-lost-windows-job.py owner maintenance workflow for
conclusively previous-boot closures. Never fabricate a terminal exit code,
remove a journal directory, discard an overlay or replay an unknown job
to make an inventory empty.

## Native evidence

- Nine negative/positive inspector policy tests PASS.
- Actual live Windows observation: the isolated-test-environment combined Hub job had four
  active native members. Its original root, resource governor and Hub
  belong to the recorded Job Object. Keeper, Agent and the existing
  Recovery guard/worker do not. This does not inspect the privileged
  legacy SYSTEM tree or assert network continuity.
- tools/smoke_tunnel_keeper_continuity.py: exact Agent source controller
  definitions (AST-selected without importing full Agent or credentials),
  exact pinned real Job Keeper and frozen Recovery 1.0.2, separate
  synthetic loopback transport and workload. Old tunnel tree drained
  to zero through the fixture's retained Job Object; replacement tree
  started. Workload progress 25 -> 27 -> 50, root and keeper identities
  unchanged, workload naturally exited 0, keeper acknowledged empty
  original job and exited 0. Elapsed 5.781 s. No production changes.
  Keeper source hash d297829dc417e5dc27282fe6fa27f6d0a0007f86ba52aff507f839eff7dbb470
  matches the actual installed keeper. This tests the real native process
  controller, not an actual live Agent HTTP/SSH cutover.

## Required next implementation for independent transport maintenance

The proposed new capability is scoped to the exact enrolled tunnel
profile. It must not be used as a fallback to a refused general maintenance
operation. Existing Agent upgrade/restart, reboot, unknown-job closure
and other maintenance gates remain unchanged.

1. Complete authenticated inventory of jobs and active GUI/PTy/browser
   requests and transfers. Record exact outcomes/identities; preserve
   unknown receipts. Establish a separate supported admission/drain
   contract for transport-dependent requests, without cancelling local
   computation. Do not equate absence of a process with successful job.
2. Prove the exact unchanged Agent and keeper processes, membership of
   every eligible continuing local job, and absence of target transport
   processes from those jobs. Treat inaccessible or changing identities
   as unknown. Do not use this proof alone as a maintenance permit.
3. Independently validate the owner-local administrator operation, trusted
   code/file/task identities, all affected forwarding routes and boot
   settings, and a working independent rescue path. Require an exact
   before/after plan and rollback of only the selected profile.
4. Implement a durable, one-shot cutover transaction with independent
   execution and rescue receipts. Preserve existing other profiles,
   Agent process, credentials, data, job/keeper handles, task ownership
   and quiet mode. A signed local check is not sufficient: verify the
   full fresh authenticated roundtrip through the replacement tunnel.
5. Native isolated acceptance must inject failures between every durable
   state, including failure to start or verify the replacement and loss
   of the invoking MCP connection. Prove old transport restoration and
   no duplicate controllers, plus unchanged continuing workload/keeper
   identities. Reconcile outcomes by the same transaction ID; never
   replay uncertain effects.
6. Only a supported reviewed owner-authorized live operation can commit
   this transaction. Recheck exact job inventory/continuity, actual MCP,
   all original forwarding listeners and separate fleet services, with
   explicit reporting of interrupted network sessions or unknown work.
   Reboot and physical network/sleep acceptance remain separate.

The present diagnostic does not change installed transport or satisfy
the current general active-job gate. Do not claim production GO based
on isolated process tests.

Repeat native acceptance in both checkouts: Personal progress 21 -> 22 -> 45
(5.391 s), Portable 25 -> 27 -> 50 (5.860 s). Both preserve exact root/keeper
identities and complete naturally with code 0; old owned tunnel tree is empty.
Portable checkout initially contained CRLF in the keeper script while the
canonical Git blob and installed helper matched the pinned LF digest. Only
the disposable fixture restores LF before requiring the exact pinned digest;
Agent runtime hash verification is unchanged.
