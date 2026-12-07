# Durable transport transaction coordinator

Status: source/isolated acceptance; not a production cutover implementation.
The existing complete-empty Windows maintenance gate remains unchanged.

## State machine

installers/transport_cutover.py coordinates one immutable, digest-bound
profile plan. The supplied adapter must independently prove admission,
exact ownership, unchanged continuing workload/keeper identities and an
available rescue path. The coordinator contains no shell execution,
elevation, process selection, production adapter or remote endpoint.

Forward:
prepared -> policy_intent -> policy_changed -> stop_old_intent ->
old_stopped -> start_new_intent -> new_started -> committed.

Every external effect follows a durable intention record. Atomic private
JSON receipts retain sequence history. A native OS-held ProfileLock
excludes simultaneous execution and rescue; release after an abrupt
process exit needs no lock-file deletion. Commit requires exactly the new
policy, one new running tree, no old tree, a fresh signed channel and the
bound continuity identity. Terminal receipts are historical evidence,
not a new live health measurement.

Recover is a separate invocation of the same transaction. It will never
replay the forward transition. It observes the actual current policy and
owned trees, stops the exact replacement only if it exists, restores the
original policy and restores the original transport only if absent.
A signed original channel and unchanged continuity must be verified
before recording rolled_back. An inaccessible or conflicting observation
blocks further effects and leaves recovery_required. Retain all receipts.
A crash before the first prepared receipt may require inspection of the
private stage; there have been no transport effects at that point.

## Acceptance

13 policy tests in each checkout. They include every durable forward
boundary, every durable rollback/effect boundary, competing coordinator
lease, failed start/restore, rejected admission/rescue, unknown ownership,
changed continuity, wrong plan digest and no replay after commit.

tools/smoke_transport_cutover_rescue.py uses a disposable real Windows
Job Keeper, the existing Agent-source native process controller, a
synthetic signed Agent and separate loopback TCP relay process trees.
A separate spawned coordinator and independent rescue processes exchange
fixed fixture messages over inherited private Pipes. The parent test
broker retains exact fixture process handles. Actual runner termination
(os._exit) does not kill the broker or Keeper workload. Rescue is invoked
automatically by this test broker after child exit; the broker itself is
not the production rescue service.

Eight-case native regression passed on Personal, including successful
commit, failed replacement start, runner crash after policy/stop/start,
rescue crash after stopping new or restoring old, and lost reply after
commit. Workload and Keeper identities persisted; final natural exit 0.
102 fresh signed probes in 15.891 s. The test broker uses actual
loopback traffic, not a real production reverse SSH session. An initial
fixture assumption of exactly one process in the relay tree was wrong
(the Python process launcher may create a child); corrected to require
a live owned tree and verify its retained Job Object drains to zero.
No relaxation of live ownership checks.

## Deployment boundary

The next implementation is the production-specific adapter with
authenticated transport request admission/drain, exact privileged boot
task ownership, independent owner-local rescue/rollback and verified
old/new SSH channel. Existing source/isolated native recovery and quiet
watchdog acceptance remain distinct. No production authorization is
implied by the coordinator. No Agent upgrade, job journal rewrite,
termination of isolated-test-environment or alteration of the current DSH, CloudCLI, VPS,
VPN, Android or AM02 configuration is made by this work.

Final Personal native job bridge7-transport-rescue-signed-failure-20261202-01
exit 0: 9 cases, 113 fresh signed probes, 33.359 s. Added failure of signed
verification after the replacement actually started; old channel restored,
continuing job progressed 39 -> 204, exactly one candidate start and one
old restoration. The final receipt proves isolated rollback, not production
SSH or reboot/power-loss acceptance. The independent broker retained its
fixture handles; recovery after loss of that broker itself is not tested.
