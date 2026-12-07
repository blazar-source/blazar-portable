# Job journal retention - 2026-11-26

The 1000-history admission cap is replaced by a soft hot-journal retention
policy. An independent maintenance thread rotates only verified terminal
Linux jobs after the worker lock is available and the recorded worker,
child and launcher identities are no longer alive. The entire private
directory is atomically renamed on the same filesystem to runtime/jobs-archive;
all original request/status/log files remain intact. The existing submission
and read locks serialize lookup with each short rename. Active, unknown,
unverified or damaged jobs remain in the hot journal. Archive maintenance
does not impose a historical admission cap. The existing eight-active-job
limit remains unchanged. Disk exhaustion or inaccessible/corrupt state
still requires fail-closed behavior; infinite history on a finite disk
cannot be guaranteed.

Lookups by exact ID consult both hot and archived storage. Reusing an archived
ID with an equivalent request returns the original receipt, never submits
again; conflicting requests are rejected. Git semantic fingerprint behavior
and legacy path-policy compatibility are preserved in their respective builds.
List returns up to 100 recent hot jobs plus retention diagnostics. Old IDs
remain readable through existing status/logs/cancel. No deletion/expiry
of historical IDs is performed. Do not manually remove archive directories.

Optional private runtime/job-retention.json (defaults when absent):
    {"hot_limit":500,"warning_percent":80,"target_percent":60,
     "interval_seconds":30,"archive_limit_bytes":1000000000}

The threshold triggers a background sweep to the target (300 by default).
The archive byte limit is a SOFT alert budget: warn at 80%, never discard
logs or idempotency records automatically. Changing policy is owner-local,
read on each maintenance sweep. /jobs returns counts, warning, free disk
bytes, measured archive bytes, archive warning, rotation_error and last_rotation.
The scan is outside long submission locks, each move is short; errors
defer archival while preserving records. No new public endpoint or tool
count change. Startup uses the existing runtime and HMAC channel.

## Windows Portable Terminal and Blender

The shared Journal runner now rotates terminal receipts under each private
configuration-specific journal directory into its archive subdirectory.
The same owner-local optional retention.json fields/defaults apply. The
runner sweeps periodically while idle and between dispatches; archive
work is not performed by the submitting MCP client. The historical 1000
cap is removed. Completed receipts are moved atomically; live worker
identities and unknown/unverified records are retained. Windows native
rename refuses overwrite. New submissions look up both hot and cold
storage, with no archive lock on submission; stable IDs remain occupied.
Reads retry a detected relocation. Listings report total history plus
hot/archived counts and retention diagnostics; archived job status/logs
and Blender result remain available by ID. No deletion and no changes to
the owner-started runner lifecycle. A hard disk-space cap is not promised.
Archive bytes is a measured soft alert; a long running job can postpone
a sweep. External storage failure remains an explicit diagnostic.

Native Windows test_portable_job_retention.py: actual filesystem rotation
for both Journal and BlenderJournal, 12 receipts each -> 6 hot + 6 archived,
active/unknown preserved, old log retrieval, reused/conflicting IDs and
total counts passed. Native source tools/smoke_portable_terminal_jobs.py:
real runner reconnect, no replay, cancellation, timeout, scope and
revocation passed. Linux personal counterpart deployed and tested on AM02;
the Linux distribution here retains its original request fingerprint
schema. Portable Linux-specific native regression and frozen EXE
acceptance remain separate gates.

The Windows Agent (non-Portable) does not impose a 1000-job admission cap.
Separate PTY/dev-file/artifact receipt limits are not changed here.
