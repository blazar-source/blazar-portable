# Chrome Native 0.3.8 — batch picker and resumable download delivery

Status: combined source candidate; live owner connector remains 0.3.7.

## Batch workflow
Use the existing MCP names and argument types. The assistant supplies the
absolute folder path, or a JSON array of explicitly selected absolute file
paths in the existing string path argument. A normal single-file path keeps
the 0.3.7 behavior. No new browser permission, server schema or plugin.

1. Take a fresh snapshot; file_inputs now include directory and multiple.
2. chrome_upload with the folder/file list returns preparing_batch and an ID.
3. Poll chrome_transfer_status until batch_ready. The local worker scans
   metadata, verifies each file through existing handle-bound access policy,
   and retains count, total size, a metadata digest and a local identity digest.
   No file contents or full local path list go through Native Messaging.
4. Take a fresh snapshot of the same tab/origin and matching input. Call
   chrome_upload with the returned next_path (batch:ID). This arms an exact
   witness but does not click or submit.
5. The assistant operates the normal native chooser using the existing
   owner-authorized GUI session; selects exactly the prepared folder or
   file list. Then checks the transfer receipt and the actual website result.
6. Browser verifies trusted selection, relative names, sizes, modification
   times, aggregate count and sorted canonical metadata SHA256. A separate
   local metadata pass checks source identity and reports selection_observed
   only if unchanged. Path_verified remains false; provider_completion is
   not_checked. Unknown results must not trigger automatic resubmission.

The scan runs in its own local worker, independently of download delivery.
If the native host disconnects during scan, the next enabled host can
restart the metadata scan from its durable intent. Fresh-ref arming is
explicit, so an arbitrarily long scan does not require extending a stale
snapshot or holding the chat request. Metadata is O(number of files), not
O(total bytes); there is no artificial file-size/file-count cap in the
folder scan. Existing Native Messaging/MCP frame and string limits remain.
For explicit lists larger than the current Personal path argument, use a
folder or independent explicit batches; do not claim an arbitrary-length
list is supported through this legacy string field.

The site's input must support multiple or webkitdirectory respectively.
Empty directories are not represented in the browser FileList. The local
folder copy engine separately preserves empty directories. Browser/OS/
provider restrictions and current disk space still apply. The selected
tree is live, not an atomic filesystem snapshot. Preflight rejects known
protected/link/special-file paths; after-selection metadata verification
detects changes but cannot retract bytes already disclosed by a page.
For a changing or mixed-sensitivity tree, first prepare a stable approved
copy; no blanket upload or exclusion of files without the owner's intent.

## Prior download candidate full rerun
Exact frozen host 52e680b / EXE cc4f028ca180a8121ad0c7b23586bdf7637c13f895f8acaa0b623945e4ac4590.
Job bridge7-delivery-frozen-rerun-20261202-02 exit 0.
Full frozen MCP -> extension -> real Chromium HTTPS download -> automatic
local delivery: 2147549185 bytes; one browser HTTP request, zero chat
transfer-status polls before completion, four successful foreground
status calls. Source/destination SHA256
25359a50cdf8b846b0d58108bf967ef1d23b65e11375f9acc26a87be5bafda41.
Original retained, repeated final status identical, fixture cleanup pass.
This supersedes the earlier harness timeout only for the exact prior
candidate. Frozen native-host reconnect acceptance remains PASS.
0.3.8 carries the delivery code plus the batch picker.

## Candidate regression
Windows source: 50/50 focused Python tests (8 batch, 9 delivery, 7 picker,
6 transfer, 6 user-files, 8 resumable, 4 folder transfer, 2 native);
12/12 JS existing extension tests; PORTABLE_DOCS_PASS. No user archive
access or cloud submission. Combined frozen batch browser fixture is
tools/smoke_chrome_picker_frozen.py --batch, and must be run before
activation. No main/PR17 merge, GitHub Actions, or service restart.

## Exact 4b485ea frozen acceptance

Job bridge7-chrome-batch-clean-038-20261202-01 exit 0. 0.3.8 EXE SHA256
35d0b5547f73a430f2f53b5bd8ef284d261eb546884e907b13e5c11c7866bbed.
Combined frozen host, packaged extension, Chromium FileChooser and
loopback HTTPS fixture: three-file selection and whole nested folder
both transferred 134283289 bytes; all six server-side file hashes
matched. Unicode including non-BMP filename, zero-byte file and archive
larger than 128 MiB verified. Wrong/incomplete selection unknown with
no replay. Separate metadata-only scale fixture 2000 files in 20 folders,
1.25 s local scan, aggregate browser metadata 131 bytes (excludes envelope).
No actual 98428-file archive run, no physical folder-dialog acceptance.
Job bridge7-chrome-038-delivery-regression-20261202-01 exit 0 on the SAME
binary: actual HTTPS 2147549185-byte download and background delivery;
one request, zero chat transfer-status polls, five successful foreground
status calls, final SHA256 verified and original browser copy preserved.
Both fixtures cleaned. Existing source baseline 50 Python/12 JS tests PASS.

## Inactive workspace regression and repair

Owner's old E:/TO_YANDEX_DISK_2026-11-14 root no longer existed. The
obsolete settings validator incorrectly rejected the entire user_files
configuration; live 0.3.7 status was unavailable and 0.3.8 stage blocked.
Repaired only the nonexistent inactive settings entry, preserving exact
previous config in private chrome-inactive-root-repair backup. All other
roots, module membership, user_files and live owner profile unchanged.
Real Personal chrome_status 0.3.7 recovered connected=true. No files,
archive location or production tunnels changed.
Source settings fix: retain syntax validation of unused saved paths,
require actual existing non-link roots when Files & Terminal or workspace
mode uses them. New test removes an inactive directory and demonstrates
ordinary-file access still works, while switching to workspace or enabling
Files & Terminal with that missing root is rejected. 7 user-files tests,
6 wizard tests (1 skip), 3 Files & Terminal tests PASS. Final build must
include the fix; old 4b485ea binary is not the final installation target.

## Final b123f9b bundle and owner-local stage

Git push initially hit DNS failure, then succeeded after independent
remote readback. Final clean 0.3.8 source b123f9b6dec3ec272b77c3ca33fcf6f845981043;
EXE SHA256 5e9c9ee9f3e578d567d4505c64acb06d5f943dcdf92c5385f49e7a95312d93ef,
164 files / 141582403 bytes. Package check and full frozen batch test
with a preserved nonexistent inactive workspace root PASS. Job
bridge7-chrome-038-final-inactive-root-20261202-01 exit 0. Same six
server-side verified files, 134283289 bytes per selection, negative
selection no replay. The full 2+ GiB download test passed on 4b485ea;
final runtime delta is only the inactive-root settings validation fix.
Owner-local installer staged under
isolated test workspace Candidate copied to
ChromeConnector-batch-038-b123f9b; 164-file exact inventory and package
check PASS. Rollback tests 4/4. Paired 0.3.7 baseline remains unchanged
apart from the documented obsolete inactive root repair; manifest differs
only by version. No production activation is claimed. Native GUI file
picker is separate from Playwright FileChooser acceptance. No real
archive transfer, main merge, PR17 change, or service restart.
