# Chrome Native 0.3.7 candidate — native file-picker transport

Status: SOURCE_AND_SEPARATE_BROWSER_UI_ACCEPTANCE; not deployed.

The ordinary Chrome connector keeps the existing tool names and arguments.
For a nonempty file within the existing chunked memory limit, the old route
still works. For a larger file or an empty file, chrome_upload automatically
uses the native-picker route with a fresh file-input reference; picker:ref:
explicitly selects it for any ordinary file. The native route sends only
basename, size, last modification metadata and a short-lived target receipt
to the browser extension, not local file bytes or the source path.

## Assistant workflow

The owner simply requests the file and destination. The assistant:

1. Uses chrome_snapshot to resolve the exact file-input ref and active tab.
2. Calls chrome_upload. When awaiting_picker is returned, the browser has
   armed a metadata witness and has not clicked or submitted.
3. Uses the existing authorized Personal GUI session to verify the same tab,
   identify the visible upload control, open the ordinary chooser once,
   and identify its foreground owned window. Check the exact parent HWND
   (GW_OWNER / GA_ROOTOWNER), not PID equality alone: a Chrome dialog can
   run in another Chrome process.
4. Selects the exact requested path in the normal file-name field, submits
   the chooser once, then checks chrome_transfer_status and the website's
   own completion/progress. All technical steps are handled by the agent.
   No new debugger permission, arbitrary page JS, profile credentials, OS
   permissions or generic privileged operation is introduced.

The native picker requires an actual trusted browser/desktop interaction.
This candidate does not itself automate that interaction in the native host.
Existing Personal GUI tools were tested separately; Portable's local GUI
consent and ownership rules remain in force. No extra per-folder grant is
introduced. If an active GUI session or matching input is unavailable,
report it rather than replaying an uncertain submission.

Receipt states: awaiting_picker, selection_observed,
picker_cancelled_or_unchanged, outcome_unknown, not_submitted. A trusted
change on the exact input with matching name, size and lastModified is
observed, not a proof of local path/content or remote provider completion.
The original file is checked for unchanged identity when recording the
receipt. Cancel can mean selecting the same file again; it is not proof
of no previous upload and must not trigger automatic replay. Disconnect,
reload, changed input, wrong selection or loss of witness are uncertain.
The witness freshness window is not a file-size or upload-duration limit.

## Evidence

- AM02 real disposable Chromium, pinned Playwright-core 1.64.1 with verified
  archive SHA512. An actual native FileChooser path selection accepted
  2147549185 synthetic bytes, not a serialized File buffer. The browser
  streamed every byte to a local fixture HTTP server. Source/server SHA256
  cc92cbb186cfdf5425abdae88cb41349992ddd7adb3f8f597d7123b8fff471d4.
  Scripted change ignored, wrong file input and reload yielded unknown.
  Job bridge7-native-picker-2gib-browser-20261202-01 exit 0.
  This exercises the shipped witness function in a fixture document with a
  fixture snapshot resolver, not the complete installed extension/host.
- Actual Windows Chrome native dialog, disposable isolated profile and
  loopback fixture: verified signed installed Chrome; one authorized
  GUI session; actual file input click, foreground dialog class #32770,
  exact owner/root-owner relation to the fixture browser window. Dialog PID
  differed from browser PID. Existing GUI actions selected the requested
  synthetic .rpp path and submitted the chooser. Local HTTP fixture received
  98304 bytes; SHA256
  546af294a8ee947a815563fbcaff196846aeecd96d504b097bc4f2f1ad4162a7.
  Job bridge7-native-picker-win-ui-fixture-20261202-01 exit 0.
  GUI session explicitly ended. No personal site/file uploaded. Existing
  normal Chrome profile was not reused by the fixture.
- AM02 JS existing regression 12/12; six new Python metadata/receipt tests
  passed with mock browser RPC and real local filesystem. Windows-specific
  legacy Chrome regression initially failed on Linux because the Chrome
  module is disabled on that OS; this is not Windows acceptance.
- The live Chrome extension remains 0.3.6. Source candidate 0.3.7 keeps
  existing extension identity and permissions. Clean build and combined
  installed-host/extension acceptance, native multi-file/folder chooser,
  download worker >2 GiB, provider quota/confirmation, and production
  update remain separate work. The user's real archive is untouched.

## Windows regression and clean candidate

Exact source revision b084305. Seven picker tests (including actual Windows
Native Messaging process with synthetic browser peer), six old Chrome transfer
and six user-files tests PASS; 12 JavaScript tests PASS. Clean venv MCP 1.30.0,
Pillow 13.0.0, PyInstaller 6.16.0, pip check PASS. Job
bridge7-native-picker-clean-037-20261202-01 exit 0; frozen package-check PASS.
Candidate extension version 0.3.7; EXE SHA256 7621471277b56b8fdc5c4a66293ad4745f6f8ebb9688df9752541809baac7945.
Bundle files 164, bytes 141558705.
Private stage: isolated test workspace
No complete combined frozen extension/real chooser acceptance or live install
is claimed. Existing host and extension remain unchanged.

## Combined frozen Windows acceptance

Job bridge7-picker-frozen-e2e-037-20261202-01 exit 0. Exact candidate EXE
SHA256 7621471277b56b8fdc5c4a66293ad4745f6f8ebb9688df9752541809baac7945.
Actual frozen MCP stdio -> Native Messaging -> packaged 0.3.7 extension
-> disposable Chromium -> native FileChooser path selection -> local HTTPS
server. Test-only alias, pinned local TLS certificate, separate profile and
LOCALAPPDATA; fixture permissions enabled only within the disposable profile.
Catalog 13/13, selection 2147549185 bytes, no submission before explicit test
button, complete HTTPS stream 2147549185 bytes with source/server SHA256
7b6c4ccea5932079711cacc36a91ad6c777c3ab93ebc11ff5ce741a02edb89b4.
Synthetic change ignored, wrong input/reload reported unknown without replay;
repeated status returned the same durable receipt. This combined test uses
Playwright FileChooser.setFiles, not physical Windows desktop input. Previous
separate Windows native dialog GUI acceptance remains valid. No real cloud
provider or user archive was contacted. Disposable registry aliases and
fixture directory removed and confirmed absent.
Reproducible tests: tools/smoke_chrome_picker_frozen.py and .cjs.
Windows existing update/rollback suite 4/4 PASS. Actual owner-local candidate
copy 164/164 files verified, package-check PASS. Existing extension manifest
matches the new manifest except version. Preserve existing popup, settings,
owner pairing and registry. Activation requires owner pause/confirm/reload;
no live switch yet. Native multi-file/folder input, large download worker,
cloud/provider completion, and physical sleep/network recovery remain open.
