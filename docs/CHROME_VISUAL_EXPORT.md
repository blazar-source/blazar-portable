# BLAZAR Browser 0.3.0 — visual targets and bounded exports

## Status — 2026-11-27

The complete isolated frozen-host fixture passed. The owner-enabled Chrome
extension 0.3.0 is now installed and connected. Live provider workflow
acceptance remains incomplete; see the Tripo observation below.
The existing Native Messaging executable and Chrome tool schemas are unchanged.

The initial 0.3.0 fixture failed because an image without a src rendered its
alt text at 97.328 x 18 CSS pixels. A real embedded SVG fixed that fixture.
A later run found that Chrome's onDeterminingFilename listener replaced the
filename supplied by downloads.download. An explicit extension-owned
download receipt now preserves the requested transfer path.

The next run stopped at the Blob test because Chrome supplied an empty
referrer. A connected-anchor witness was then implemented. The complete
frozen-host run on 2026-11-27 passed both its positive and refusal cases.
Windows Agent connectivity briefly interrupted preparation and recovered
before that run. The tested source and prepared stage are not a live install.

## Visual targets

chrome_snapshot returns viewport dimensions, device pixel ratio, scroll
position, and clipped viewport rectangles {x, y, w, h} in CSS pixels.
Normal elements may have rect=null when outside the viewport. The separate
visual_candidates list contains at most 40 eligible unlabelled pointer
images or role=img nodes. Targets must be at least 24 x 24 visible CSS pixels,
pass a center hit test, and be outside an already represented control.

Use the existing foreground GUI screenshot when a thumbnail needs visual
identification, then choose its current snapshot ref. These coordinates
describe the webpage viewport, not the Windows desktop or Chrome toolbar;
do not treat them as desktop coordinates without accounting for that mapping.

Visual refs retain the exact DOM object, parent, fingerprint, URL and
snapshot generation, plus the observed rectangle. Moving or covering a
target invalidates the ref. Existing CSS selectors, ordinary control refs
and file input refs continue to work. This is not a complete accessibility
tree, shadow DOM/iframe inspector or canvas object recognizer.

Snapshot size budgeting accounts for the native host's ASCII-escaped JSON
encoding, including surrogate pairs. A file input whose CSS selector would
exceed the supported 200 characters returns selector=null and retains its
opaque ref. The normal sensitive-form and owner-only-page rules still apply.
Site-provided labels remain page text; they are not a promise that every
label is free of URLs or other data supplied by that site.

## Export through the existing download tool

For a direct visible HTTPS anchor, keep passing its CSS selector or ref.
For an inspected, explicitly labelled Export/Download button or link, use:

    chrome_download(
        tab_id=the_current_tab,
        selector="click:" + export_control.ref,
        destination=an_authorized_new_filename,
        expected_origin=the_inspected_origin
    )

The internal form is click:ref:<snapshot-generation>:<index>. The public
tool schema and catalog do not change. The action clicks the control once.
Poll chrome_transfer_status using the returned transfer_id; awaiting_download
covers the 15-second attribution window. saved returns bytes and SHA-256.

The tab must be active in the focused Chrome window, and it must be the only
eligible ordinary tab with that origin. A second matching download makes
the receipt ambiguous. Destination extension, current page URL, download
start time, source origin and final origin are checked. HTTPS exports need
the exact page referrer. Cross-origin CDN exports and referrer-stripped HTTPS
exports are not accepted by this narrow mode.

A page-originated download has no Chrome tab ID. These checks provide bounded
correlation, not a proof that any one download was caused by the requested
click. Keep other downloads and interactions on that site paused during the
short attribution window. Never select an arbitrary latest download.

## Blob download witness

Blob downloads additionally require one observed click on a connected
<a download> in the page's isolated-world document event stream. The exact
same-origin blob UUID URL and filename extension must match the Chrome
download. Empty referrer is accepted only with this specific witness.
Detached anchors, unobserved Blob creation and cross-origin frames remain
unsupported.

The observer runs for 15 seconds and retains a bounded receipt for a further
180 seconds. It counts events, including repeated clicks using the same URL.
After the window closes, a status call checks that exactly one event was
observed and seals that receipt before any workspace copy. A large download
can finish later. Loss or replacement of the witness before sealing refuses
the copy. Poll status during that retention period.

No page prototype patches, MAIN-world code hooks, debugger permission, CDP,
cookie extraction or arbitrary JavaScript are added. The Blob URL stays
between fixed extension routines; it is not returned through MCP.

## Failure behavior and file handling

Ambiguous or unobserved exports return outcome_unknown and retry_safe=false.
The browser may already have downloaded a file to its usual download folder.
BLAZAR does not claim that the click was undone, delete that browser file,
choose another download, or repeat the action automatically.

The native host copies only the exact receipt-bound random transfer path,
checks completion and Chrome's safety state, and publishes a new workspace
file without overwriting an existing file. Existing local roots, format
allowlist, 2 GiB copy cap and transfer status semantics still apply.
New browser permissions, host binaries, Agent services and VPS changes are
not part of this increment.

## Verified evidence and remaining rollout

Run chrome-030-blob-witness-frozen-20261127-e used the real accepted frozen
host, Native Messaging, disposable Chromium and synthetic loopback HTTPS.
It completed in 126.11 seconds with exit code 0, confirmed process exit,
empty stderr and FROZEN_CHROME_TRANSFER_END_TO_END_PASS. These checks passed:

- Local catalog 12; exact refs, stale/replaced/mutated node refusal,
  disabled controls, labelled thumbnails and legacy CSS.
- Unlabelled target selection, geometry movement and occlusion refusal.
- A CJK/emoji snapshot of 179,712 ASCII-escaped JSON bytes, including a
  file input with a 3,000-character ID and a null CSS selector.
- Upload, direct download, dynamic HTTPS export and connected-anchor Blob
  export: 1,048,693 bytes each,
  SHA-256 9aaba16c704306f6fb3256a3b2a727706aeb010120c31941ed3fc1359ff4eff2.
- A duplicate same-origin tab refused export before the button click.
- A detached Blob anchor was actually downloaded by Chrome but refused for
  workspace copying, with outcome_unknown and no automatic replay.
- Two actual HTTPS downloads refused the ambiguous receipt and copied
  neither file to the workspace.
- Two connected Blob clicks using the same URL also refused the receipt
  and workspace copy, confirming that witness events are counted separately.

The accepted native executable remained byte-identical, SHA-256
e2d9b2f52efa26291aed7cfdc735b467742bdf7d8e4a7a440c781dd24d2cd71a.
No live provider export, large Blob transfer or paid generation has been
accepted. Those remain separate workflow acceptance tasks.

## Owner-local update

The exact two-file package is prepared at
isolated test workspace The Portable repository contains
tools/update_chrome_visual_export_extension.py for the reviewed 0.2.1 to
0.3.0 installation. It checks baseline and candidate SHA-256 values, unchanged
extension identity and permissions, owner pairing and the native executable.
Its preflight checks package and installed-file integrity; it does not claim
that Chrome is idle. Apply/rollback additionally require exclusive connection
and request leases, no unresolved transfers and a private local backup.

From ordinary PowerShell under the same Windows user as Chrome:

```powershell
py -3.11 -B "isolated test workspace" preflight --stage "isolated test workspace"
```

For the coordinated update, pause BLAZAR Browser and other Chrome MCP work,
run the same command with apply instead of preflight and type UPDATE.
Reload the existing unpacked extension in chrome://extensions and click
Connect / Enable. Verify chrome_status reports connected version 0.3.0,
then inspect a harmless page and confirm viewport/ref fields. The rollback
mode uses the same stage and guarded leases; type ROLLBACK only when restoring
the exact accepted 0.2.1 files. No new profile, service restart or catalog
update is part of this extension-only cutover.

## References

- https://developer.chrome.com/docs/extensions/reference/api/downloads
- https://developer.chrome.com/docs/extensions/reference/api/storage
- https://developer.chrome.com/docs/extensions/reference/api/scripting

## Live Tripo observation ? 2026-11-27

Ordinary Chrome extension 0.3.0 reported connected=true, element_refs=true,
visual_geometry=true, file_transfers=true, export_capture=true at 12:36:02 UTC.
Using the existing owner profile, normal Chrome refs successfully opened
My Assets, the first asset menu, 3D Workspace, and the existing model dated
11-23 16:38. The model loaded (1963631 faces, 1026107 vertices); the labelled
Export control opened the export panel. The page reported GLB and texture
resolution 2k / Current. Credits remained 80 in the observed snapshots.

The snapshot returned exactly 120 elements. Its text included the Export
panel, but the panel controls did not receive usable refs; off-viewport
asset controls occupied part of the list. Source inspection confirms
worker.js currently takes candidates.slice(0,120) before selecting elements.
The next development task is a bounded regression fixture for a late-rendered
export panel after a long asset list, and a reviewed prioritization of
on-screen/active-overlay controls within the existing frame budget.
Preserve existing safety checks, ref invalidation, and export attribution.

No final export click, download, paid generation, publication, or deletion
was attempted. Provider file delivery remains NOT RUN. No extension update,
permission change, or service restart was performed in this observation.


## Chrome 0.3.1 active-surface snapshot priority

Source and real disposable Chromium / frozen Native Host regression PASS.
The element/frame limits, exact refs, file contracts and owner permissions
are unchanged. Owner-authorized 0.3.1 rollout and live Tripo snapshot priority PASS;
actual provider GLB download verified. Automatic receipt-bound workspace
delivery FAIL; the precise cause remains under investigation. See [R3 acceptance](RELEASE_R3.md).


## Chrome 0.3.2 export attribution

Origin-bound detached Blob and public HTTPS/CDN with exact page or origin
referrer are supported by the 0.3.2 source. Desktop focus is no longer an
export precondition. Native terminal browser outcomes are persisted in source;
the installed old native EXE is unchanged. The previously failed Tripo GLB
was recovered to its authorized destination without repeating the export.
See [R3 acceptance](RELEASE_R3.md)
for exact fixture, rollout, and provider acceptance status.
