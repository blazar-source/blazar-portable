# Chrome Native 0.3.4 — tab screenshots and acceptance

## Accepted deployment checkpoint — 2026-11-30

The owner-authorized Personal deployment runs Chrome Native 0.3.4 with tab
screenshots and downloads enabled. The existing Tripo tab returned an MCP image
showing the blue-armored ant model. The image was visually inspected at the earlier
11:26 UTC / 14:26 Moscow acceptance, not inferred from DOM metadata.
This checkpoint does not substitute for the final fresh-capture/export retest.

| Item | Confirmed result |
| --- | --- |
| Chrome Native | Version 0.3.4; connected |
| Owner permissions | `tab_capture: true`, `downloads_permission: true` |
| Windows Agent | `0.4.16+personal.email.1.chrome.3` |
| Personal catalogs | Gateway 181, tunnel 181; exact parity |
| Fleet selftest | Windows, AM02 and JustHost healthy |
| Ordinary Chrome image | Nonblank JPEG received and model visually confirmed |
| New 0.3.4 real-provider GLB export | Pending a separate final acceptance test |

This table records the 14:26 Moscow deployment checkpoint. Final merged-source
CI, released assets and the fresh-provider test are recorded in the
[R3 release status](RELEASE_R3.md),
with the exact source revision and checksums. A source test alone does not prove
publication. User setup is documented in [Russian and English](CHROME_EXTENSION.md).

## Implementation

`chrome_view(tab_id, expected_origin, max_width=1280)` captures one explicitly
requested, already-active eligible HTTPS tab through the browser compositor.
The owner grants the optional `<all_urls>` permission using **Enable tab
screenshots**. HTTPS **Connect / Enable** and **Enable downloads** remain
independent.

The guard checks the tab, window, origin and document before and after capture
and encoding. It rejects visible sensitive inputs and unverified visible frames,
and honors Pause and permission revocation. These guards do not guarantee
detection of every sensitive pixel. A nearly uniform grayscale central region is
refused as visually unverified; a nonuniform frame does not prove that a
particular 3D model is rendered.

The tool never switches tabs automatically and does not add a CDP listener or
debugger. PNG/JPEG previews are limited to 175000 bytes and 1600 pixels per edge,
checked by SHA-256 on the native host and returned as MCP ImageContent. The
existing Native Messaging transport limit is unchanged.

Personal source catalogs expose the tool with `BLAZAR_CHROME_VIEW_SCHEMAS=on`
after the compatible native host, adapter and extension have been installed.
The coordinated live update has already been accepted as described below;
default-off source flags still preserve other installations.

## Local and frozen-package acceptance before live deployment

Windows Python 3.11 / MCP SDK 1.30.0, local unsigned frozen Portable build:

- 49 Python regression tests ran: 48 passed and one skipped. Seven JavaScript
  regressions passed.
- A disposable real Chromium, packaged Native Host and SDK verified that capture
  without the optional permission was refused while DOM operations remained
  usable. A WebGL PNG at 960×640 had verified RGB pixels.
- Wrong origin, sensitive forms including open shadow roots, unverified visible
  cross-origin frames, gray frames, inactive tabs and Pause were refused.
- A high-entropy image stayed within 175000 bytes; PNG/JPEG decoding and SHA-256
  validation passed.
- Screenshot and download permission flags were reported independently.
  Fixture grants are not proof of the real owner's permission UI.
- Both Personal gateway and stdio tool contracts were tested, including
  MCP ImageContent and rejection of malformed images by the adapter.

At that earlier test stage production Chrome and services had not been changed.
The later live deployment below supersedes the earlier pending-cutover status.

## Source CI

[R3 release status](RELEASE_R3.md)
passed 10/10 jobs on source
[R3 release status](RELEASE_R3.md).
This records the tested source before final branch synchronization. Acceptance
of the eventual release must refer to its exact source and artifacts.

## Personal live deployment — 2026-11-30

The owner installed the native connector and granted screenshots and downloads.
A live `chrome_status` call confirmed version 0.3.4 and both permission flags.
Windows Agent `0.4.16+personal.email.1.chrome.3` and the fleet selftest passed.

The actual prior server catalog contained 180 tools. Source correction
`f1005b4` preserved the exact addition of one tool, `chrome_view`.
The owner-operated VPS updater reported
`gateway=181 tunnel=181 parity=exact stable_services=unchanged`.
The refreshed ChatGPT catalog exposed all 181 tools.

A real owner-authorized ordinary Chrome tab containing the rendered Tripo
WebGL asset was captured by `chrome_view` and returned as MCP ImageContent.
The received JPEG showed the blue-armored ant model. This acceptance used the
owner's existing browser connection. No new export, model edits or paid action
was part of that screenshot test. Behavior on a locked or sleeping Windows host
or a minimized Chrome window was not established.

## Existing GLB recovery and final export gate

The WarAnts destination already contained a recovered GLB:

- Size: 61,355,244 bytes.
- Valid GLB 2.0 header and declared length.
- SHA-256: `12d7fa6832501b855716be19ca0756f9afc5c4673e7a8132e8a7a875b7c720aa`.
- The recovery receipt identifies an earlier successful export dated 2026-11-27.
  Topology and an independent Blender preview matched; a retained provider
  asset ID was not available for identity proof.

This recovery was not a new 0.3.4 export. Previously uncertain receipts remain
uncertain and were not automatically replayed. The separate `not_submitted`
receipt caused by a missing download permission belonged to a text-file
roundtrip test, not a GLB export.

At the 14:26 Moscow checkpoint, a fresh 0.3.4 provider export had not yet run.
The final release acceptance must record a new destination and transfer receipt,
completion through `chrome_transfer_status`, the actual saved bytes, GLB
structure and SHA-256. See the release notes above for that later result. An
uncertain result must be inspected without repeating the triggering export.
