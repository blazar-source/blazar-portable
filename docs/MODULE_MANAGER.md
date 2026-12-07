# Portable product module architecture

Goal: one install and maintenance interface, with user-selected modules
and hardware-aware discovery. No per-module installer UX by default.

## Current contract

- Catalog is authoritative for availability, version, permissions, declared
  tools and supported OS. Compatibility discovery is separate from readiness.
- ModuleManager describes, plans, dispatches and diagnoses through a fixed
  adapter registry. No arbitrary module imports or remote maintenance tools.
- Wizard stores the plan in a one-use approval ticket with settings revision;
  preview is read-only and preserves existing permissions. The CLI uses
  explicit module/action confirmation for repair/removal.
- The shared UI renders catalog rows, enabled/installed/health states,
  local compatibility, diagnosis, and applicable maintenance operations.
- Core and Diagnostics are embedded; no separate runtime to uninstall.
  Their registry can be diagnosed without launching an agent.
- Browser is the first independent payload adapter. The existing native lease,
  private staging, exact-file deletion, quarantine and profile-preserving
  repair remain intact. Existing Browser CLI/API names remain compatible.
- Hyper-V appears in the catalog as planned, not enabled merely because the
  feature is present. No hardware or programs are altered by discovery.

## Next adapter order

1. Files & Terminal with explicit roots/commands and local agent lifecycle.
2. Computer Use with explicit application/desktop permissions.
3. Hyper-V with capability probe and per-operation authorization.
4. Blender, REAPER, SFX, Mail and Telegram as independent optional modules.
5. Linux Agent and authenticated HTTPS Gateway for remote access.
6. Signed artifact version updates, rollback/interruption recovery, native
   NSIS integration and independent machine tests.

Each adapter must have real catalog/call, compatibility, permission,
install/enable/disable/repair/remove tests before becoming available.
A future module manager update API must not advertise unsupported upgrades.

## Local acceptance, 2026-11-26

Source job portable-module-manager-source-ui-20261126-01: exit 0.
Portable suite: 41 tests, 38 passed and 3 skipped; Browser suite: 42 passed.
Actual Chromium shared wizard repair, disable and removal preserved a
synthetic profile. Frozen executable generic diagnose/inventory and denial
of a planned Hyper-V remove action passed on a disposable configuration.
No production configuration changed.
Frozen job portable-module-manager-frozen-20261126-01: exit 0; rebuilt
EXE, offline provision, real MCP, active lease denial, repair, remove,
re-enable and Core regression smoke passed. Native NSIS remains untested.

Files & Terminal is now an embedded adapter (Windows source accepted). It shares the common lifecycle, with explicit workspace roots in the wizard and local exact command grants. See [Files & Terminal](FILES_TERMINAL.md). Full shell/session/job parity is not claimed.

Computer Use is now integrated as a Windows embedded alpha adapter: explicit application paths, local one-use approval, real native status and source/frozen MCP transport acceptance. Actual attended input remains untested. Hyper-V is installed on the development host but Get-VM is denied by the current Windows token; the probe reports access unavailable, without elevation or group changes. Hyper-V remains planned until native acceptance.

Blender is integrated as a Windows embedded adapter with explicit executable and project folder enrollment, five bounded native background operations and real source MCP acceptance. See [Blender](BLENDER.md).

REAPER and SFX / Audio are Windows embedded alpha adapters; the first exposes a reviewed read-only subset of an existing upstream MCP, the second supports procedural effects and native FFmpeg processing. Source/frozen transport and actual FFmpeg operations passed. Live REAPER project acceptance, neural Stable Audio and full personal parity remain open. See [Audio modules](AUDIO_MODULES.md).

Mail is a Windows embedded read-only alpha adapter for an explicitly enrolled native email-mcp provider and account aliases. Synthetic provider transport and real Portable source/frozen registry and revocation passed; actual account acceptance and write workflow remain open. See [Mail module](MAIL_MODULE.md).

Telegram personal-account foundation has native DPAPI storage and a staged read-only client/enrollment candidate. It remains planned, with no registered tools until dependency and real account acceptance. See [Telegram foundation](TELEGRAM_FOUNDATION.md).

Linux Agent and Gateway are selectable embedded transport-alpha adapters using the existing signed Agent channel and authenticated HTTP gateway. Windows source/frozen local SDK transport with a signed synthetic Linux peer passed. Native AM02, SSH/TLS deployment, full local-module remote exposure and OAuth are pending. See [Linux and Gateway](LINUX_GATEWAY_MODULES.md).

Files & Terminal alpha.2 adds five durable job tools (13 total), with an independently owner-started local runner and immutable receipts. Actual source/frozen SDK reconnect, cancellation and timeout passed. Interactive sessions, automatic runner startup and archival remain pending. See [Files & Terminal](FILES_TERMINAL.md).

Computer Use alpha.2 expands the existing six tools with bounded drag, scroll, right/double-click and selected keyboard shortcuts, local one-use approval, pointer ownership checks and explicit uncertain partial-action receipts. See [Computer Use](COMPUTER_USE.md). Attended native input remains an acceptance gate.

Blender alpha.2 adds typed scene creation, keyframe animation, frame sequences and opt-in GPU rendering (nine tools). Real native CUDA source acceptance passed. Arbitrary bpy scripts and Blender-specific durable jobs remain open. See [Blender](BLENDER.md).

Blender alpha.3 adds durable render/script jobs (15 tools) using the existing owner-started runner protocol. Custom bpy execution is restricted to explicitly reviewed local SHA-256 grants. Actual Blender source acceptance passed. See [Blender](BLENDER.md).

REAPER alpha.2 adds managed RPP project creation, separate mix revisions, inspection and actual FFmpeg stereo preview (seven tools total). Existing read-only upstream MCP remains optional. Native DAW load, render and FX remain unaccepted because isolated REAPER startup stayed at VST scanning. See [Audio modules](AUDIO_MODULES.md).

SFX alpha.2 adds six neural queue/status/result tools (ten total). Reuses an explicitly enrolled local Stable Audio Open/ComfyUI runtime and the persistent journal/retention engine; real RTX 3060 source acceptance passed. See [Audio modules](AUDIO_MODULES.md).

## Ordinary Chrome checkpoint
The Chrome extension module is independently selectable and reuses the
existing signed-in browser. Real local connector and Tripo workspace
acceptance passed on 2026-11-26. Follow [the one-time Chrome guide](CHROME_EXTENSION.md).
Playwright remains an independent optional isolation module.
