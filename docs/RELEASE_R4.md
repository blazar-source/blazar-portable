# R4 — release status / Статус выпуска

Runtime version 0.1.0-alpha.6. Windows 10/11 x64 unsigned alpha. R3 remains available and immutable.

## Scope

R4 adds persistent STDIO to the existing external manager and an optional managed CursorTouch Windows-MCP 0.9.1 preparation workflow. It preserves the legacy attended-window module, upstream local takeover and the existing owner-local enrollment and publication steps. No new public service or tunnel.

The earlier R3 [acceptance evidence](RELEASE_R3.md) is a baseline. The existing Personal Bridge separately accepted actual screenshots, input, and UI Automation labels across calls. R4 uses the same reviewed persistent STDIO mechanism. Cloud client acceptance remains separate. See [Computer Use RU/EN](COMPUTER_USE_R4.md). First optional preparation requires internet; Core remains self-contained.

## Verified R4 checks

- Selected Windows regression: 442 discovered, 413 passed, 29 platform or opt-in skips, 0 failures/errors (307 Portable, 65 setup, 70 tunnel tests). Focused external suite 64 discovered, 61 passed, 3 skipped; five new Computer Use preparation tests PASS.
- Official Windows-MCP 0.9.1 wheel compared with the accepted upstream source. First managed preparation and repeat/reuse passed with pinned dependencies; exact frozen wizard preparation also passed. Preparation never creates an external MCP enrollment or publishes tools.
- Frozen Core resources, Recovery opt-out smoke, no-Python-PATH startup, GUI HTTP setup and actual local MCP SDK smoke PASS.
- Frozen persistent STDIO fixture: same child PID and state across calls, crash recovery with exactly one upstream dispatch and no replay PASS.
- Exact public installer: offline Windows Sandbox upgrade R3 to R4 with active Recovery and preserved profile/DPAPI vault PASS; new Computer Use option visible without automatic enrollment; repair and uninstall PASS.
- Technical redistribution notices: original Core inventory plus upstream MIT notice (156 component entries, 387 notice sections). Additional Python 3.14 and wheels are downloaded on demand, not redistributed in the binary.

The full graphical Computer Use workflow was accepted in the existing Personal Bridge. This public alpha has separate packaging/preparation and local SDK evidence; it does not claim independent acceptance of every GUI application or the public Portable cloud route. Single-monitor native evidence; multi-monitor and non-default DPI are not physically accepted. A hard process kill can leave descendants; normal EOF and release remain supported cleanup.

## Download

See the [R4 release](https://github.com/blazar-source/blazar-portable/releases/tag/v0.1.0-alpha.6-r4) and SHA256SUMS.txt. Do not use any incomplete development binary. Signing, independent security review and the Core dependency security refresh remain open.
