# Chrome visual capture revision 0.3.3-capture.1

Chrome foreground capture now prefers the exact eligible HWND, falls back to
the existing visible rectangle when the preferred capture is unavailable or
has wrong geometry/possible blank content, and rejects both unusable frames.
The central near-uniform grey-frame heuristic is not a semantic guarantee:
a real uniform page can be refused and a nonuniform frame is not proof
that a particular object is visible.

The live inherited GUIExecutorRemote -> GUIExecutorV2 -> GUIExecutor.capture
and inline preview_gui path are covered by unit tests with simulated images.
A native locked-desktop check runs before/after capture and before fallback.
Existing executable/path enrollment, title policy, input and confirmation
rules remain unchanged. No new Chrome access is granted by this change.

Verified on Windows Python 3.13 / Pillow 13.0.0 on 2026-11-30:
6 capture tests passed in each repository, including remote and inline view,
wrong geometry, grey frames, lock transitions and focus changes. Existing
Chrome policy/input tests: Personal 42 passed, Portable 41 passed.
Additional Portable computer-use tests: 5 passed using its CI venv.
No real capture or privileged live deployment is implied by these fixtures.

## Portable scope

The shared Windows source and its capture regression tests are updated.
The opt-in local computer-use module intentionally excludes Chrome from
its supported application list and retains its existing per-action local
consent and visible-rectangle view; ordinary Chrome uses Native Messaging.
No browser enrollment or consent policy is changed. The existing
0.3.3 Chrome Native package remains valid; new source CI is separate from
that published binary tag.


## Source and CI acceptance — 2026-11-30

Portable main commit `b6d23cfafbd97f53b689436d4b5458faea6e74f6`; GitHub Actions run 46333127261 completed successfully. The shared Windows GUI executor source and capture tests are present. The opt-in Portable computer-use path intentionally continues to exclude ordinary Chrome and preserves local per-action consent. The Personal live installation and its owner cutover script are not part of the Portable package. Live GUI screenshot acceptance is tracked separately in Personal.

## Additional real-world diagnostic evidence — 2026-11-30

A recurrent uniform Chrome frame was reproduced on a Personal installation while the input desktop was unlocked. Both Pillow HWND and visible-rectangle capture were unusable; an isolated Windows Graphics Capture 2.0.1 diagnostic targeting the same authorized foreground window also produced uniform center content. The direct HWND size differed from GetWindowRect, demonstrating an additional real geometry limitation. Do not relax the geometry/quality gate on the assumption that the frame is valid. WGC was not added to the shipped runtime. A temporary display-required request did not help. An explicitly authorized F11 full-screen transition restored actual rendered content; the normal window mode was subsequently restored and real capture succeeded. This is a practical recovery observation, not a general guarantee or proven root-cause fix. Check current viewport/geometry after every transition (input handling is asynchronous); keep read-only capture separate from input. Browser-native captureVisibleTab may warrant investigation, but requires Chrome all_urls or activeTab permission; do not broaden enrollment silently. No change to the Portable capture authorization model, packaged binaries, or current release is implied by this documentation-only update.
