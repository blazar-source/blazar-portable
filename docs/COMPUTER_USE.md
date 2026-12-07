# Computer Use - Windows local alpha

Six tools: gui_status, gui_windows, gui_view, gui_prepare, gui_commit, gui_cancel.
The common module manager registers these independently of Browser or Files.
An owner enrolls exact supported local EXE paths in the permissions step.
The implementation reuses the native Win32 GUI executor, restricts it further
to enrolled foreground application paths, redacts titles and excludes browser
and sensitive windows. Capture requires local approval; returns a bounded
in-memory JPEG of the visible screen rectangle, not an occlusion-free image.
Inputs use one-shot, expiring plans, window identity rechecks and a native
local approval dialog; no remote approval bypass. Changes to permissions
or module disable block subsequent calls from an existing client.

Source: 3 native/synthetic tests passed; actual MCP SDK transport verified
native desktop status, invalid target rejection, invalid commit rejection,
revocation and Core reconnect. Synthetic backend verified scoped window
selection, capture denial, one-use input approval and revocation. No actual
screen capture, SendInput, or physical approval prompt executed on the owner
desktop. Real attended input acceptance remains open.

Frozen job portable-computer-use-frozen-20261126-01 exit 0; pinned Pillow
12.3.0 bundled on Windows. Real frozen GUI MCP status/denial/revocation,
Files & Terminal regression, and frozen Core smoke all passed.
This is an embedded module; disable removes tools, no separate binary
uninstall. Full remote session parity is not claimed.

## Extended actions (alpha.2)

The six MCP tool names are unchanged. gui_prepare now accepts right-click,
double-click, scroll and drag, in addition to click/move/key/type. Drag has
explicit end_x/end_y and duration_ms (50-1500). Additional allowlisted keys
include Enter, Home/End, PageUp/Down, Shift+Tab, Ctrl+A/F/S/Z/Y. Alt+F4 and
arbitrary shortcuts remain denied. Text is limited to 160 BMP characters
without control characters or surrogates. The exact plan is shown locally,
including drag endpoints and duration; the remote receipt omits typed text.

The Portable native backend checks WindowFromPoint and GetAncestor before
mouse movement/input and along the drag path; an overlapping foreign window
causes refusal. Permission is checked again before input and during typing
and dragging. This reduces risk, but does not make GUI input atomic against
all concurrent desktop changes. A partially attempted native action is
reported as outcome_unknown, executed=null, retry_safe=false; no automatic
retry. Capture remains a locally approved visible rectangle and can include
occluding content. The prompt explicitly discloses this. Real attended
input/capture acceptance is still required; no unattended approval bypass.

Five Windows unit tests pass, including extended synthetic action plans,
coordinate and keyboard policy, point-check hook before moving the cursor,
one-use consent, revocation during consent and partial action failure.
Actual source MCP status/denial/revocation and Core reconnect also pass.

Frozen job portable-gui-alpha2-frozen-20261126-01 exit 0: actual native status, MCP schema/denial/revocation and Core reconnect, terminal job reconnect/cancel/timeout regression and frozen Core smoke passed. No physical mouse/keyboard or screen-capture acceptance performed.
