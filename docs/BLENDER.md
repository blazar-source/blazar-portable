# Blender - Windows local alpha

This optional embedded adapter uses the owner's existing Blender executable
and one explicit workspace, not a second Blender installation. The common
wizard records both paths. No hard-coded owner installation path exists in
the module. Five typed operations: status, primitive creation, geometry
inspection, bounded CPU render, GLB export. No arbitrary Python runner,
GPU rendering, persistent job journal or GUI launch in this alpha.

Every Blender invocation is a separate background process owned by a
Windows Job Object. Automatic project scripts are disabled. Rendering and
export never save the source; new outputs have unique directories. The
workspace boundary checks input paths and disallows protected roots and
links. This is not an OS sandbox for Blender or linked project assets:
only open projects you trust. The selected executable is trusted by the
owner and its hash is checked for changes during each MCP session.
Disabled or changed local permissions block subsequent calls.

Actual source MCP test portable-blender-source-20261126-01 exit 0:
existing Blender 5.2.4 LTS, disposable workspace, create cube, inspect
eight vertices, CPU PNG 64x64, GLB export, unchanged source SHA-256,
out-of-scope denial, revoke and Core reconnect. No personal projects
or GUI sessions touched. Full personal Blender parity is pending.

Frozen job portable-blender-frozen-20261126-01 exit 0: actual Blender
create, inspect, CPU render, export, revocation and Core regression passed.

## Scene, animation and GPU rendering (alpha.2)

Nine typed tools, including blender_create_scene, blender_animate,
blender_devices and blender_render_frames. Build a new scene with up to
32 named cube/sphere/cylinder/cone/plane/torus objects, bounded XYZ transforms
and RGB material colors. Save a separate animated project using 2-32
strictly ordered location/rotation keyframes and 1-60 fps. Render up to
eight explicitly selected frames into separate PNG files, 64-512 pixels.
The per-call render timeout is 180 seconds; no durable Blender-specific
render job yet. Existing primitive creation, inspection, PNG and GLB remain.

The wizard now includes an unchecked GPU permission. CPU is the default.
The model may request an exact CUDA, OPTIX, HIP or ONEAPI backend only when
GPU use is enrolled. Missing devices/backend errors fail, with no silent
CPU fallback. Device detection is informational and does not imply actual
render acceptance on every GPU. The renderer uses eight Cycles samples and
limits CPU threads to two. No hard VRAM quota is enforced; use the small
preview bounds and do not enable GPU on a machine where it conflicts with
other tasks. The original .blend is not saved by render/export; animation
writes a new project. Trusted project inputs only: linked external assets
are not a complete OS sandbox. Automatic project Python is disabled.
Arbitrary model-generated bpy code and a Blender-specific persistent job
queue remain pending, not included in the new tool contract.

Source job portable-blender-alpha2-source-20261126-01 exit 0: real Blender
5.2.4 created a two-object colored scene, wrote a keyframed project, rendered
frames 1 and 12 to different PNGs, verified original project hashes,
inspected devices and rendered a real 64x64 CUDA PNG on RTX 3060. CUDA and
OPTIX were detected; only CUDA was exercised. No personal projects changed.
Four Windows unit tests, including explicit GPU-denial before process launch.

Frozen job portable-blender-alpha2-frozen-20261126-01 exit 0: native scene, animation, distinct frame render, CUDA render, source preservation and revocation through the rebuilt EXE, plus Core package/wizard/stdio smoke passed.

## Durable render and locally approved bpy scripts (alpha.3)

Fifteen tools. The existing persistent job journal/worker implementation
is reused for Blender in its own private config-associated directory.
The owner starts a separate process with the same configuration:

    BLAZAR-Portable.exe --config PATH blender-job-runner

Queue 1-120 distinct frames (1-1000), square output 64-1920 pixels,
CPU or an explicitly enabled GPU backend, timeout 1-3600 seconds. The
runner serializes submissions within that profile. It preserves receipts
across MCP reconnect, refuses conflicting IDs, and does not automatically
replay uncertain outcomes. Existing typed immediate renders remain limited
to 8 frames and 512 pixels. No guarantee of maximum VRAM usage or full
120-frame/1920-pixel throughput has been established. Queued rendering
reads the authorized source path at execution, not an immutable source
snapshot; linked assets remain outside a full filesystem sandbox.

For custom bpy work, the owner must review the complete .py file and
approve its exact SHA-256 locally:

    BLAZAR-Portable.exe --config PATH blender-grant-script ID --path SCRIPT.py --confirm ALLOW-BPY-SCRIPT
    BLAZAR-Portable.exe --config PATH blender-revoke-script ID

MCP cannot create grants, start a runner or supply inline Python. At
submission and execution, the workspace script bytes must match the grant.
The worker executes a private snapshot of those bytes and passes a new
output path via BLAZAR_OUTPUT_BLEND. The script should save its new .blend
there. Script code has all the OS rights of the Blender process: this is
not a sandbox, and approval does not guarantee the script preserves other
files or avoids network or imported code. Only review and approve trusted
scripts and their dependencies. No script code in the command line or
request receipt. Wizard changes to the executable/workspace drop old grants;
otherwise existing grants are preserved, and the wizard cannot add grants.

Source job portable-blender-alpha3-source-20261126-01 exit 0: actual Blender
frame render across MCP reconnect, stable ID/no replay, source SHA unchanged,
actual locally approved bpy monkey creation and output inspection, changed
script and unauthorized script denial, GPU opt-in denial, cancellation and
revocation. The cancellation smoke may cancel before render starts; it does
not establish physical interruption of every active Blender operation.
No production scene or personal configuration changed.

Runner startup still requires an explicit local command; installer-managed
startup, journal archival, crash recovery, and GPU resource quotas remain
open. No unrestricted model-generated script execution is enabled by default.

Frozen job portable-blender-alpha3-frozen-20261126-01 exit 0: render and approved script jobs, reconnect, no replay, changed-script denial, cancellation, revocation, existing terminal-job regression and Core package/wizard/stdio all passed.
