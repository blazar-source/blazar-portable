# Optional REAPER and SFX / Audio modules - Windows alpha

Both are independently selectable embedded adapters in the shared module
manager. Existing programs are not installed, removed or reconfigured.

REAPER uses explicitly enrolled Python and run_mcp_server.py paths of an
already installed REAPER MCP server. The real upstream catalog is checked
against a reviewed six-tool read-only schema subset: track count, tempo,
track volume, pan, FX list and master track. The three outer tools expose
status, list and typed calls. Writes are deliberately denied. A named
local mutex and fixed process probe reject overlapping known server calls;
this does not coordinate arbitrary third-party clients. No raw reapy port
probe. Offline status does not assert a live REAPER project connection.
The external runtime is trusted by the owner; only the launcher executable
and main script hashes are checked for changes during the MCP session.

SFX uses the enrolled FFmpeg executable and explicit audio workspace. Four
tools provide status, deterministic procedural WAV creation (tone, wind,
impact), bounded processing and WAV metadata. FFmpeg supports loudness
measurement (loudnorm), normalization, fade-in, WAV and MP3 conversion.
Processing is capped at 60 seconds; this is not a full-file mastering claim.
New files are created in distinct directories; source bytes are unchanged.
Only trusted audio files and executables should be enrolled. No GPU or
Stable Audio text-to-audio model is launched by this module. Neural
generation, managed asynchronous jobs and Artifact Store parity are pending.

Real local acceptance: portable-audio-source-20261126-03 and
portable-audio-frozen-20261126-01 both exit 0. Existing REAPER server listed
93 tools; six schema-matched reads were exposed. REAPER was closed: no
actual project read or edit tested. Invalid/mutating calls denied, offline
behavior and module revocation verified. Actual FFmpeg created/processed
a disposable procedural fixture, measured loudness, normalized, faded and
converted to WAV/MP3; source SHA-256 unchanged. Real MCP SDK and Core-only
reconnect passed. Frozen Core regression passed. Three new unit tests
passed. The first two source attempts exposed and fixed process-probe
false positives and nested asyncio loop usage. No owner project, program
settings or personal Agent changed.

Embedded adapters have no separate binary to uninstall; module disable
removes the tool registration after reconnect, and subsequent calls on the
existing session are denied. Repair of embedded code uses application
repair. External application and dependency installation are not automated.
Native installer/independent-machine acceptance remains pending.

## REAPER project editor (alpha.2)

The optional editor adds four tools (seven REAPER MCP tools total). The
existing reapy Python/server integration remains independently optional and
read-only. The wizard can enroll an installed REAPER executable, an explicit
project workspace and FFmpeg without requiring an upstream MCP server.
Create a native-format RPP and local copies of up to eight PCM WAV tracks,
with position, source offset, duration, volume, pan, mute and fades.
Project edits create a new managed folder, with copied media and a checksum
receipt. Original RPP and source WAV files are not overwritten. Unmanaged
or externally changed projects are rejected. Receipts are integrity checks,
not signatures against a malicious local user. Only trusted PCM WAV input;
limits are 60 seconds, 16 MiB per source and 64 MiB total input.

The preview operation uses FFmpeg with a fixed filter graph, not native
REAPER rendering. Stereo balance and pan law are not guaranteed to match
REAPER exactly. The result is a 48 kHz stereo PCM WAV; no automatic
normalization, mastering, plugin chain or peak clipping prevention is claimed.
The RPP writer uses standard native project/track/item tokens; opening the
emitted project in the native DAW has not yet been accepted. The reaper.exe
path is checked but the editor/preview itself does not execute REAPER.
No arbitrary RPP parsing, live project edits, FX insertion or native render.

Native render investigation: separate temporary profile and new-instance
CLI, following the documented -cfgfile/-newinst/-renderproject semantics.
References: https://github.com/ReaTeam/Doc/blob/master/REAPER%20CLI.txt
and https://mespotin.uber.space/Ultraschall/Reaper_Config_Variables.html .
The native instance reached VST scanning and did not produce audio within
the tested deadline, including a retry using a fresh empty VST folder.
Only the directly spawned test process was stopped. Production REAPER
was closed; no real profile, project, license or plugin configuration was
copied or altered. A separately initialized owner-approved test profile
and native DAW load/render/FX acceptance are required to finish this module.

Real source MCP smoke: created two-track RPP and separate mix revision,
FFmpeg produced actual 48 kHz stereo WAV, measured channel RMS confirmed
-6 dB gain with fades and mute, source hashes unchanged, scope/tamper and
revocation denial passed. Native RPP load/render is NOT verified by this test.

Frozen job portable-reaper-alpha2-frozen-20261126-01 exit 0: managed RPP revisions, measured FFmpeg stereo mix, original source integrity, scope/tamper denial, existing 93-tool upstream catalog with reviewed subset, SFX regression, revocation and Core bundle passed. This receipt predates the subsequent job-retention patch; native REAPER DAW loading/render/FX remain unverified.

## SFX neural generation (alpha.2)

Ten SFX tools. The original procedural and FFmpeg tools are unchanged.
Optional neural settings enroll the existing ComfyUI python.exe, main.py
and a model directory containing checkpoints/stable-audio-open-1.0.safetensors
and text_encoders/t5-base.safetensors. No model download, installation, or
change to the owner's existing configuration is performed. The local wizard
accepts those three paths independently of the basic audio workspace.
The neural runner starts only from an explicit local owner command:

    BLAZAR-Portable.exe --config PATH sfx-job-runner

MCP queues a fixed reviewed eight-node Stable Audio Open graph (one variant,
1-30 seconds, 10-50 sampling steps, uint32 seed, bounded prompts). It exposes
status/result/cancel/list via the existing durable Journal; stable IDs remain
reserved, including archived history. Requests and outputs are local; no
custom-node or arbitrary workflow execution is exposed. The owner must
trust the enrolled runtime and models. The existing ComfyUI source may
also read its existing extra model path config. This is not an OS sandbox.
Each job launches a distinct loopback-only ComfyUI process with a temporary
base and output directory; no use of a pre-existing instance. Before API
calls, the listener PID must match the child process. No automatic retry of
POST /prompt. Custom nodes and API nodes are disabled. Existing known
ComfyUI process detection is conservative and does not cover all possible
launchers. Windows Job Object terminates the owned process tree on exit;
no unrelated process is stopped. The preflight requires an NVIDIA GPU,
at least 8192 MiB and 65 percent free VRAM, and utilization <=35 percent.
ComfyUI reserves 2 GB, uses CPU text encoding, and stops owned generation
on sustained free VRAM below 1024 MiB. These are soft resource safeguards,
not a hard GPU memory quota, and other applications may allocate memory
concurrently. No global cross-application GPU scheduler. The local mutex
serializes Portable neural jobs. Results are converted to bounded 44.1 kHz
stereo PCM WAV, with a diagnostic log on failure. A cancel request stops
owned work but active neural cancellation is not yet accepted. Runner
startup and dependency provisioning remain manual.

Native source smoke portable-sfx-alpha2-source-20261126-02 exit 0: actual
Stable Audio Open 1.0 via local existing ComfyUI and RTX 3060, generated
1.0 second WAV, 44100 Hz stereo, 176478 bytes; reconnect, same-ID no replay,
conflicting seed denial and module revocation passed. Three additional
unit/integration tests passed: workflow bounds, resource denial, actual
isolated synthetic HTTP fixture and native FFmpeg conversion. Initial
attempt rejected a false positive from the smoke command line; detection
was narrowed to the executed script. GPU guard also refused busy samples,
then permitted a low-utilization sample. After the successful smoke the
owned ComfyUI process was gone and free VRAM returned to about 10546 MiB.
No production project or personal settings were edited. Audio content was
checked for nonzero PCM, not subjective artistic quality. Maximum duration
and production throughput remain unverified.

Frozen job portable-sfx-alpha2-frozen-20261126-02 exit 0: actual Stable Audio Open CUDA generation from the rebuilt EXE, 1-second stereo 44100 Hz WAV, durable reconnect, no replay/conflicting ID, revocation and Core bundle smoke passed. Venv fixture launch was corrected to use the real base executable; transient Windows log cleanup is retried, not ignored. Three source and three build-environment neural tests passed. Existing audio unit tests and shared retention fixture passed.
