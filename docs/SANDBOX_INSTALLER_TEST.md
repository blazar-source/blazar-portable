# Disposable Windows Sandbox installer pilot (E: staging)

**Status as of 2026-11-16: Sandbox OS feature ACTIVE after owner reboot;
first-run client update BLOCKED by Microsoft Store timeout; guest GUI test NOT RUN.** This is a private,
unsigned developer acceptance gate, not an end-user installation guide.

## Host preflight

- Owner's PC: Windows 11 Pro 64-bit (build 26200), 31.8 GiB RAM,
  Hypervisor present; **Windows Sandbox executable initially absent,
then present after the owner rebooted**.
- `E:` is a 931.5 GiB data volume with ~261.3 GiB free at preflight.
- The BLAZAR MCP Bridge terminal runs as a **non-elevated** user. Querying
  Windows Sandbox directly required elevation. With the owner's explicit
  permission and via Google Remote Desktop, Windows' **normal UAC** approved
  the one-time `Enable-Sandbox-NoRestart.cmd` launch. Microsoft DISM then
  installed `Containers-DisposableClientVM` (CBS state 7), but logged
  **`Reboot required=yes` and `Restart suppressed by /NoRestart`**.
  The agent did not reboot the host; the owner rebooted it later on
  2026-11-16. `WindowsSandbox.exe` became available after that reboot.
  **No Sandbox guest started.**
- Windows Sandbox is a Windows OS feature and **cannot be promised to live
  entirely on E:** Windows manages its system components and guest backing
  storage. Only staged test assets, configuration and result files are
  explicitly placed on `E:`.

## Scoped files and settings

The test workspace is exactly `E:\BLAZAR-Portable-Sandbox-Test`:

| Path | Purpose |
| --- | --- |
| `payload\BLAZAR-Portable-Setup-alpha5-unsigned.exe` | Previously successful, private B5.1 installer artifact; **13,018,311 bytes**, SHA-256 `DD684343FB4DA5B579ADDB051A840DA9E09859C137F19369D29649AFA2711799` |
| `payload\smoke_portable_sandbox.ps1` | PowerShell 5-compatible native NSIS GUI driver; refuses to run unless the current guest user is `WDAGUtilityAccount` |
| `results\sandbox-test.log` | Only mapped writeable host folder for pass/fail receipts, created by the guest test |
| `BLAZAR-Portable-Test.wsb` | Isolated guest settings, staged on the E: volume |
| `Enable-Sandbox-NoRestart.cmd` | One-time opt-in administrator/UAC feature enablement, with explicit DISM `/NoRestart` and a log under `results` |

The `.wsb` file maps only `payload` **read-only** and `results`
**writeable**. Guest networking, vGPU, clipboard, microphone and camera
redirection are disabled. The installed executable, HKCU registry entry and
Start-menu shortcuts are all created **inside the disposable guest**.
The host's live Bridge, VPN, agents, models and browser sessions are not
shared or modified.

`tools/smoke_portable_sandbox.ps1` implements the real GUI wizard flow:

1. Check empty test profile, launch unsigned NSIS setup, activate Next and
   Finish, verify Core and marker/registration/package check.
2. Damage a known Core resource, launch *offline* GUI Repair, require its
   original SHA-256 and user-owned sentinel/settings to survive.
3. Launch GUI Uninstall; verify manifest-owned files are gone while notes
   and settings remain. Emit clear PASS or FAILED receipts to `results`.

Only the script's **PowerShell parser** has passed on the host. Two attempts
were made to launch the isolated `.wsb` after the owner rebooted, but the
**host's Windows Sandbox client update never completed**. No guest, BLAZAR
installer, repair or uninstall process has been launched. Windows Sandbox
might surface unsigned-file warnings; never silently bypass OS protections.

## Launch gate

At enablement time the owner approved the built-in feature **without any
agent-initiated reboot**; the owner later restarted the PC independently.
The normal Bridge token remains non-administrator; the owner
approved the standard Windows UAC prompt remotely via Google Remote
Desktop. The elevated `Enable-Sandbox-NoRestart.cmd` ran Microsoft DISM,
not any custom elevation bypass. The exact evidence is at
`E:\BLAZAR-Portable-Sandbox-Test\results\dism-enable-sandbox.log`:

- `Feature Containers-DisposableClientVM ... DISM_INSTALL_STATE_INSTALLED`
- `The image requries a reboot.` (original DISM log spelling)
- `DISM.EXE: Image session has been closed. Reboot required=yes.`
- `DISM.EXE: Restart suppressed by /NoRestart command line switch.`

**After the owner rebooted**, Windows Sandbox was available and the prepared
`.wsb` test was launched twice. Both attempts stayed on the host splash
`Загрузка и установка обновлений...` (downloading and installing updates).
Windows Event Log `Microsoft-Windows-Store/Operational`, Event ID `2008`,
reported `0x80072EE2` while fetching the Microsoft Store catalog item
`9NSMXC3NB0HN`. The same Microsoft catalog HTTPS URL timed out in an
independent read-only request, although DNS resolution succeeded. No guest
receipt `results/sandbox-test.log` was created. The two blocked client
processes were closed; no Sandbox process was left running.

**STOP: BLOCKED_BY_MICROSOFT_STORE_TIMEOUT, not a BLAZAR installer failure.**
Do not change the owner's VPN, proxy, firewall or network configuration
without fresh approval. The host attempt log is at
`E:\BLAZAR-Portable-Sandbox-Test\results\host-sandbox-bootstrap-2026-11-16.txt`.
Once Windows can reach the official Microsoft Store/Windows Update endpoints
(or a separate disposable Windows runner is available), retry this `.wsb`
pilot and verify the isolated GUI results before marking B5.2 PASS.
Microsoft's [Windows Sandbox versions](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-versions)
and [troubleshooting](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-troubleshoot)
confirm the Store-based first-run upgrade and its network requirements.

The normal hosted-CI GUI test remains blocked by the GitHub Actions budget;
see [B5.2 status](ACCEPTANCE_NATIVE_GUI_2026-11-16.md). A real clean
independent VM/first-logon human GUI acceptance and installer signing are
still required. No public distribution or release tag is authorized.
