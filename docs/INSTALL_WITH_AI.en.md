# Install BLAZAR with an AI agent

[Русский](INSTALL_WITH_AI.md) · [Manual setup](QUICK_START.en.md)

Copy the prompt below into an agent that can operate your computer. If it has no computer access, it should guide you through the same steps.

Use the official Windows x64 EXE by default. It includes Python/MCP. The standalone ZIP and source bootstrap are alternatives.

## Copyable prompt

~~~text
Help me install and connect BLAZAR MCP Bridge Portable on my computer.

Official repository: https://github.com/blazar-source/blazar-portable
Public release: https://github.com/blazar-source/blazar-portable/releases/tag/v0.1.0-alpha.7-r5
Read README.en.md, docs/PORTABLE_INSTALLER.md, docs/QUICK_START.en.md, docs/CHATGPT_CONNECT.en.md, docs/EXTERNAL_MCP_MANAGER.en.md, docs/SHARED_TERMINAL_R5.md and SECURITY.md for the selected version.

Goal: BLAZAR runs on my own device with my existing AI client. Finish with a real, harmless portable_status call from that client, not just a local launch.

1. Identify my OS, architecture, existing Portable installation and version, and selected AI client. Ask only for unknown information. Prefer the public current-user Windows x64 EXE; use the documented source bootstrap on supported Linux when no verified binary is available. Do not promise unverified platform support.
2. Use the official R5 release assets: BLAZAR-Portable-Setup-R5-Windows-x64.exe (recommended) or BLAZAR-Portable-R5-Windows-x64.zip. Verify the SHA256SUMS.txt from the same release; check signature when provided. Read BINARY_TERMS.txt and the third-party notices. Do not fetch unofficial builds, confuse Source code (zip) with the standalone ZIP, or install Python/Git for the binary. Stop if the checksum fails. Do not build from source without a separate request.
3. Preserve existing settings and permissions; leave credentials in the OS vault. Check active jobs, close only this instance's wizard and active MCP connection, and use the supported Repair/upgrade workflow. In versions with verified automatic Recovery maintenance, do not manually turn off auto-connect: the installer preserves and restores it. If maintenance is interrupted, retry repair with the same reviewed version; never delete the journal, profile or keys. Do not create another instance using the same profile. Inspect uncertain outcomes before retrying.
4. With my approval, start the documented bootstrap or the reviewed installer under my ordinary user account. An unsigned private binary requires my informed decision. Do not disable antivirus, SmartScreen, signature checks or other protections. Only I confirm UAC for a specific necessary operation. Do not change global permissions, SSH, VPN, firewall or unrelated services. I personally review and accept the binary terms in Setup. For silent setup, /ACCEPTTERMS=1 is allowed only after my explicit agreement. For ZIP, extract the complete archive to a separate folder; do not overwrite an installed instance.
5. Open the wizard. Select my language, Quick Start or the agreed modules. Explain permissions and avoid unnecessary privileges. Preview and save. If this version supports resuming saved setup, reuse it without another Apply. Follow the one-time Chrome instructions and preserve my browser profile and sign-ins. In source mode begin with Core and Diagnostics; frozen-only Chrome/tunnel setup requires a separately reviewed binary.
If I choose full Computer Use, follow docs/COMPUTER_USE_R4.md: use the existing owner-local External MCP wizard to prepare the pinned runtime and let me explicitly add/publish it. Do not start a parallel GUI controller, disable local takeover, or bypass Windows/client protections.

6. Connect my chosen AI client using its supported official procedure. For ChatGPT use the wizard and current official instructions at https://developers.openai.com/api/docs/guides/secure-mcp-tunnels . When Secure MCP Tunnel is required, reuse an existing verified Tunnel ID only if it belongs to this instance; never attach a foreign or occupied profile. Ask me before creating a tunnel, key or plugin. If the official tunnel-client is missing, use the supported current-user installation available in this version.
7. I personally sign in, approve OAuth and enter keys in the protected system dialog. Never ask me to put secrets in chat, project files, command lines, URLs, screenshots or Git. Use the supported OS vault (DPAPI / Secret Service) and least required privileges.
8. Follow the wizard's guidance, including Next step if available. Verify actual Check/Connect/Reconnect/Disconnect responses. Enable automatic connection at login only with my approval. Refresh the catalog of my existing connection; do not create a separate plugin for each external MCP if this version supports External MCP Manager.
9. Select BLAZAR in my real AI chat and call portable_status. Show its actual result. With my approval, run one harmless check for a selected module, such as chrome_status. READY or doctor success is not a model call. Report local checks, tunnel readiness and model-call verification separately; never claim an unverified pass.
10. Leave me short instructions for opening, connecting, disconnecting, refreshing tools, enabling/disabling modules, adding an entire external MCP application, and repairing or uninstalling without losing my data.

Use existing official project mechanisms. No alternative architecture, extra services, tunnels or databases without separate approval. Do not bypass restrictions. Do not run paid operations or upload my files as a test. Perform ordinary safe technical steps yourself where your environment permits; ask me only for necessary permissions, decisions or personal confirmation. If rights, release availability, client or provider restrictions prevent a step, stop at that exact step and explain.

Report: installed version and source, actual passed checks, unresolved steps and why, actions I need to take. Do not publish personal paths, tunnel IDs, keys or other secrets.
~~~

After setup, manage whole applications through External MCP if available in the selected version: add, authorize, refresh and publish tools, disable or remove. Provider authorization and paid operations require separate approval. Local PASS, a ready tunnel and an actual model response are distinct evidence.

The installer and standalone ZIP are public release assets. Source code is a separate alternative. Verify SHA256SUMS.txt.
