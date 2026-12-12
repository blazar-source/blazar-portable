# BLAZAR MCP Bridge Portable

![BLAZAR — Your computer. Your apps. Your AI.](docs/assets/blazar-banner.svg)

[Русский](README.md) · [Install with an AI agent](docs/INSTALL_WITH_AI.en.md) · [Quick start](docs/QUICK_START.en.md)

## Your computer. Your apps. Your AI.

**Stop asking AI how to do things. Start asking it to do them.**

BLAZAR connects a compatible MCP client to your computer. Ask your assistant to find files, prepare a report, run an authorized command, or work with your browser, 3D and audio applications. You choose the modules, workspaces and permissions.

- **Local MCP:** stdio on your computer, without a VPS or public IP.
- **Your everyday Chrome:** explicit extension enrollment; separately controlled download and screenshot permissions.
- **External MCP manager:** connect whole applications and services through one manager using supported HTTP/STDIO and authentication methods.
- **Application workflows:** files, terminal, Blender, REAPER, SFX and more.
- **You stay in control:** OS-backed credentials and opt-in automatic connection.

Features depend on enabled modules, installed software and your client. Chrome Native and secure tunnel onboarding require the appropriate frozen components; not every feature is available in source mode.

## Download and start

**R5 — public Windows x64 alpha · Windows 10/11.** No separate Python, Git, terminal or VPS is required for local use.

[**Download the Windows installer (EXE)**](https://github.com/blazar-source/blazar-portable/releases/download/v0.1.0-alpha.7-r5/BLAZAR-Portable-Setup-R5-Windows-x64.exe) · [**Standalone ZIP**](https://github.com/blazar-source/blazar-portable/releases/download/v0.1.0-alpha.7-r5/BLAZAR-Portable-R5-Windows-x64.zip) · [SHA-256 checksums](https://github.com/blazar-source/blazar-portable/releases/download/v0.1.0-alpha.7-r5/SHA256SUMS.txt) · [Release notes](https://github.com/blazar-source/blazar-portable/releases/tag/v0.1.0-alpha.7-r5)

1. Download the EXE, verify its SHA-256, read and accept the binary terms, then run Setup under your ordinary user account. Launch BLAZAR from the Start menu.
2. Select your language and Quick Start or the modules you need. Preview and save. For Chrome, follow the one-time extension enrollment.
3. Copy the generated configuration into your compatible MCP client. For cloud ChatGPT follow the separate secure tunnel guide.

Or extract the entire standalone ZIP into a separate folder, read BINARY_TERMS.txt, and double-click BLAZAR-Portable.exe. Keep the entire folder together. It contains its own Python/MCP runtime.

[**Install with an AI agent — copy this prompt**](docs/INSTALL_WITH_AI.en.md) · [Manual quick start](docs/QUICK_START.en.md) · [Installer / Repair / Uninstall](docs/PORTABLE_INSTALLER.md)

This is an unsigned alpha, not a production or cloud service guarantee. Review [binary terms](BINARY_TERMS.txt) and [third-party notices](docs/THIRD_PARTY_NOTICES.md). Do not disable OS security protections.

### What's new in R4

- Unified current-user installer and RU/EN wizard.
- Automatic pause and restoration of the verified default Windows Recovery task during upgrade, preserving settings and the DPAPI key.
- Fail-closed busy-file preflight and retry recovery after an interrupted installation.
- Chrome Native 0.3.8, external MCP manager and next-step guidance.

**R3 baseline tests:** 420 Windows tests: 391 passed, 29 platform or opt-in skips, zero failures or errors. Real installer upgrade with active Recovery, repair, uninstall and reinstall passed in a disposable Windows Sandbox; an existing local test profile was upgraded successfully. [Acceptance and limits](docs/RELEASE_R3.md).

### Ask your assistant to do real work

| Request | Module |
| --- | --- |
| “Check the BLAZAR connection” | Core / Diagnostics |
| “Find files and prepare a report” | Files & Terminal |
| “Open a website and download an authorized file” | Chrome / Browser |
| “Create a 3D scene and render it” | Blender |
| “Prepare sound effects” | REAPER / SFX |
| “Connect an MCP service” | External MCP Manager |

Specialized modules may require additional software and configuration. Telegram and Hyper-V are not ready. Linux and other MCP clients have not received new independent R3 acceptance.


### Shared terminal — new in R5

Open a native terminal shared with your AI, type credentials locally, then let the assistant continue in the same session. Existing local command permissions; no additional service. [Setup and limits](docs/SHARED_TERMINAL_R5.md) · [R5 acceptance](docs/RELEASE_R5.md).

### Computer Use — new in R4

Full Windows desktop control with CursorTouch Windows-MCP 0.9.1: screenshots, UI Automation, mouse, keyboard, windows and applications. Persistent local STDIO sessions retain the UI Automation element IDs between calls. After saving a base profile, open **External MCP → Prepare Computer Use**, then explicitly add and publish the prepared connection. Python and pinned dependencies are installed automatically on first preparation (internet required). No extra server or tunnel; the existing attended-window module is preserved for existing profiles. [RU/EN setup and scope](docs/COMPUTER_USE_R4.md).

### Connect your AI

Local stdio passed MCP SDK testing. Cloud clients, including ChatGPT, require a compatible account/workspace, supported region and authenticated transport. The frozen Windows wizard supports guided OpenAI Secure MCP Tunnel configuration; actual R3 ChatGPT model-call acceptance is deferred and not established.

[Connect ChatGPT](docs/CHATGPT_CONNECT.en.md) · [Client status](docs/CLIENTS.md) · [External MCP](docs/EXTERNAL_MCP_MANAGER.en.md) · [Chrome](docs/CHROME_EXTENSION.md).

Never expose the local Agent or wizard directly to the Internet, share keys in chat or Git, or disable OS security protections.

### License

**Free for personal and other permitted noncommercial use.** BLAZAR Portable is source-available software, not OSI-defined open source. [PolyForm Noncommercial 1.0.0](LICENSE) permits use, modification and redistribution subject to its terms. Commercial use outside permitted purposes requires a separate written license from the rights holder. Third-party licenses remain intact. [Licensing details](docs/LICENSING.md).

### Support development

If BLAZAR saves you time, voluntary support helps its development. Donations are not required and do not purchase a commercial license.

[**Support BLAZAR on Boosty**](https://boosty.to/blazarart/donate)

[![BLAZAR donation QR](docs/assets/blazarart-donate.png)](https://boosty.to/blazarart/donate)

### Other installation options

- Windows: [source bootstrap](docs/PORTABLE_BOOTSTRAP.md) or [developer build](docs/BUILD_FROM_SOURCE.md).
- Ubuntu x64: [source bootstrap](docs/PORTABLE_BOOTSTRAP.md); separate R3 platform acceptance remains pending.
- For developers: [build from source](docs/BUILD_FROM_SOURCE.md).

[Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [Roadmap](docs/ROADMAP.md)
