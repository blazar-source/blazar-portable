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

**R3 — public source alpha (Windows x64, December 7, 2026).**

[Download source from the release](https://github.com/blazar-source/blazar-portable/releases/tag/v0.1.0-alpha.5-r3-source) · [Release details and acceptance](docs/RELEASE_R3.md).

The R3 EXE and standalone ZIP have been tested locally, but are not yet publicly distributed: redistribution terms for bundled third-party DLLs and completeness of licensing notices still require review. Do not download unverified binaries from other sites. The GitHub release currently contains source code, not a ready-made installer.

**Two ways to start:**

1. Install Python 3.11+ from its official source if needed. Download Source code (zip), extract into a separate directory, run **Start-BLAZAR-Portable.cmd**, read the plan and approve it. Choose Core and Diagnostics for a basic setup.
2. [Copy the AI-agent installation prompt](docs/INSTALL_WITH_AI.en.md). Your agent checks the OS, prepares the isolated environment and guides you through the wizard and local MCP setup. Keys and UAC remain under your control.

[Source bootstrap guide](docs/PORTABLE_BOOTSTRAP.md) · [Developer EXE build guide](docs/BUILD_FROM_SOURCE.md) · [Installer guide for reviewed binaries](docs/PORTABLE_INSTALLER.md).

### What's new in R3

- Unified current-user installer and RU/EN wizard.
- Automatic pause and restoration of the verified default Windows Recovery task during upgrade, preserving settings and the DPAPI key.
- Fail-closed busy-file preflight and retry recovery after an interrupted installation.
- Chrome Native 0.3.8, external MCP manager and next-step guidance.

**Tests:** 420 Windows tests: 391 passed, 29 platform or opt-in skips, zero failures or errors. Real installer upgrade with active Recovery, repair, uninstall and reinstall passed in a disposable Windows Sandbox; an existing local test profile was upgraded successfully. [Acceptance and limits](docs/RELEASE_R3.md).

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
- Private verified binary candidates are not public release assets.

[Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [Roadmap](docs/ROADMAP.md)
