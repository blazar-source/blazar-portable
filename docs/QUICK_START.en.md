# Quick start — BLAZAR Portable R3

[Русский](QUICK_START.md) · [Install with an AI agent](INSTALL_WITH_AI.en.md)

**Public source alpha.** Prebuilt EXE/ZIP assets are not public yet. Source code
(zip) is not the standalone executable ZIP.

## 1. Install

1. Install Python 3.11+ from https://www.python.org/downloads/ if necessary.
2. Download source from the [R3 release](https://github.com/blazar-source/blazar-portable/releases/tag/v0.1.0-alpha.5-r3-source) and extract it to a separate directory.
3. Run Start-BLAZAR-Portable.cmd. Read its plan and confirm INSTALL. It prepares the isolated .venv-portable environment and opens the wizard.

Do not run as administrator without need or overwrite another BLAZAR instance.

## 2. Configure

Choose Core and Diagnostics for your first local connection. Enable other modules only as needed. Select authorized workspaces, preview and save. If the wizard resumes an existing configuration, do not overwrite it unnecessarily.

## 3. Connect AI

Copy the generated stdio command and arguments into a compatible local MCP client's settings. Ask it to call portable_status and verify the actual tool response. MCP SDK acceptance is not a guarantee of every client's compatibility.

Chrome Native and guided Secure MCP Tunnel require the appropriate frozen Windows build; see [developer build](BUILD_FROM_SOURCE.md), [Chrome](CHROME_EXTENSION.md) and [ChatGPT](CHATGPT_CONNECT.en.md). R3 cloud acceptance is deferred.

## 4. Update and remove

Use a separate reviewed source checkout and the supported Repair-BLAZAR-Portable.cmd. Close the wizard and active MCP client before maintenance. Uninstall-BLAZAR-Portable.cmd removes its managed environment, not your source and settings. For a reviewed prebuilt installer supplied separately see the [EXE guide](PORTABLE_INSTALLER.md).

[External MCP](EXTERNAL_MCP_MANAGER.en.md) · [Security](../SECURITY.md) · [R3 status](RELEASE_R3.md)
