# Quick start — BLAZAR Portable R4

[Русский](QUICK_START.md) · [AI-assisted setup](INSTALL_WITH_AI.en.md)

**Windows 10/11 x64. No separate Python or Git.**

## 1. Download and install

Download the [EXE installer](https://github.com/blazar-source/blazar-portable/releases/download/v0.1.0-alpha.6-r4/BLAZAR-Portable-Setup-R4-Windows-x64.exe) (recommended), or the [standalone ZIP](https://github.com/blazar-source/blazar-portable/releases/download/v0.1.0-alpha.6-r4/BLAZAR-Portable-R4-Windows-x64.zip). Compare SHA-256 with [SHA256SUMS.txt](https://github.com/blazar-source/blazar-portable/releases/download/v0.1.0-alpha.6-r4/SHA256SUMS.txt) from the [release](https://github.com/blazar-source/blazar-portable/releases/tag/v0.1.0-alpha.6-r4). Read the binary terms and notices. This is an unsigned alpha; never disable OS protections.

Run Setup under your ordinary account, accept the terms, then open BLAZAR from Start. For ZIP extract the entire directory and open BLAZAR-Portable.exe; keep _internal and all other files together.

## 2. Configure

Choose RU/EN and Quick Start or the modules you need. Core and Diagnostics are sufficient for the first local connection. Add only authorized workspaces, preview and save. Existing setup resumes without another Apply when possible.

## 3. Connect Chrome if selected

Click Prepare Chrome in the wizard. In ordinary Chrome open chrome://extensions/, enable Developer mode, choose Load unpacked and select the extension folder shown by BLAZAR. Open BLAZAR Browser, Connect / Enable and approve needed permissions. Enable downloads and tab screenshots separately only when needed. Check chrome_status; expected extension version is 0.3.8. Do not replace another instance's registration. See [Chrome](CHROME_EXTENSION.md).

## 4. Connect your AI

Copy the generated stdio command and arguments into your compatible local client's MCP settings. Ask it to call portable_status and verify the actual result. For cloud ChatGPT use the [secure tunnel guide](CHATGPT_CONNECT.en.md); a real R3 cloud model call is deferred. Local readiness is not cloud acceptance.

## 5. Update or remove

Close only this instance's wizard and active MCP connection. Use the reviewed installer or Start-menu Repair. R3 automatically pauses and restores its verified default Recovery task. Settings and vault remain. If interrupted, retry the same reviewed installer; do not delete maintenance files. Uninstall preserves settings and vault. [Details](PORTABLE_INSTALLER.md).

[External MCP](EXTERNAL_MCP_MANAGER.en.md) · [Security](../SECURITY.md) · [R3 status](RELEASE_R3.md) · [Source setup](PORTABLE_BOOTSTRAP.md)

## Optional Computer Use

After saving base settings, open External MCP and prepare Computer Use. Follow [the RU/EN guide](COMPUTER_USE_R4.md). First setup needs internet, not a separately installed Python.
