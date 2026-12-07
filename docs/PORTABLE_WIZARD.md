# Portable GUI wizard — local alpha

The **six-step graphical wizard** controls the independent Portable `stdio`
MCP runtime. It does not run the legacy RC4 installer in `setup/`, install OS
packages, or contact any production service.

**Preferred start:** double-click `Start-BLAZAR-Portable.cmd` on Windows or run `bash start-blazar-portable.sh` on Ubuntu, then follow [the simple bootstrap guide](PORTABLE_BOOTSTRAP.md). The launcher prepares an isolated `.venv-portable` only after typed consent.

## Advanced: start on Windows (Python 3.11+)

From an independent checkout of `blazar-mcp-bridge-portable`:

```powershell
py -3.11 -m venv .venv
.venv\Scripts\python -m pip install -r requirements-portable.txt
.venv\Scripts\python -m portable wizard
```

## Advanced: start on Ubuntu LTS (Python 3.11+)

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-portable.txt
.venv/bin/python -m portable wizard
```

The wizard opens a browser tab on an ephemeral `127.0.0.1` port. If it cannot
open a tab, use the URL printed in the terminal. To use another port or prevent
opening the browser, pass `--port 0 --no-browser`. Keep the process running
while using the page; stop it with `Ctrl+C` afterwards.

After the launcher has prepared the separate `.venv-portable`, the **wizard's**
persistent change after its own explicit consent is the Portable
`settings.json` file, under `%LOCALAPPDATA%\Blazar\Portable\` on Windows or
`~/.config/blazar-portable/` (or `$XDG_CONFIG_HOME`) on Linux. No credentials
are stored there. On Windows, selecting Browser additionally provisions an
isolated runtime next to the selected config after consent. A custom **separate** path can be supplied with
`python -m portable --config PATH wizard`.

## Language / Язык

The wizard uses English by default for non-Russian browser locales and Russian for Russian locales. Switch between Русский and English in the header without losing selected modules, workspace paths, the preview ticket, saved settings or the generated MCP configuration. Technical tool identifiers, paths and lower-level diagnostic details remain unchanged.

## ChatGPT web is not a local stdio client

The last wizard step now includes a first **Connect ChatGPT** panel: enter a previously provisioned Secure MCP Tunnel ID, run a real local read-only portable_status SDK check, and prepare secret-free tunnel-client init/doctor/run instructions for the installed Portable executable. The panel does **not** create a tunnel, read an API key, start a background process or verify ChatGPT model calls; actual cloud onboarding is still [R3 release status](RELEASE_R3.md). Do not paste the local stdio JSON into ChatGPT chat. [Russian user guide](CHATGPT_CONNECT.md) · [English user guide](CHATGPT_CONNECT.en.md) · [first increment](CHATGPT_TUNNEL_WIZARD_01.md).

## Понятность каждого шага — обязательный стандарт мастера

На каждой странице: **что сделать → где взять данные → что должно получиться →
если не получилось → что дальше**. В конце установки ChatGPT-подключение
показано как четыре пронумерованных шага. Команды для администратора раскрываются
только по запросу; диагностический PASS локального MCP никогда не выдаётся за
успешное подключение в ChatGPT. [Проверка интерфейса](CHATGPT_TUNNEL_WIZARD_01.md).

## Установка зависимостей и права администратора

Мастер сначала проверяет уже установленный компонент. Если его нет, он
объясняет назначение и даёт одну кнопку «Установить». В разделе ChatGPT
tunnel-client скачивается из официального релиза OpenAI, ZIP сверяется по
SHA-256 и без прав администратора устанавливается в пользовательскую папку.
Для установки всем пользователям Windows применяется **штатный UAC**: после
объяснения и явного согласия система запросит административный токен и
вернёт статус выполненной или отменённой операции. Мастер не ограничивает
системные возможности только потому, что потребуется подтверждение.
**Не повышает весь BLAZAR до администратора** и не запускает произвольный
пользовательский shell с повышенными правами. Права спрашиваются только
на необходимом шаге. Если отказался — предыдущая конфигурация сохранена.

[Подробная инструкция по установке tunnel-client и UAC](CHATGPT_TUNNEL_INSTALL_03.md).

## Quick Start

Use **Быстрый старт** for Core, Diagnostics and ordinary Chrome in a packaged Windows build, or choose your own modules. Suggested working folders are only added when clicked. Saving settings does not silently register an extension. After saving Chrome selection, click **Подготовить Chrome**, load the displayed extension folder once in your existing browser, and use **Проверить подключение Chrome**. No PowerShell is necessary for this normal Chrome path. See [the user guide](QUICK_START.md).

## Six steps

1. **Welcome** — what Portable Core does and does not install.
2. **Connection** — local `stdio` is available; VPS and multi-device are clearly
   shown as planned, not actionable.
3. **Modules** — Core always on; Diagnostics is optional; Browser is optional on Windows;
   all planned modules
   are visible but disabled and publish zero tools.
4. **Permissions** — explains read-only Core and Diagnostics and the optional isolated Browser.
   The wizard never requests file roots, shell access or credentials.
5. **Preview** — validates dependencies, config destination, module catalog,
   real registered MCP tool names, and whether settings will be created,
   replaced or left unchanged; preview writes nothing.
6. **Confirm and connect** — explicitly accept the exact config change, with
   another checkbox if overwriting existing Portable settings. The page
   rechecks the MCP tool registry and provides a launch command plus generic
   local-client JSON template.

Afterwards, a compatible **local** MCP client should launch the same Python
environment in this repo, for example:

```text
command: /absolute/path/to/.venv/bin/python
args: [-m, portable, --config, /absolute/path/to/settings.json, mcp]
cwd: /absolute/path/to/blazar-mcp-bridge-portable
```

On Windows, use `\.venv\Scripts\python.exe` and Windows paths instead.
The wizard's copied shell commands are quoted for PowerShell on Windows or
POSIX shell on Ubuntu, including paths with spaces.
Client configuration keys vary; the generated JSON is a **template**, not an
accepted model-specific integration. Check `tools/list` and call
`portable_status` in the actual client before calling it end-to-end accepted.

## Trust and recovery

- Loopback listener only; no public or LAN binding, even with a custom port.
- Host, Origin and per-process CSRF checks on every POST; no cross-origin
  allowances; strict browser security headers.
- Five-minute one-time preview token, file revision check, explicit install
  confirmation; replacement requires separate consent.
- Atomic write with symlink rejection. Unrecognized existing files are never
  overwritten. There is no automatic action against the owner's agents,
  existing Bridge, VPS, Xray VPN, mail or Telegram sessions.
- To **repair** the Core runtime, use the OS-specific Repair launcher; it
  stages and validates a replacement before switching. To **uninstall** its
  downloaded packages, use the Uninstall launcher after closing the wizard.
  It removes only `.venv-portable` and keeps the user settings by default.
  To revise settings, reopen the wizard. A signed all-inclusive OS package
  with bundled Python and full system uninstall is still pending.

## Acceptance

- Offline tests: `python -m unittest discover -s tests -p 'test_portable_*.py' -v`
- Isolated browser UI (optional Playwright + Chromium installed):
  `python -m tools.smoke_portable_wizard_ui`
- CLI + SDK: `python -m portable selftest` after applying the wizard.

The browser test writes only to its own temporary directory. A real cloud
model or remote OAuth/HTTPS transport has **not** been tested for Portable.

## Optional Browser (Windows source acceptance)

Selecting Browser checks Chrome, then creates a private runtime and one default
public HTTPS workspace after approval. The Windows x64 standalone build contains
pinned Node.js and Playwright; no npm download is needed during local setup.
A source checkout without the bundled payload can use installed Node.js 20+
and npm with the pinned lockfile. The browser is started only by an MCP call.
Disable Browser in the wizard or CLI and reconnect the MCP client to remove its
eight accepted 0.1.0 tools. The 0.2.0 source candidate adds three file-transfer tools and one-time workspace selection. Existing profile data is retained. See [acceptance](ACCEPTANCE_BROWSER_MODULE_2026-11-26.md).

The frozen Windows x64 dependency and wizard smoke is recorded in [offline acceptance](ACCEPTANCE_BROWSER_OFFLINE_2026-11-26.md). This does not constitute native installer acceptance.

## Browser maintenance (bundled Windows x64 runtime)

Close all Portable MCP clients before maintenance. In the wizard, keep Browser selected and choose the repair checkbox to restore its executable components. Preview and confirm the plan. To remove installed worker components, first disable Browser and save, then select removal in the modules step and confirm. The separate default workspace, captures and uploads are not traversed or removed. Only byte-identical stock files are deleted; changed or unknown retired files are quarantined and their path is returned. Re-enabling reinstalls the worker from the verified bundled payload, reusing the existing profile. The original bundled payload in the application distribution remains available for repair.

CLI equivalents (with the same config path):

    BLAZAR-Portable.exe repair-browser --confirm REPAIR-BROWSER
    BLAZAR-Portable.exe disable browser
    BLAZAR-Portable.exe remove-browser --confirm REMOVE-BROWSER
    BLAZAR-Portable.exe enable browser

Maintenance requires the current bundled receipt; migration of legacy npm-only runtimes is not yet automatic. Do not manually delete profile or lease files. The operating system releases the exclusive lease when the owning client exits.

## Shared module manager

The same wizard and CLI dispatch through portable.module_manager. Core is
mandatory; Diagnostics and Browser can be enabled independently. Embedded
modules do not have a separate uninstallable runtime; repair the application
itself. Browser is the first adapter with an independently managed payload.
The shared selection and maintenance control dispatches only registered
available adapters. Planned modules cannot register tools or perform writes.

The hardware inventory is local, read-only and bounded: Windows CIM CPU,
memory, GPU, OS and Hyper-V feature state; selected application registration,
PATH and common local fixed-drive directories. Ubuntu currently has partial
CPU/RAM and PATH discovery. Not detected means not found by this probe, not
proof of absence. Compatibility is not module implementation or certification.
No automatic OS feature activation, software installation, network probe or
credential access is performed by inventory. Hardware details remain local.

Generic CLI: modules, inventory, enable MODULE, disable MODULE,
diagnose MODULE, repair MODULE --confirm REPAIR-MODULE,
remove MODULE --confirm REMOVE-MODULE. Repair/removal are implemented for the
bundled Browser adapter. The legacy browser commands are retained as aliases.
Version upgrade/migration and crash-safe cross-module transactions remain
future work. No installer for planned modules is advertised as complete.

## Ordinary Chrome
Select Chrome / Ordinary browser (recommended) for everyday signed-in websites.
The packaged connector needs the one-time owner connection described in
[CHROME_EXTENSION.md](CHROME_EXTENSION.md). Use Playwright only for isolated
workflows. A new browser profile or site list is not required.

## Проверка готовности OpenAI Secure MCP Tunnel

Шаг «Проверить BLAZAR» дополнительно находит профиль этого Portable
через установленный официальный tunnel-client и проверяет его через doctor
без передачи паролей/ключей. Если профиль уже существует, мастер не
предлагает повторный init. Если нужен runtime-ключ, указывает, что вводить
его нужно в защищённом окружении устройства с tunnel-client.
Положительная локальная проверка не выдаётся за связь с ChatGPT.
[Подробности](CHATGPT_PROFILE_DOCTOR_04.md).

## Runtime-ключ Secure MCP Tunnel

Мастер получил отдельный раздел для ключа, без поля ввода секретов
в браузере. В Windows ключ запрашивается в скрытом системном PasswordBox
и сохраняется DPAPI текущего пользователя с закрытым ACL. В Linux
используется Secret Service. В интерфейсе виден лишь факт наличия
ключа и результаты doctor. Для headless Linux есть скрытый ввод
через локальную CLI. Права администратора для хранения ключа в
пользовательской папке обычно не нужны.
[Инструкция](CHATGPT_TUNNEL_RUNTIME_KEY_05.md).
