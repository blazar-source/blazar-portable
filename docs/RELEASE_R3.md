# R3 — release status / Статус выпуска

7 December 2026. Runtime version 0.1.0-alpha.5; R3 is a public **source alpha**, not a production or cloud service release.

## Verified / Проверено

| Scope | Result |
| --- | --- |
| Expanded Windows regression | 420 discovered, 391 passed, 29 platform or opt-in skips, 0 failures/errors |
| Frozen Core / Recovery package | PASS, Windows GUI helper and MCP SDK 1.30.0 |
| Native upgrade with active default Recovery | PASS, exact new components and preserved configuration / synthetic DPAPI vault |
| Offline Repair, active uninstall and reinstall | PASS, settings retained, opted-out autoconnect not silently enabled |
| Existing separate Windows test profile | PASS, configuration and saved key retained, local catalog unchanged |
| Local MCP SDK | PASS |
| New R3 cloud ChatGPT model call | Deferred, not verified |
| Telegram, other MCP clients, new Linux R3 acceptance | Deferred / not verified |

The native R3 lifecycle was tested in a disposable offline Windows Sandbox using actual installers and a synthetic DPAPI credential. Its real-world test-profile upgrade also passed. This does not establish a live cloud connection or every application/module workflow. The full selected Windows regression includes Portable, setup and tunnel tests; not every test or OS is covered.

R3 maintenance applies to the standard current-user Windows install. It verifies the Recovery task, saves signed intent, pauses and restores that task, and refuses uncertain or custom registrations. Close the wizard and any active Portable MCP connection before upgrading. No unrelated process is terminated. Interrupted installation is recoverable on retry, not an atomic multi-file rollback.

## Distribution / Распространение

The public release contains the reviewed source snapshot and documentation. Private tested installer and standalone ZIP exist but are not public assets until the bundled dependency notices and redistribution terms are verified. No signing claim is made. The binary and source release gates are separate.

This repository starts from a clean product snapshot; private development history, live infrastructure evidence, profiles, credentials and operational logs are not published. Prior frozen package acceptance is evidence for its original build, not a new binary generated from this public snapshot.

Use authorized devices and data. For local setup, see [RU](QUICK_START.md) / [EN](QUICK_START.en.md); for building see [developer instructions](BUILD_FROM_SOURCE.md).

## Русский

R3 прошёл расширенную регрессию и реальную проверку обновления, восстановления и удаления стандартной установки Windows. Действующий тестовый профиль был успешно обновлён с сохранением настроек и системного хранилища ключа. Облачный вызов ChatGPT, Telegram и проверка остальных клиентов отложены. Публично доступны исходники и документация; готовые бинарные пакеты пока не опубликованы.
