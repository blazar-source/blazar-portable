# R3 — release status / Статус выпуска

7 December 2026. Runtime version 0.1.0-alpha.5; R3 is an unsigned public Windows x64 alpha, not a production or cloud service release.

## Verified / Проверено

| Scope | Result |
| --- | --- |
| Expanded accepted R3 Windows regression | 420 discovered, 391 passed, 29 platform or opt-in skips, 0 failures/errors |
| Earlier R3 native installer lifecycle | PASS, upgrade with active Recovery, Repair, uninstall and reinstall |
| Existing separate Windows test profile | PASS, configuration and saved key retained, local catalog unchanged |
| Public package provenance | Separate rebuilt Core/Recovery, original CPython DLLs checked against official archive, excluded unnecessary Windows UCRT/APISet and MFC |
| Public package licenses | Original notices, component inventory, Certifi source and binary terms included |
| Public rebuild smoke | Frozen Core resources and Recovery opt-out smoke PASS |
| New R3 cloud ChatGPT model call | Deferred, not verified |
| Telegram, other MCP clients, new Linux R3 acceptance | Deferred / not verified |

The accepted private R3 and the rebuilt public R3 use the same runtime source. Public packaging changes filter unnecessary Windows system DLLs, exclude the unused MFC GUI binding, attach license notices, and add license acceptance in Setup. The public package is a separate build, not a renamed private binary.

R3 maintenance applies to the standard current-user Windows install. It verifies the Recovery task, saves signed intent, pauses and restores that task, and refuses uncertain or custom registrations. Close the wizard and any active Portable MCP connection before upgrading. No unrelated process is terminated. Interrupted installation is recoverable on retry, not an atomic multi-file rollback.

## Distribution / Распространение

Download the EXE or standalone ZIP from the [R3 release](https://github.com/blazar-source/blazar-portable/releases/tag/v0.1.0-alpha.5-r3) and compare SHA256SUMS.txt. The source archive is a different asset. See [binary terms](../BINARY_TERMS.txt) and [third-party notices](THIRD_PARTY_NOTICES.md). No signing claim is made. Local acceptance is not cloud, all-client, independent or full security acceptance. Current tested runtime is CPython 3.11.9 / OpenSSL 3.0.13; a security-refresh build is a separate task.

This repository starts from a clean product snapshot; private development history, live infrastructure evidence, profiles, credentials and operational logs are not published.

[Quick start RU](QUICK_START.md) / [EN](QUICK_START.en.md).

## Русский

R3 прошёл расширенную регрессию и проверку жизненного цикла установки. Публичная сборка содержит оригинальные лицензии зависимостей и условия установки. Код приложения сохранён, изменена упаковка. Облачный вызов ChatGPT, Telegram и проверка остальных клиентов отложены. Сборка неподписанная.
