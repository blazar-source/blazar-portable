# Windows installer / Установщик Windows — R3

The tested R3 Windows x64 NSIS package is a private unsigned candidate, not
a public downloadable asset. If you have an authorized exact reviewed copy,
follow the instructions below. Public source users can use the
[source bootstrap](PORTABLE_BOOTSTRAP.md) or [developer build](BUILD_FROM_SOURCE.md).

## Install

1. Verify the installer SHA-256 and signature when supplied. Do not bypass
   Windows protections for an unsigned package.
2. Run the installer as the current user. It installs to the fixed product
   folder in LocalAppData, not system-wide. Open BLAZAR from the Start menu.
3. Choose RU/EN and the required modules, preview and save settings. For local
   stdio copy the generated configuration to a compatible MCP client.

For Chrome Native follow [Chrome enrollment](CHROME_EXTENSION.md). The
extension and its optional screenshot/download permissions are explicit.

## Update / Repair

Close the wizard and active Portable MCP connection, then run the reviewed
installer or the Start-menu Repair shortcut. R3 automatically pauses and
restores the verified default Windows Recovery task, preserving its prior
intent and settings/DPAPI vault. Old Recovery may take several minutes to
release its image; new Recovery notices signed OFF every five seconds
during backoff. Foreign/custom tasks or a busy Core are refused.
Do not terminate unrelated processes, re-enroll keys or delete the signed
maintenance state. After an interrupted update use the same reviewed
installer (or verified compatible newer one) to retry. This is not atomic
rollback.

## Uninstall

Close the wizard and active MCP client. Use the Start-menu Uninstall shortcut
or Windows Installed apps. The exact owned Recovery task and manifest files
are removed; user data, settings and vault are retained. The installer will
not recursively delete a foreign folder.

## Русский

Проверь происхождение и SHA-256 полученного установщика. Запусти его под
своей учётной записью, открой BLAZAR, выбери нужные функции и подключи
локальный MCP. Перед обновлением или Repair закрой мастер и активное
подключение этого экземпляра. У R3 штатное автоподключение сохраняется
и восстанавливается автоматически. При сбое повтори восстановление той
же проверенной версией. Удаление сохраняет пользовательские настройки и ключи.

[Протокол R3](RELEASE_R3.md) · [Установка с ИИ](INSTALL_WITH_AI.md) · [Quick start](QUICK_START.en.md)
