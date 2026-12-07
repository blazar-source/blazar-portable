# Self-contained bundle / Автономный пакет — R3

The [R3 standalone Windows x64 ZIP](https://github.com/blazar-source/blazar-portable/releases/download/v0.1.0-alpha.5-r3/BLAZAR-Portable-R3-Windows-x64.zip) is publicly available; verify [SHA-256](https://github.com/blazar-source/blazar-portable/releases/download/v0.1.0-alpha.5-r3/SHA256SUMS.txt). The public source archive is different and requires the
[source bootstrap](PORTABLE_BOOTSTRAP.md) or a [developer build](BUILD_FROM_SOURCE.md).

Use the official R3 binary package:

1. Verify the exact archive SHA-256 and signature when provided.
2. Read BINARY_TERMS.txt, accept its terms before use, and extract the entire archive into a new user-owned folder; keep the EXE,
   Recovery, its package receipt, _internal, LICENSE and NOTICE together.
3. Open BLAZAR-Portable.exe. Choose modules and allowed folders, save settings
   and use the generated local MCP stdio launch command.
4. For a registered Windows installation use the [installer/Repair guide](PORTABLE_INSTALLER.md),
   not a manual overwrite of the installed folder.

Never use unverified downloads or disable operating-system protection. Do
not copy personal configuration into a package. No new public Linux binary
has been published for R3.

Русский: автономный ZIP содержит Python/MCP и рассчитан на запуск после
полной распаковки. Скачай официальный ZIP R3 и сверь контрольную сумму; для исходников есть отдельная инструкция.
[Быстрый старт](QUICK_START.md).
