# Self-contained bundle / Автономный пакет — R3

The R3 standalone Windows x64 package was built and verified locally, but is
not a public asset. The public source archive is different and requires the
[source bootstrap](PORTABLE_BOOTSTRAP.md) or a [developer build](BUILD_FROM_SOURCE.md).

If you already have a separately reviewed authorized R3 binary package:

1. Verify the exact archive SHA-256 and signature when provided.
2. Extract the entire archive into a new user-owned folder; keep the EXE,
   Recovery, its package receipt, _internal, LICENSE and NOTICE together.
3. Open BLAZAR-Portable.exe. Choose modules and allowed folders, save settings
   and use the generated local MCP stdio launch command.
4. For a registered Windows installation use the [installer/Repair guide](PORTABLE_INSTALLER.md),
   not a manual overwrite of the installed folder.

Never use unverified downloads or disable operating-system protection. Do
not copy personal configuration into a package. No new public Linux binary
has been published for R3.

Русский: автономный ZIP содержит Python/MCP и рассчитан на запуск после
полной распаковки. Сейчас публично доступны только исходники; если
проверенного бинарного пакета у тебя нет, используй исходный запуск.
[Быстрый старт](QUICK_START.md).
