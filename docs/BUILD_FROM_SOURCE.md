# Build from source / Сборка из исходников

The public R3 source is available under PolyForm Noncommercial 1.0.0. A source
archive is not a prebuilt installer. For ordinary local Core/Diagnostics use,
follow [source bootstrap](PORTABLE_BOOTSTRAP.md).

## Windows x64 developer build

Use a separate clean checkout, Python 3.11 x64, a reviewed NSIS 3.13 toolchain
and user-level permissions. Review all scripts before executing them. Do not
build into an existing installation or copy user profiles into the checkout.

```powershell
py -3.11 -m venv .venv-build
.\.venv-build\Scripts\python.exe -m pip install -r requirements-portable.txt pyinstaller==6.16.0 pywin32==312
.\.venv-build\Scripts\python.exe -B -m unittest discover -s tests -p "test_portable_*.py" -v
.\.venv-build\Scripts\python.exe -B tools/build_portable_binary.py
.\dist\BLAZAR-Portable\BLAZAR-Portable.exe --package-check
.\.venv-build\Scripts\python.exe -B tools/build_portable_installer.py
```

The build script verifies its pinned browser payload before packaging. The
result is a local unsigned development build, not a signed release. Never
disable operating-system protection to run it. The build toolchain and third
party dependencies have their own licensing obligations. Do not redistribute
your resulting executable without verifying those conditions and notices.

For Linux, use the bootstrap guide; no new native Linux R3 binary is published.
For cloud clients follow the supported provider procedure and report real
model-tool acceptance separately.

## Русский

Обычному пользователю для локального подключения достаточно
Start-BLAZAR-Portable.cmd после установки Python 3.11+. Команды выше нужны
только разработчику, который хочет самостоятельно собрать EXE. Сборка должна
проводиться в новой папке и с проверенными зависимостями; не копируй настройки
и ключи в исходники. Подпись и разрешения на дальнейшее распространение
сторонних компонентов проверяются отдельно.
