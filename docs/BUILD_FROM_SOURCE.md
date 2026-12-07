# Build from source / Сборка из исходников

The public R3 source is available under PolyForm Noncommercial 1.0.0. The public Windows EXE and standalone ZIP are recommended for ordinary users. Source bootstrap is an alternative.

## Windows x64 developer build

Use a separate clean checkout, Python 3.11.9 x64, a reviewed NSIS 3.13 toolchain
and user-level permissions. Review all scripts before executing them. Do not
build into an existing installation or copy user profiles into the checkout.

```powershell
py -3.11 -m venv .venv-build
.\.venv-build\Scripts\python.exe -m pip install -r requirements-public-windows-build.lock.txt
.\.venv-build\Scripts\python.exe -B -m unittest discover -s tests -p "test_portable_*.py" -v
.\.venv-build\Scripts\python.exe -B tools/build_portable_binary.py --public-windows
.\dist\BLAZAR-Portable\BLAZAR-Portable.exe --package-check
# Use the exact reviewed CPython 3.11.9 and locked dependencies for this recipe.
.\.venv-build\Scripts\python.exe -B tools/fetch_public_windows_license_inputs.py
.\.venv-build\Scripts\python.exe -B tools/fetch_public_rust_notices.py
Copy-Item BINARY_TERMS.txt dist\BLAZAR-Portable\BINARY_TERMS.txt
.\.venv-build\Scripts\python.exe -B tools/collect_public_windows_notices.py --nsis-copying "<path to verified NSIS 3.13 COPYING>"
.\.venv-build\Scripts\python.exe -B tools/build_portable_installer.py --public-windows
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

Обычному пользователю достаточно готового EXE или автономного ZIP; отдельный Python нужен только для исходников. Команды выше нужны
только разработчику, который хочет самостоятельно собрать EXE. Сборка должна
проводиться в новой папке и с проверенными зависимостями; не копируй настройки
и ключи в исходники. Подпись и разрешения на дальнейшее распространение
сторонних компонентов проверяются отдельно.
