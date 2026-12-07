"""Owner-only OS-protected OpenAI tunnel runtime key for Portable.

- Windows: DPAPI CurrentUser + protected owner/SYSTEM NTFS DACL, existing
  audited safe_files primitives. Encrypted bytes never passed to browsers.
- Linux: Secret Service through secret-tool (libsecret). No plaintext file,
  env config, unsafe fallback or hardcoded key.
- Key input: OS-native password dialog initiated ONLY by explicit user click;
  no secret fields in the loopback wizard or in CLI command arguments.
- No account/contact/SSH/VPS modification, no auto-enrollment, no key logging.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import base64

from installers.safe_files import absolute_path, no_links, private_new_file, read_regular

MAX_KEY_BYTES = 4096
MAX_PROTECTED_RECORD = 32768
CONFIRM_ENROLL = "open-native-runtime-key-dialog"
CONFIRM_REVOKE = "revoke-local-tunnel-runtime-key"
PREFIX = "BLAZAR Portable Tunnel Key/v1/"


class RuntimeKeyError(ValueError):
    """Fixed public error; callers must never return the literal credential."""


def _identity(config: Path) -> bytes:
    config = absolute_path(config.absolute())
    return (PREFIX + os.path.normcase(str(config))).encode("utf-8")


def _storage_path(config: Path) -> Path:
    return absolute_path(config.absolute()).with_name(
        absolute_path(config.absolute()).name + ".tunnel-runtime.dpapi"
    )


def _linux_attributes(config: Path) -> tuple[str, str, str, str]:
    # Only a one-way fingerprint is supplied to secret-tool attributes.
    scoped = hashlib.sha256(_identity(config)).hexdigest()
    return ("blazar", "portable-tunnel-key-v1", "config-sha256", scoped)


def _require_secret(text: str) -> str:
    if not isinstance(text, str) or not text:
        raise RuntimeKeyError("Ключ не введён или отменён.")
    if not (20 <= len(text) <= MAX_KEY_BYTES and text.isascii()):
        raise RuntimeKeyError("Неверный формат runtime-ключа.")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise RuntimeKeyError("Ключ содержит недопустимые символы.")
    # An opaque OpenAI token, not an administrative or unrelated user ID.
    if not (text.startswith("sk-") and len(text) <= MAX_KEY_BYTES):
        raise RuntimeKeyError("Нужен runtime API key OpenAI Platform.")
    return text


def supported_backend(system: str | None = None, *, which=None) -> str | None:
    system = system or platform.system()
    if system == "Windows":
        if os.name == "nt":
            try:
                import win32crypt
            except ImportError:
                return None
            return "Windows DPAPI"
        return None
    if system == "Linux":
        which = which or shutil.which
        if which("secret-tool") and os.getenv("DBUS_SESSION_BUS_ADDRESS"):
            return "Linux Secret Service"
    return None


def _secret_tool(args: list[str], *, secret: str | None = None, runner=None):
    command = shutil.which("secret-tool")
    if not command:
        raise RuntimeKeyError("Linux Secret Service недоступен. Установи libsecret-tools.")
    target = Path(command).resolve(strict=True)
    metadata = target.stat()
    if (metadata.st_uid != 0 or metadata.st_mode & 0o022 or
        not str(target).startswith(("/usr/bin/", "/bin/"))):
        raise RuntimeKeyError("Не удалось проверить системный secret-tool.")
    command = str(target)
    if not os.getenv("DBUS_SESSION_BUS_ADDRESS"):
        raise RuntimeKeyError("Для Linux Secret Service нужен пользовательский сеанс DBus.")
    run = runner or subprocess.run
    try:
        # Secret is sent through stdin ONLY; never shell, argv or environment.
        return run([command, *args], input=secret, text=True, capture_output=True,
                   timeout=15, check=False)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise RuntimeKeyError("Linux Secret Service не ответил.") from None


def enroll(config: Path, text: str, *, system: str | None = None) -> dict:
    key = _require_secret(text)
    system = system or platform.system()
    if system == "Windows":
        if os.name != "nt":
            raise RuntimeKeyError("Windows DPAPI недоступен.")
        import win32crypt
        destination = _storage_path(config)
        no_links(destination)
        if destination.exists():
            raise RuntimeKeyError("Ключ уже сохранён. Для замены сначала явно отзови старый.")
        if not destination.parent.is_dir():
            raise RuntimeKeyError("Сначала сохрани настройки Portable.")
        try:
            ciphertext = win32crypt.CryptProtectData(
                key.encode("ascii"), "BLAZAR Portable Tunnel Runtime",
                _identity(config), None, None, 1)
            if len(ciphertext) > MAX_PROTECTED_RECORD:
                raise RuntimeKeyError("Размер зашифрованного ключа недопустим.")
            private_new_file(destination, ciphertext)
        except RuntimeKeyError:
            raise
        except Exception:
            raise RuntimeKeyError("Не удалось защитить ключ Windows DPAPI.") from None
        return {"stored": True, "backend": "Windows DPAPI"}
    if system == "Linux":
        if lookup(config, system="Linux") is not None:
            raise RuntimeKeyError("Ключ уже сохранён. Сначала отзови старый.")
        result = _secret_tool(["store", "--label", "BLAZAR Portable Tunnel Runtime",
                               *_linux_attributes(config)], secret=key)
        if result.returncode:
            raise RuntimeKeyError("Secret Service отказал в сохранении ключа.")
        if lookup(config,system="Linux") is None:
            raise RuntimeKeyError("Secret Service не подтвердил сохранение.")
        return {"stored": True, "backend": "Linux Secret Service"}
    raise RuntimeKeyError("Для этой системы нет защищённого хранилища.")


def lookup(config: Path, *, system: str | None = None) -> str | None:
    system = system or platform.system()
    if system == "Windows":
        if os.name != "nt":
            return None
        import win32crypt
        path = _storage_path(config)
        if not path.exists():
            return None
        try:
            no_links(path)
            protected = read_regular(path, limit=MAX_PROTECTED_RECORD, private=True)
            _, raw = win32crypt.CryptUnprotectData(
                protected, _identity(config), None, None, 1)
            text = raw.decode("ascii")
            return _require_secret(text)
        except Exception:
            raise RuntimeKeyError("Закрытый DPAPI-ключ недоступен или повреждён.") from None
    if system == "Linux":
        result = _secret_tool(["lookup", *_linux_attributes(config)])
        if result.returncode:
            return None
        text = (result.stdout or "").strip()
        if not text:
            return None
        try:
            return _require_secret(text)
        except RuntimeKeyError:
            raise RuntimeKeyError("Secret Service вернул некорректный ключ.") from None
    return None


def status(config: Path, *, system: str | None = None) -> dict:
    system = system or platform.system()
    backend = supported_backend(system)
    if not backend:
        return {"enrolled":False, "backend":None, "available":False,
                "next_action":"INSTALL_SECRET_STORE" if system=="Linux" else "UNAVAILABLE"}
    try:
        exists = bool(lookup(config, system=system))
    except RuntimeKeyError:
        return {"enrolled":False,"backend":backend,"available":True,
                "next_action":"REPAIR_VAULT"}
    return {"enrolled":exists,"backend":backend,"available":True,
            "next_action":"CHECK_TUNNEL" if exists else "ENROLL_RUNTIME_KEY"}


def revoke(config: Path, confirmation: object, *, system: str | None = None) -> dict:
    if confirmation != CONFIRM_REVOKE:
        raise RuntimeKeyError("Отзыв ключа требует отдельного подтверждения.")
    system = system or platform.system()
    if system == "Windows":
        if os.name != "nt":
            raise RuntimeKeyError("Windows DPAPI недоступен.")
        path=_storage_path(config)
        if not path.exists():
            return {"revoked":False}
        try:
            no_links(path)
            read_regular(path,limit=MAX_PROTECTED_RECORD,private=True)
            path.unlink()
        except Exception:
            raise RuntimeKeyError("Ключ не удалось отозвать. Права и файл не изменены.") from None
        return {"revoked":True}
    if system == "Linux":
        result=_secret_tool(["clear", *_linux_attributes(config)])
        if result.returncode:
            raise RuntimeKeyError("Linux Secret Service не подтвердил отзыв ключа.")
        return {"revoked":True}
    raise RuntimeKeyError("Для этой системы отзыв ключа не поддерживается.")


def _native_windows_secret_dialog(*, external=False) -> str | None:
    """Mask input in a native WPF PasswordBox; pipe never reaches a terminal.

    Does not accept command/script/URL from browser. No literal key in argv,
    Windows environment, PowerShell transcript, console, logs or on disk.
    """
    if os.name != "nt":
        raise RuntimeKeyError("Нативный запрос ключа доступен только в Windows.")
    script = r'''
Add-Type -AssemblyName PresentationFramework
$w = New-Object System.Windows.Window
$w.Title = "BLAZAR — Runtime API key OpenAI"
$w.Width = 485; $w.Height = 238
$w.WindowStartupLocation = "CenterScreen"
$w.ResizeMode = "NoResize"; $w.Topmost = $true
$p = New-Object System.Windows.Controls.StackPanel
$p.Margin = 18
$hint = New-Object System.Windows.Controls.TextBlock
$hint.Text = "Введи runtime API key для Secure MCP Tunnel. Ключ сохранится только в Windows DPAPI этого пользователя."
$hint.TextWrapping = "Wrap"
$hint.Margin = "0,0,0,13"; $p.Children.Add($hint) | Out-Null
$pw = New-Object System.Windows.Controls.PasswordBox
$pw.MinHeight = 32; $pw.Margin = "0,0,0,12"
$p.Children.Add($pw) | Out-Null
$buttons = New-Object System.Windows.Controls.StackPanel
$buttons.Orientation = "Horizontal"; $buttons.HorizontalAlignment = "Right"
$ok = New-Object System.Windows.Controls.Button
$ok.Content = "Сохранить"; $ok.Width = 105; $ok.Margin = "0,0,10,0"
$cancel = New-Object System.Windows.Controls.Button
$cancel.Content = "Отмена"; $cancel.Width = 95
$ok.Add_Click({if($pw.Password.Length -ge 20){$w.DialogResult=$true;$w.Close()}})
$cancel.Add_Click({$w.DialogResult=$false;$w.Close()})
$buttons.Children.Add($ok) | Out-Null
$buttons.Children.Add($cancel) | Out-Null
$p.Children.Add($buttons) | Out-Null
$w.Content=$p
$ok.IsDefault=$true; $cancel.IsCancel=$true
$approved=$w.ShowDialog()
if($approved -eq $true){[Console]::Out.Write($pw.Password)}
'''
    if external:
        script = script.replace("BLAZAR — Runtime API key OpenAI", "BLAZAR — внешний MCP")
        script = script.replace("Введи runtime API key для Secure MCP Tunnel. Ключ сохранится только в Windows DPAPI этого пользователя.", "Введи ключ или токен внешнего MCP. Он сохранится в Windows DPAPI этого пользователя.")
        script = script.replace("$pw.Password.Length -ge 20", "$pw.Password.Length -gt 0")
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    # GetSystemDirectoryW comes from kernel32, not a mutable PATH/SystemRoot
    # environment variable which could redirect this privileged-input helper.
    import ctypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetSystemDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
    kernel.GetSystemDirectoryW.restype = ctypes.c_uint
    buffer = ctypes.create_unicode_buffer(32768)
    length = kernel.GetSystemDirectoryW(buffer, len(buffer))
    if length <= 0 or length >= len(buffer):
        raise RuntimeKeyError("Не удалось определить системную папку Windows.")
    ps = Path(buffer.value) / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if not ps.is_file() or ps.is_symlink():
        raise RuntimeKeyError("Не найден штатный Windows PowerShell для системного окна.")
    cmd=[str(ps),"-NoProfile","-STA","-NonInteractive",
         "-EncodedCommand",encoded]
    try:
        completed=subprocess.run(cmd,stdin=subprocess.DEVNULL,
            capture_output=True,encoding="utf-8",errors="strict",
            timeout=180,check=False,
            creationflags=0x08000000)  # CREATE_NO_WINDOW, WPF window still visible
    except (OSError,ValueError,subprocess.SubprocessError):
        raise RuntimeKeyError("Не удалось открыть защищённое окно Windows.") from None
    if completed.returncode != 0:
        raise RuntimeKeyError("Системное окно ввода ключа недоступно.")
    return completed.stdout or None


def _native_linux_secret_dialog(*, external=False) -> str | None:
    # Desktop-only; headless Linux hosts are configured through local CLI
    # or secret-service enrollment, never via a plaintext web form.
    if not os.getenv("DISPLAY") and not os.getenv("WAYLAND_DISPLAY"):
        raise RuntimeKeyError("Для ввода ключа нужен графический сеанс Linux.")
    zenity=shutil.which("zenity")
    if not zenity:
        raise RuntimeKeyError("Установи zenity для безопасного окна ввода.")
    binary=Path(zenity).resolve(strict=True)
    info=binary.stat()
    if info.st_uid != 0 or info.st_mode & 0o022 or not str(binary).startswith(("/usr/bin/", "/bin/")):
        raise RuntimeKeyError("Не удалось проверить системный zenity.")
    try:
        result=subprocess.run([str(binary),"--password",
            ("--title=BLAZAR External MCP" if external else "--title=BLAZAR Secure MCP Tunnel")],
            stdin=subprocess.DEVNULL,capture_output=True,encoding="utf-8",
            timeout=180,check=False)
    except (OSError,ValueError,subprocess.SubprocessError):
        raise RuntimeKeyError("Не удалось открыть окно ввода Linux.") from None
    if result.returncode == 1: return None
    if result.returncode != 0:
        raise RuntimeKeyError("Системное окно ввода недоступно.")
    return (result.stdout or "").strip() or None


def enroll_from_native_prompt(config: Path, confirmation: object,
                              *, system: str | None = None,
                              prompt=None) -> dict:
    if confirmation != CONFIRM_ENROLL:
        raise RuntimeKeyError("Сначала подтверди ввод ключа в системном окне.")
    system=system or platform.system()
    before = status(config,system=system)
    if not before["available"]:
        raise RuntimeKeyError("Защищённое хранилище недоступно.")
    if before["enrolled"]:
        return {"stored":True,"unchanged":True,"backend":before["backend"]}
    if before["next_action"]=="REPAIR_VAULT":
        raise RuntimeKeyError("Необходимо восстановить закрытое хранилище.")
    ask=prompt or (_native_windows_secret_dialog if system=="Windows"
                   else _native_linux_secret_dialog)
    raw=ask()
    if raw is None:
        return {"stored":False,"cancelled":True}
    try:
        result=enroll(config,raw,system=system)
    finally:
        del raw
    return {**result,"unchanged":False}
