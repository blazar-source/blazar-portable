"""Verify a release and create a NEW user-space instance, never update in place."""
from __future__ import annotations

import argparse
import ctypes
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import urllib.parse

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from installers.safe_files import (InstallError, absolute_path, cli_error, exclusive_lock,
    is_inside, json_bytes, no_links, private_new_file, private_permissions, private_staging, read_regular)

SOURCE_ROOT = Path(__file__).resolve().parent.parent
ROOT_FILES = {"README.md", "CHANGELOG.md", "SECURITY.md", "LICENSE", "LICENSE.md", "LICENSE-DECISION.md", "VERSION", "pyproject.toml", ".gitignore"}
COMMON_DIRS = {"setup", "codex_tasks", "clients", "docs", "installers", "templates"}
COMMON_REQUIRED = {
    "VERSION",
    "setup/__init__.py", "setup/__main__.py", "setup/server.py", "setup/install_controller.py", "setup/linux_install_adapter.py", "setup/index.html", "setup/style.css", "setup/app.js",
    "installers/__init__.py", "installers/install.py", "installers/safe_files.py", "installers/launch.py",
    "installers/pairing.py", "installers/manage_access.py", "installers/install-server.sh", "installers/install-agent.ps1", "installers/install-linux-agent.py", "installers/README.md",
    "codex_tasks/__init__.py", "codex_tasks/__main__.py", "codex_tasks/core.py", "codex_tasks/_child.py",
    "clients/catalog.json", "clients/check_connection.py",
}
AGENT_CHANNEL_COPIES = ("bridge/server/agent_channel.py", "agents/windows/agent_channel.py")
SERVER_REQUIRED = {"bridge/server/server.py", "bridge/server/gateway.py", "bridge/server/blazar_runtime.py", "bridge/server/artifact_store.py", "bridge/server/artifact_peer.py", AGENT_CHANNEL_COPIES[0]}
LINUX_AGENT_REQUIRED = {"agents/linux/" + name for name in (
    "__init__.py", "agent.py", "storage.py", "paths.py", "jobs.py", "job_worker.py", "sessions.py", "_pty_child.py", "git_ops.py", "README.md")}
LINUX_AGENT_REQUIRED.add("agents/windows/workspace_paths.py")
LINUX_AGENT_REQUIRED.update({"agents/linux/admin_relay.py", "agents/linux/admin_broker.py"})
SERVER_REQUIRED |= {"agents/linux/admin_broker.py", "bridge/server/admin_signer.py",
                    "installers/install-am02-admin.py", "installers/am02_admin_bridge_patch.py", "docs/AM02_ADMIN.md"}
SERVER_REQUIRED |= LINUX_AGENT_REQUIRED
AGENT_REQUIRED = {f"agents/windows/{name}.py" for name in (
    "agent", "agent_settings", "agent_channel", "artifact_peer", "browser_proxy", "dev_file_api", "gui_executor", "gui_focus_helper", "gui_input",
    "gui_remote", "image_transport", "safe_git_worktree", "chrome_support", "workspace_paths", "windows_job_keeper")}
AGENT_REQUIRED.add("agents/windows/browser_job.py")
AGENT_REQUIRED |= {"agents/windows/playwright-worker/" + name for name in (
    "package.json", "package-lock.json", "server.cjs", "worker_auth.cjs", "worker_network.cjs", "profile_policy.cjs", "upload_grants.cjs")}
# Self-healing is a required part of each new release, including source
# installation. An archive missing the watchdog/runtime is not accepted.
AGENT_TOOL_FILES = {"tools/blazar-tunnel.ps1"}
AGENT_REQUIRED |= AGENT_TOOL_FILES | {
    "agents/windows/tunnel_runtime.py", "agents/windows/tunnel_process.py",
    "agents/windows/tunnel_policy.py", "installers/install-tunnel.ps1",
    "installers/tunnel-task-watchdog.ps1", "templates/tunnel-profile.example.json",
    "docs/TUNNEL_RECOVERY.md", "docs/TUNNEL_TASKS.md",
}
SERVER_REQUIRED |= {
    "installers/tunnel_server.py", "installers/install-tunnel-server.py",
    "templates/tunnel-server.example.json", "docs/TUNNEL_SERVER.md",
}
DENIED_PARTS = {".git", "__pycache__", "secrets", "node_modules", ".venv", "venv", "data", "logs", "jobs", "browser-workspaces", "chrome-data", "browser-upload-grants"}
DENIED_NAMES = {".env", "token.txt", "agent.token", "am02.token", "config.json", "setup-config.json", "agent_config.json", "codex_policy.json", "gui_apps.json", "installation.json"}


def verify_manifest(source):
    source = absolute_path(source)
    raw = read_regular(source / "SHA256SUMS", 2_000_000)
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        raise InstallError("BAD_MANIFEST", "SHA256SUMS должен быть UTF-8.") from None
    entries, seen = [], set()
    for line in text.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"([0-9a-fA-F]{64})  ([^\r\n]+)", line)
        if not match:
            raise InstallError("BAD_MANIFEST", "Неверная строка SHA256SUMS.")
        digest, relative = match.group(1).lower(), match.group(2)
        path = PurePosixPath(relative)
        if path.is_absolute() or ".." in path.parts or str(path) != relative or "\\" in relative or ":" in relative or any(ord(c) < 32 for c in relative):
            raise InstallError("BAD_MANIFEST_PATH", "В манифесте небезопасный относительный путь.")
        if relative.casefold() in seen or relative == "SHA256SUMS":
            raise InstallError("DUPLICATE_MANIFEST_PATH", "Повтор пути или самоссылка в манифесте.")
        seen.add(relative.casefold())
        if any(part.casefold() in DENIED_PARTS for part in path.parts) or path.name.casefold() in DENIED_NAMES or path.suffix.lower() in {".pyc", ".pyo", ".pem", ".key", ".log"}:
            raise InstallError("PRIVATE_PAYLOAD", "В дистрибутив попали runtime-файлы, кэш или секреты. Установка остановлена.")
        absolute = source.joinpath(*path.parts)
        no_links(absolute)
        try:
            body = read_regular(absolute, 32_000_000)
        except OSError:
            raise InstallError("MANIFEST_FILE_MISSING", "Файл из манифеста отсутствует.", file=relative) from None
        if hashlib.sha256(body).hexdigest() != digest:
            raise InstallError("MANIFEST_MISMATCH", "Контрольная сумма не совпадает; пакет не применяется.", file=relative)
        entries.append((relative, digest))
    if not entries:
        raise InstallError("EMPTY_MANIFEST", "Пустой манифест не является релизом.")
    # A full bundle must ship one byte-identical protocol implementation. An
    # installed component intentionally contains only its own copy; its required
    # closure is checked by selected_files, not by demanding the other component.
    channel_hashes = [digest for relative, digest in entries if relative in AGENT_CHANNEL_COPIES]
    if len(channel_hashes) == 2 and channel_hashes[0] != channel_hashes[1]:
        raise InstallError("AGENT_CHANNEL_MISMATCH", "Модули защищённого канала Bridge и Agent различаются. Используй согласованный полный релиз; смешанный пакет не применяется.")
    return entries, hashlib.sha256(raw).hexdigest()


def checked_target(value, source):
    target = absolute_path(value)
    if target == Path(target.anchor) or target == Path.home() or target.name in {"", ".", ".."}:
        raise InstallError("INVALID_TARGET", "Выбери новый отдельный каталог, не корень диска и не профиль пользователя.")
    if os.path.lexists(target):
        raise InstallError("TARGET_EXISTS", "Целевой каталог уже существует. Это установщик нового экземпляра, не обновление поверх старого.")
    if is_inside(target, source):
        raise InstallError("TARGET_INSIDE_SOURCE", "Установка должна быть вне распакованного дистрибутива.")
    if not target.parent.is_dir():
        raise InstallError("PARENT_MISSING", "Родительская папка установки не существует. Создай её явно.")
    if not os.access(target.parent, os.W_OK):
        raise InstallError("TARGET_NOT_WRITABLE", "Нет прав записи в выбранную папку. Выбери свою папку; повышение прав автоматически не выполняется.")
    return target


def read_config(path):
    from setup.server import SetupError, validate_config
    try:
        value = validate_config(json.loads(read_regular(absolute_path(path))))
    except (ValueError, OSError, SetupError):
        raise InstallError("CONFIG_INVALID", "Настройки не прошли проверку. Открой HTML-мастер и экспортируй setup-config.json.") from None
    if value["deployment"]["public_url"]:
        from urllib.parse import urlsplit
        if urlsplit(value["deployment"]["public_url"]).path != "/mcp":
            raise InstallError("MCP_PATH_INVALID", "Для новой установки адрес должен оканчиваться на /mcp.")
    return value


def selected_files(entries, component):
    selected = []
    for relative, digest in entries:
        parts = PurePosixPath(relative).parts
        if parts[0] in COMMON_DIRS or (component == "server" and (parts[0] == "bridge" or relative in LINUX_AGENT_REQUIRED)) or (component == "agent" and (parts[:2] == ("agents", "windows") or relative in AGENT_TOOL_FILES)) or (len(parts) == 1 and (parts[0] in ROOT_FILES or re.fullmatch(r"requirements-[a-z-]+\.txt", parts[0]))):
            selected.append((relative, digest))
    required = COMMON_REQUIRED | {f"requirements-{'server' if component == 'server' else 'windows'}.txt"}
    required |= SERVER_REQUIRED if component == "server" else AGENT_REQUIRED
    missing = required - {name for name, _ in selected}
    if missing:
        raise InstallError("PAYLOAD_INCOMPLETE", "В проверяемом по контрольным суммам наборе нет обязательных файлов.", missing=sorted(missing))
    return selected


def manifest_bytes(entries):
    return "".join(f"{digest}  {name}\n" for name, digest in entries).encode("utf-8")


def runtime_config_files(component, value):
    """Nonsecret runtime settings materialized from the approved setup snapshot.

    Pairing tokens and the client registry intentionally have a separate lifecycle.
    This mapping is shared by installation and later read-only inspection.
    """
    if component == "server":
        return {
            "bridge/config/bridge.json": {"bridge": "blazar-mcp-bridge", "profile": "portable", "transport": "streamable-http", "public_url": value["deployment"]["public_url"]},
            "bridge/config/hosts.json": {"hosts": [{"id": "vps", "name": "Bridge Server", "check": "self"}, {"id": "windows", "name": "Windows Agent", "check": "agent"}]},
        }
    if component != "agent":
        raise InstallError("COMPONENT_INVALID", "Неизвестный компонент установки.")
    chrome = value["automation"]["chrome"]
    return {
        "agents/windows/agent_config.json": {"allowed_roots": value["agent"]["allowed_roots"], "scope": value["agent"]["scope"], "port": int(urllib.parse.urlsplit(value["agent"]["url"]).port)},
        "agents/windows/codex_policy.json": {"allowed_projects": value["agent"]["allowed_roots"], "denied_projects": [], "max_messages": 200, "max_bytes_per_response": 200000, "max_tail_messages": 40},
        "agents/windows/gui_apps.json": {"version": 1, "chrome": {"enabled": chrome["enabled"], "executable_paths": [chrome["executable_path"]] if chrome["enabled"] else []}},
    }


def supports_component(component):
    return (component == "server" and sys.platform.startswith("linux")) or (component == "agent" and os.name == "nt")


def verify_google_chrome(executable):
    """Permit one installed, locally signed Google Chrome, never a wildcard browser.

    The path is passed as Unicode environment data to a fixed PowerShell program,
    not spliced into a script. No browser is launched here.
    """
    if os.name != "nt":
        raise InstallError("CHROME_WINDOWS_ONLY", "Подпись Google Chrome проверяется только на Windows Agent.")
    path = absolute_path(executable)
    if (not re.match(r"^[A-Za-z]:\\", str(path)) or
            any(char in str(path)[2:] for char in ':"<>|?*')):
        raise InstallError("CHROME_PATH_INVALID", "Chrome должен находиться по точному локальному пути диска Windows.")
    no_links(path)
    if path.name.casefold() != "chrome.exe" or not path.is_file():
        raise InstallError("CHROME_NOT_FOUND", "Укажи существующий локальный chrome.exe без ссылок/junction.")
    check_google_authenticode(path)
    return str(path)


def check_google_authenticode(path):
    """Use the native Security module, not inherited PowerShell Core modules."""
    script = r"""
$ErrorActionPreference = 'Stop'
try {
    $file = $env:BLAZAR_SIGNATURE_EXE
    $module = Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1'
    Import-Module -Name $module -ErrorAction Stop
    $sig = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $file
    if ($sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate) { exit 21 }
    if ($sig.SignerCertificate.Subject -notmatch '(^|,\s*)O=Google LLC(,|$)') { exit 22 }
    exit 0
} catch { exit 23 }
"""
    # In CI the parent is often PowerShell 7. Its module path can select
    # incompatible assemblies in Windows PowerShell 5.1. Only the child
    # environment is cleaned; the machine/user configuration is unchanged.
    env = {key: value for key, value in os.environ.items()
           if key.casefold() != "psmodulepath"}
    env["BLAZAR_SIGNATURE_EXE"] = str(path)
    powershell = "powershell.exe"
    options = {}
    if os.name == "nt":
        powershell = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) /
                         "System32/WindowsPowerShell/v1.0/powershell.exe")
        options["cwd"] = str(Path(powershell).parent)
    try:
        result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", script],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
                                env=env, check=False, **options,
                                creationflags=0x08000000 if os.name == "nt" else 0)
    except (OSError, subprocess.TimeoutExpired):
        raise InstallError("CHROME_SIGNATURE_UNVERIFIED", "Не удалось проверить Authenticode. Chrome останется выключен.") from None
    if result.returncode != 0:
        reason = {21: "signature_not_valid", 22: "publisher_mismatch",
                  23: "native_security_module_error"}.get(result.returncode, "native_process_error")
        raise InstallError("CHROME_SIGNATURE_UNVERIFIED",
                           f"Нужна действительная Authenticode-подпись Google LLC; Chrome не разрешён ({reason}).")


def verify_agent_scope(value, target):
    roots = value["agent"]["allowed_roots"]
    if not roots:
        raise InstallError("ROOTS_REQUIRED", "Для Agent явно выбери рабочие папки или конкретные физические диски.")
    if value["agent"]["scope"] == "drives":
        # Windows-native physical metadata is checked without importing Agent.
        # Broad scope explicitly permits runtime's containing drive, but never
        # permits installing the runtime at a drive root (checked_target).
        from agents.windows.agent_settings import verify_drive_root
        try:
            if [verify_drive_root(root) for root in roots] != roots:
                raise ValueError("Drive roots changed during validation")
        except (ValueError, OSError):
            raise InstallError("DRIVE_SCOPE_UNVERIFIED", "Не подтверждены выбранные физические Basic fixed NTFS-диски. Проверь их наличие и доступ к Windows Storage/CIM лично; виртуальные/сетевые/съёмные диски не разрешаются. Права и ACL не изменялись.") from None
    else:
        for root in roots:
            path = absolute_path(root)
            if not path.is_dir():
                raise InstallError("WORKSPACE_MISSING", "Выбранная рабочая папка не существует на этом компьютере.")
            if is_inside(target, path) or is_inside(path, target):
                raise InstallError("RUNTIME_IN_WORKSPACE", "Рабочие папки не должны включать код и секреты Agent.")


def preflight(component, config_file, target, *, source=SOURCE_ROOT):
    if sys.version_info < (3, 11):
        raise InstallError("PYTHON_TOO_OLD", "Нужен Python 3.11 или новее.")
    if component not in {"server", "agent"}:
        raise InstallError("INVALID_COMPONENT", "Неизвестный компонент.")
    if not supports_component(component):
        raise InstallError("WRONG_OS", "Server устанавливается на Linux, Agent — на Windows. В этой ОС установка выбранного компонента не выполняется.")
    source = absolute_path(source)
    entries, manifest_sha = verify_manifest(source)
    selected = selected_files(entries, component)
    for relative, _ in selected:
        if relative.endswith(".py"):
            try:
                compile(read_regular(source / relative, 32_000_000), relative, "exec")
            except (SyntaxError, UnicodeError):
                raise InstallError("SOURCE_SYNTAX_ERROR", "Python-исходник не компилируется; применение остановлено.", file=relative) from None
    target = checked_target(target, source)
    value = read_config(config_file)
    if component == "agent":
        verify_agent_scope(value, target)
        if value["automation"]["chrome"]["enabled"]:
            verify_google_chrome(value["automation"]["chrome"]["executable_path"])
    requirements = source / f"requirements-{'server' if component == 'server' else 'windows'}.txt"
    for line in requirements.read_text("utf-8").splitlines():
        clean = line.strip()
        if clean and not clean.startswith("#") and (clean.startswith("-") or "://" in clean or "@" in clean):
            raise InstallError("UNEXPECTED_DEPENDENCY_SOURCE", "Зависимости должны быть обычными пакетами, без сторонних URL или параметров pip.")
    return {"ok": True, "phase": "preflight", "component": component, "target": str(target),
            "source": str(source), "config_file": str(absolute_path(config_file)),
            "manifest_sha256": manifest_sha, "verified_files": len(entries),
            "selected_files": selected, "config": value,
            "agent_scope": value["agent"]["scope"], "selected_roots": value["agent"]["allowed_roots"],
            "changes": ["Создать новый пользовательский каталог", "Скопировать проверенные исходники", "Создать отдельное Python-окружение и установить зависимости при apply", "Записать закрытые настройки; службы и firewall не меняются"],
            "selected_role": value["access"]["role"], "chrome_requested": value["automation"]["chrome"]["enabled"],
            "codex_write_requested": value["automation"]["codex"]["write_enabled"],
            "linux_agent_requested": value["features"]["am02"], "linux_agent_enabled": False,
            "linux_agent_next": "Linux Agent устанавливается отдельно; pairing и явный launch --enable-linux-agent выполняются после проверки владельцем.",
            "service_changes": False, "production_modified": False, "dependencies_installed": False}


def atomic_publish(stage, target):
    """Rename without replacing even an empty target created by another process."""
    no_links(target)
    if os.name == "nt":
        os.rename(stage, target)  # Windows refuses an existing destination.
        return
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    if rename is None:
        raise InstallError("ATOMIC_PUBLISH_UNSUPPORTED", "В системе нет безопасного atomic no-replace rename; установку не публикуем.")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(stage), -100, os.fsencode(target), 1) != 0:
        raise OSError(ctypes.get_errno(), "atomic no-replace publish failed")


def _write(path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    private_new_file(path, json_bytes(value))


def runtime_launcher_files(component):
    """Generated entry points shared by installation and read-only inspection."""
    if component not in {"server", "agent"}:
        raise InstallError("COMPONENT_INVALID", "Неизвестный компонент установки.")
    sh = '#!/bin/sh\nset -eu\nDIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\nexec python3 "$DIR/installers/launch.py" --root "$DIR" "$@"\n'
    ps = "$ErrorActionPreference = 'Stop'\n$Launcher = Join-Path $PSScriptRoot 'installers\\launch.py'\n& python $Launcher --root $PSScriptRoot @args\nexit $LASTEXITCODE\n"
    return {"launch.sh": sh.encode("utf-8"), "launch.ps1": ps.encode("utf-8")}


def _launchers(stage, component):
    for name, content in runtime_launcher_files(component).items():
        private_new_file(stage / name, content)
    if os.name != "nt":
        os.chmod(stage / "launch.sh", 0o700)


def apply_install(plan, *, skip_dependencies=False):
    source, target = Path(plan["source"]), Path(plan["target"])
    # Fresh read-only verification just before applying, not a stale saved plan.
    entries, digest = verify_manifest(source)
    if digest != plan["manifest_sha256"]:
        raise InstallError("RELEASE_CHANGED", "Релиз изменился после preflight. Запусти проверку снова.")
    checked_target(target, source)
    component, value = plan["component"], plan["config"]
    if read_config(Path(plan["config_file"])) != value:
        raise InstallError("CONFIG_CHANGED", "Настройки изменились после preflight. Проверь и запусти ещё раз.")
    selected = selected_files(entries, component)
    with exclusive_lock(target.parent / f".{target.name}.install.lock"):
        checked_target(target, source)
        if component == "agent":
            verify_agent_scope(value, target)
        # Reverify immediately before preparing the runtime allowlist. A failed
        # signature leaves neither an installation nor a partial staging tree.
        if component == "agent" and value["automation"]["chrome"]["enabled"]:
            verify_google_chrome(value["automation"]["chrome"]["executable_path"])
        stage = private_staging(target.parent, prefix=f".{target.name}.staging-")
        phase = "payload_copy"
        try:
            for relative, expected in selected:
                src, dest = source / relative, stage / relative
                body = read_regular(src, 32_000_000)
                if hashlib.sha256(body).hexdigest() != expected:
                    raise InstallError("RELEASE_CHANGED", "Исходник изменился во время копирования; установка остановлена.")
                dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                private_new_file(dest, body)
            phase = "runtime_configuration"
            _write(stage / "setup-config.json", value)
            for relative, settings in runtime_config_files(component, value).items():
                _write(stage / relative, settings)
            if component == "server":
                _write(stage / "bridge/secrets/clients.json", {"version": 1, "clients": []})
                private_permissions(stage / "bridge/secrets", directory=True)
                (stage / "bridge/data").mkdir(mode=0o700, exist_ok=True)
            dependency_state = "dependency_unverified"
            if not skip_dependencies:
                phase = "venv_creation"
                subprocess.run([sys.executable, "-m", "venv", str(stage / ".venv")], check=True, timeout=180, stdin=subprocess.DEVNULL, capture_output=True, creationflags=0x08000000 if os.name == "nt" else 0)
                python = stage / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
                req = stage / f"requirements-{'server' if component == 'server' else 'windows'}.txt"
                phase = "dependency_installation"
                pip_command = [str(python), "-m", "pip", "--disable-pip-version-check", "--no-input", "--no-cache-dir",
                               "--timeout", "15", "--retries", "1", "install"]
                if component == "agent":
                    # The unattended Windows installer requires matching
                    # wheels; it must not start a hidden compiler/toolchain.
                    pip_command.append("--only-binary=:all:")
                subprocess.run([*pip_command, "-r", str(req)], check=True, timeout=600, stdin=subprocess.DEVNULL, capture_output=True, creationflags=0x08000000 if os.name == "nt" else 0)
                dependency_state = "dependencies_installed_not_live_verified"
            phase = "installation_metadata"
            _launchers(stage, component)
            metadata = {"schema_version": 1, "bundle_version": read_regular(stage / "VERSION", 128).decode("utf-8").strip(), "component": component,
                        "installed_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        "source_manifest_sha256": digest, "dependency_state": dependency_state,
                        "service_installed": False, "live_verified": False}
            _write(stage / "installation.json", metadata)
            private_new_file(stage / "SHA256SUMS", manifest_bytes(selected))
            checked_target(target, source)
            phase = "publication"
            atomic_publish(stage, target)
            role, codex = value["access"]["role"], value["automation"]["codex"]
            role_message = (f"Выбран доступ {role}: на установленном Linux Server выпусти отдельный токен вручную через "
                            f"installers/manage_access.py issue --role {role}; по умолчанию CLI выдаёт viewer")
            if not codex["write_enabled"]:
                codex_message = "Codex выбран в режиме чтения: используй prepare без --write; изменений и применения не будет"
            elif codex["windows_sandbox"] == "elevated":
                codex_message = "Codex elevated выбран в конфигурации, но автоматический запуск запрещён: требуется отдельная настройка владельцем; команда не генерируется"
            else:
                codex_message = "Codex с записью: отдельный reviewable worktree через prepare --write и run --windows-sandbox unelevated; применяй результат только после review/apply"
            return {"ok": True, "phase": "created", "component": component, "target": str(target),
                    "dependency_state": dependency_state, "live_verified": False, "services_changed": False,
                    "next": ["Прочитай установочную инструкцию и настрой защищённый канал", "Выполни отдельное pairing; токены не публикуй",
                             role_message, codex_message,
                             "Chrome доступен по одному проверенному пути" if value["automation"]["chrome"]["enabled"] and component == "agent" else "Chrome остаётся выключен или настраивается на другом узле",
                             "Проверь запуск через launch.sh/launch.ps1 --check; затем запусти вручную"]}
        except Exception as error:
            # Preserve our exact staging directory for diagnosis; never remove user files.
            details = {"staging": str(stage), "cause": getattr(error, "code", type(error).__name__),
                       "failed_phase": phase}
            # Never expose command arguments, pip stdout/stderr or environment:
            # an index/proxy URL can contain credentials. A numeric exit
            # status and timeout category are useful without copying those bytes.
            if isinstance(error, subprocess.CalledProcessError) and type(error.returncode) is int:
                details["subprocess_exit_code"] = error.returncode
            if isinstance(error, subprocess.TimeoutExpired):
                details["subprocess_timed_out"] = True
            phase_label = {"payload_copy": "копирование файлов", "runtime_configuration": "сохранение настроек",
                           "venv_creation": "создание Python-окружения", "dependency_installation": "установка зависимостей",
                           "installation_metadata": "запись результата", "publication": "публикация каталога"}[phase]
            raise InstallError("INSTALL_INCOMPLETE", f"Установка не подтверждена. Этап: {phase_label}. Службы не менялись; проверь каталог установки и staging. Автоматического удаления файлов нет.", **details) from None


def main(argv=None):
    parser = argparse.ArgumentParser(description="BLAZAR new user-space install. Default: read-only preflight; no services/sudo.")
    parser.add_argument("component", choices=["server", "agent"])
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--skip-dependencies", action="store_true", help="Offline copy test only; leaves dependency_unverified")
    args = parser.parse_args(argv)
    try:
        plan = preflight(args.component, args.config.absolute(), args.target)
        result = apply_install(plan, skip_dependencies=args.skip_dependencies) if args.apply else {k: v for k, v in plan.items() if k not in {"selected_files", "config", "source"}}
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (InstallError, OSError, ValueError, subprocess.SubprocessError) as error:
        return cli_error(error)


if __name__ == "__main__":
    raise SystemExit(main())
