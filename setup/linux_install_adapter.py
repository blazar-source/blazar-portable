"""Typed adapter for the real, ordinary-user Linux Agent installer.

Only the bundled installer module is loaded. The HTTP caller cannot choose
Python code, commands, source paths, pairing credentials or dependency flags.
"""
from __future__ import annotations

from functools import lru_cache
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys

from installers import install
from installers.safe_files import InstallError, json_bytes, no_links, read_regular


ROOT = Path(__file__).resolve().parents[1]


def supported(source):
    return (sys.platform.startswith("linux") and os.getuid() != 0
            and all((Path(source) / name).is_file() for name in (
                "installers/install-linux-agent.py", "agents/linux/agent.py",
                "agents/linux/storage.py", "bridge/server/agent_channel.py",
                "agents/windows/workspace_paths.py")))


@lru_cache(maxsize=1)
def native_installer():
    if not sys.platform.startswith("linux") or os.getuid() == 0:
        raise InstallError("LINUX_USER_REQUIRED", "Linux Agent устанавливается обычным пользователем Linux, без root и sudo.")
    filename = ROOT / "installers/install-linux-agent.py"
    no_links(filename)
    spec = importlib.util.spec_from_file_location("blazar_setup_linux_installer", filename)
    if spec is None or spec.loader is None:
        raise InstallError("LINUX_INSTALLER_MISSING", "В комплекте нет установщика Linux Agent. Используй полный согласованный bundle.")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _call(function, *args, **kwargs):
    try:
        return function(*args, **kwargs)
    except ValueError as error:
        # Installer validation strings are fixed; map the relevant ones to UI
        # messages without exposing raw exceptions, paths or subprocess output.
        text = str(error)
        if "target already exists" in text:
            raise InstallError("TARGET_EXISTS", "Целевая папка уже существует. Выбери новую папку; действующая установка не перезаписывается.") from None
        if "target parent must" in text:
            raise InstallError("LINUX_TARGET_PERMISSIONS", "Родительская папка должна принадлежать тебе и не разрешать запись группе или другим пользователям. Выбери свою приватную папку; права автоматически не меняются.") from None
        if "ordinary Linux user" in text:
            raise InstallError("LINUX_USER_REQUIRED", "Запусти мастер обычным пользователем Linux, без root и sudo.") from None
        if "workspace" in text or "explicit workspace" in text:
            raise InstallError("LINUX_WORKSPACE_INVALID", "Проверь существующие папки Linux: они должны быть отдельными проектами, без ссылок, секретных каталогов и пересечения с runtime.") from None
        raise InstallError("LINUX_INSTALL_REFUSED", "Linux-установщик отклонил изменившийся план или файловую структуру. Проверь каталог, состав bundle и выполни новую предварительную проверку.") from None
    except OSError:
        raise InstallError("LINUX_FILESYSTEM_REFUSED", "Файловая проверка Linux не пройдена. Проверь наличие папок и права обычного пользователя; ссылки и подмена каталогов не разрешаются.") from None


def _digest_field(plan, field):
    value = plan.get(field)
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise InstallError("LINUX_INSTALLER_CONTRACT", "Версии мастера и Linux-установщика не согласованы. Используй полный bundle с проверенным манифестом.")
    return value


def preflight(config_file, linux_config_file, target, *, source):
    if not supported(source):
        raise InstallError("LINUX_COMPONENT_UNAVAILABLE", "Для Linux Agent нужны обычный пользователь Linux и полный комплект исходников. Повышение прав и удалённая установка не выполняются.")
    config = install.read_config(config_file)
    expected = config["linux_agent"]
    if not expected["allowed_roots"]:
        raise InstallError("LINUX_ROOTS_REQUIRED", "Сначала укажи хотя бы одну существующую папку в разделе «Папки и порт Linux Agent» и сохрани настройки.")
    try:
        snapshot = json.loads(read_regular(linux_config_file, 16384, private=True))
    except (ValueError, OSError, InstallError):
        raise InstallError("LINUX_CONFIG_CHANGED", "Сохранённый снимок Linux-настроек отсутствует или повреждён.") from None
    if snapshot != expected:
        raise InstallError("LINUX_CONFIG_CHANGED", "Снимок Linux-настроек не совпадает с сохранённым планом.")
    native = native_installer()
    native_plan = _call(native.preflight, linux_config_file, target, source=source, pairing=None)
    if native_plan["config"] != expected:
        raise InstallError("LINUX_CONFIG_CHANGED", "Установщик изменил нормализованный план. Проверь папки Linux ещё раз.")
    entries, digest = install.verify_manifest(source)
    if digest != native_plan["manifest_sha256"]:
        raise InstallError("LINUX_RELEASE_CHANGED", "Состав релиза изменился во время проверки. Установка не запущена.")
    selected = list(native_plan["selected"].items())
    return {"ok": True, "phase": "preflight", "component": "linux-agent",
            "config": config, "config_file": str(config_file), "target": native_plan["target"],
            "source": str(source), "manifest_sha256": digest, "verified_files": len(entries),
            "selected_files": selected, "agent_scope": "folders", "selected_roots": expected["allowed_roots"],
            "selected_role": config["access"]["role"], "chrome_requested": False,
            "codex_write_requested": False, "local_port": expected["port"],
            "platform_plan_sha256": hashlib.sha256(json_bytes(native_plan)).hexdigest(),
            "runtime_config_sha256": _digest_field(native_plan, "runtime_config_sha256"),
            "launch_sha256": _digest_field(native_plan, "launch_sha256"),
            "linux_plan": native_plan,
            "dependencies": "Linux Agent использует Python 3.11+ и стандартную библиотеку. Venv, pip, загрузка пакетов и внешние соединения для этой установки не требуются.",
            "changes": ["Создать новый приватный каталог Linux Agent",
                        "Скопировать точный проверенный состав Linux Agent и общих модулей",
                        "Записать выбранные POSIX-папки и локальный порт",
                        "Создать отдельный приватный pairing-файл и локальный launch.sh",
                        "Службы, SSH, включение AM02 и действующие установки не меняются"],
            "service_changes": False, "production_modified": False, "dependencies_installed": False}


def apply(plan):
    result = _call(native_installer().apply, plan["linux_plan"])
    return {"ok": result["ok"], "phase": "created", "component": "linux-agent",
            "dependency_state": "stdlib_only", "services_changed": False, "live_verified": False,
            "next": ["Открой терминал обычного пользователя на этом Linux-компьютере и запусти launch.sh из новой папки",
                     "Передай pairing-файл только по доверенному каналу; не вставляй его содержимое в мастер или чат",
                     "На Bridge импортируй отдельный Linux pairing: installers/pairing.py import --component server --peer linux",
                     "Для подключения используй явный флаг launch.py --enable-linux-agent; без него Linux-канал остаётся выключенным",
                     "Проверь подписанный health, безопасную команду и доступ к выбранной тестовой папке; AM02 включается только отдельным действием владельца"]}


def inspect(directory, request):
    native = native_installer()
    if not hasattr(native, "inspect"):
        raise InstallError("LINUX_INSTALLER_CONTRACT", "Для проверки требуется согласованный Linux-установщик с inspect. Повторная установка не запускается.")
    checked = _call(native.inspect, request["target"])
    if checked.get("source_manifest_sha256") != request["manifest_sha256"]:
        raise InstallError("INSTALL_IDENTITY_MISMATCH", "Метаданные Linux Agent относятся к другому исходному bundle.")
    if checked.get("selected_manifest_sha256") != request["selected_manifest_sha256"]:
        raise InstallError("INSTALL_PAYLOAD_MISMATCH", "Фактически проверенный состав Linux Agent отличается от подтверждённого перед установкой.")
    config = install.read_config(directory / "config.json")["linux_agent"]
    if (checked.get("runtime_config") != config
            or checked.get("runtime_config_sha256") != request["runtime_config_sha256"]):
        raise InstallError("INSTALL_RUNTIME_CONFIG_MISMATCH", "Фактические рабочие настройки Linux Agent отличаются от подтверждённых.", file="runtime/agent_config.json")
    if checked.get("launch_sha256") != request["launch_sha256"]:
        raise InstallError("INSTALL_LAUNCHER_MISMATCH", "Локальный запуск Linux Agent изменён после установки. Он не подтверждён.", file="launch.sh")
    return {"manifest_verified": True, "approved_payload_verified": True,
            "config_verified": True, "runtime_settings_verified": True,
            "launcher_verified": True, "verified_files": checked["verified_files"],
            "pairing_file_present_private": checked.get("pairing_file_present_private", False),
            "dependency_state": "stdlib_only", "dependency_import_verified": False,
            "services_changed": False, "live_verified": False}
