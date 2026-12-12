"""No-dependencies launcher and managed local runtime lifecycle.

Run with the machine's Python *before* installing the MCP SDK. Only a verified
`.venv-portable` child of this source checkout is created, repaired or removed.
It never modifies system Python, services, firewall, VPN, SSH or other venvs.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys


SOURCE_ROOT = Path(__file__).resolve().parents[1]
RUNTIME_NAME = ".venv-portable"
OWNER_MARKER = ".blazar-portable-managed.json"
LOCK_NAME = ".blazar-portable-install.lock"
OWNER_ID = "blazar-mcp-bridge-portable-runtime"
BOOTSTRAP_SCHEMA = 1
REQUIRED_PYTHON = (3, 11)
REQUIRED_MCP_VERSION = "1.30.0"
REQUIRED_PILLOW_VERSION = "13.0.0"
REQUIRED_PYWINPTY_VERSION = "3.1.2"


class BootstrapError(RuntimeError):
    pass


@dataclass(frozen=True)
class RuntimeStatus:
    state: str  # MISSING, READY, STALE, BROKEN, FOREIGN
    message: str


def _is_link(path: Path) -> bool:
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _absolute_key(path: Path) -> str:
    return os.path.normcase(str(path.resolve()))


def _python_of(directory: Path) -> Path:
    return directory / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _no_bytecode_env() -> dict[str, str]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1",
               PIP_DISABLE_PIP_VERSION_CHECK="1", PIP_NO_INPUT="1")
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    return env


class BootstrapManager:
    """All paths remain anchored to one checked-out product directory."""

    def __init__(self, source_root: Path = SOURCE_ROOT, *, runner=None):
        self.root = Path(source_root).absolute()
        if (_is_link(self.root) or not self.root.is_dir()
                or not (self.root / "portable" / "__init__.py").is_file()
                or not (self.root / "requirements-portable.txt").is_file()):
            raise BootstrapError("Нужна настоящая папка исходников BLAZAR Portable.")
        self.runtime = self.root / RUNTIME_NAME
        self.requirements = self.root / "requirements-portable.txt"
        self.runner = runner or subprocess.run

    def _requirements_digest(self) -> str:
        if _is_link(self.requirements) or not self.requirements.is_file():
            raise BootstrapError("Файл зависимостей не найден или является ссылкой.")
        content = self.requirements.read_bytes()
        if len(content) > 65536:
            raise BootstrapError("Слишком большой список зависимостей.")
        # Only reviewed pinned Core and Windows dependencies may be fetched.
        active = [line.strip() for line in content.decode("utf-8").splitlines()
                  if line.strip() and not line.lstrip().startswith("#")]
        expected = [f"mcp=={REQUIRED_MCP_VERSION}",
                    f"Pillow=={REQUIRED_PILLOW_VERSION}; sys_platform == 'win32'",
                    f"pywinpty=={REQUIRED_PYWINPTY_VERSION}; sys_platform == 'win32'"]
        if active != expected:
            raise BootstrapError("Состав Core изменился: нужна новая проверка установщика.")
        return _sha(content)

    def _read_marker(self, directory: Path) -> dict:
        if _is_link(directory) or not directory.is_dir():
            raise BootstrapError("Каталог окружения — ссылка или не папка. Не трогаю его.")
        marker = directory / OWNER_MARKER
        if _is_link(marker) or not marker.is_file() or marker.stat().st_size > 8192:
            raise BootstrapError("В каталоге нет проверяемой метки BLAZAR. Чужие файлы не трогаю.")
        try:
            item = json.loads(marker.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError) as exc:
            raise BootstrapError("Метка установки повреждена. Автоматических изменений не будет.") from exc
        if (not isinstance(item, dict)
                or set(item) != {"schema", "owner", "project", "requirements_sha256", "created_at"}
                or item["schema"] != BOOTSTRAP_SCHEMA or item["owner"] != OWNER_ID
                or item["project"] != _absolute_key(self.root)
                or not isinstance(item["requirements_sha256"], str)
                or not isinstance(item["created_at"], str)):
            raise BootstrapError("Метка не принадлежит этому экземпляру Portable.")
        return item

    def status(self) -> RuntimeStatus:
        if _is_link(self.runtime):
            return RuntimeStatus("FOREIGN", "Каталог окружения — ссылка/junction. Изменения запрещены.")
        if not self.runtime.exists():
            return RuntimeStatus("MISSING", "Окружение ещё не установлено.")
        try:
            marker = self._read_marker(self.runtime)
        except BootstrapError as exc:
            return RuntimeStatus("FOREIGN", str(exc))
        try:
            expected_hash = self._requirements_digest()
        except BootstrapError as exc:
            return RuntimeStatus("BROKEN", str(exc))
        if marker["requirements_sha256"] != expected_hash:
            return RuntimeStatus("STALE", "Изменились версии зависимостей: требуется восстановление.")
        python = _python_of(self.runtime)
        if not python.is_file() or _is_link(self.runtime / "pyvenv.cfg") or not (self.runtime / "pyvenv.cfg").is_file():
            return RuntimeStatus("BROKEN", "Не найдены Python или служебные файлы окружения.")
        try:
            self._check_runtime(self.runtime)
        except BootstrapError as exc:
            return RuntimeStatus("BROKEN", str(exc))
        return RuntimeStatus("READY", "Изолированное окружение Core готово.")

    def _execute(self, command: list[str], *, timeout: int) -> None:
        try:
            completed = self.runner(command, cwd=str(self.root), env=_no_bytecode_env(),
                                    capture_output=True, text=True, timeout=timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise BootstrapError("Операция не выполнена: проверь Python, сеть и свободное место.") from exc
        if completed.returncode:
            # Never echo pip output: user-configured index URLs might contain credentials.
            raise BootstrapError(f"Команда установки или проверки завершилась с кодом {completed.returncode}.")

    def _check_runtime(self, directory: Path) -> None:
        code = ("from importlib.metadata import version; "
                "from portable.settings import DEFAULTS; "
                "from portable.server import build; "
                "import asyncio; "
                f"assert version('mcp') == '{REQUIRED_MCP_VERSION}'; "
                + (f"assert version('Pillow') == '{REQUIRED_PILLOW_VERSION}'; assert version('pywinpty') == '{REQUIRED_PYWINPTY_VERSION}'; " if os.name == "nt" else "")
                + "assert sorted(x.name for x in asyncio.run(build(DEFAULTS).list_tools())) == ['portable_status']")
        self._execute([str(_python_of(directory)), "-c", code], timeout=40)

    def preview(self, action: str) -> dict:
        if action not in {"INSTALL", "REPAIR", "REMOVE"}:
            raise BootstrapError("Неизвестное действие установщика.")
        if sys.version_info < REQUIRED_PYTHON:
            raise BootstrapError("Нужен Python 3.11 или новее. Системный Python не изменяется.")
        digest = self._requirements_digest()
        current = self.status()
        if current.state == "FOREIGN":
            raise BootstrapError(current.message)
        if action == "INSTALL" and current.state != "MISSING":
            raise BootstrapError("Окружение уже существует. Используй проверку или восстановление.")
        if action == "REPAIR" and current.state == "MISSING":
            raise BootstrapError("Нечего восстанавливать: выбери обычную установку.")
        if action == "REMOVE" and current.state == "MISSING":
            raise BootstrapError("Окружение уже отсутствует.")
        return {"action": action, "runtime": str(self.runtime), "python": sys.executable,
                "requirements_sha256": digest, "before": current.state,
                "network": action in {"INSTALL", "REPAIR"},
                "settings_policy": "PRESERVED", "system_services": "UNTOUCHED"}

    @contextmanager
    def _lock(self):
        path = self.root / LOCK_NAME
        if _is_link(path):
            raise BootstrapError("Файл блокировки — ссылка; операция запрещена.")
        try:
            descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise BootstrapError("Другая установка уже запущена или остался файл блокировки. Проверь процессы.") from exc
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(f"pid={os.getpid()}\n")
            yield
        finally:
            if not _is_link(path) and path.is_file():
                path.unlink()

    def _stage(self, expected_digest: str) -> Path:
        if self._requirements_digest() != expected_digest:
            raise BootstrapError("Зависимости изменились после проверки. Ничего не установлено.")
        stage = self.root / f"{RUNTIME_NAME}.stage-{secrets.token_hex(12)}"
        if stage.exists() or _is_link(stage):
            raise BootstrapError("Временный каталог установки занят.")
        try:
            self._execute([sys.executable, "-m", "venv", str(stage)], timeout=180)
            self._execute([str(_python_of(stage)), "-m", "pip", "install", "--no-input", "--no-cache-dir",
                           "--disable-pip-version-check", "-r", str(self.requirements)], timeout=360)
            if self._requirements_digest() != expected_digest:
                raise BootstrapError("Состав зависимостей изменился во время установки.")
            self._check_runtime(stage)
            marker = {"schema": BOOTSTRAP_SCHEMA, "owner": OWNER_ID,
                      "project": _absolute_key(self.root), "requirements_sha256": expected_digest,
                      "created_at": datetime.now(timezone.utc).isoformat()}
            marker_file = stage / OWNER_MARKER
            marker_file.write_text(json.dumps(marker, indent=2) + "\n", encoding="utf-8")
            os.chmod(marker_file, 0o600)
            self._read_marker(stage)
            return stage
        except BaseException:
            # This path was generated by this invocation, never discovered via a glob.
            if stage.is_dir() and not _is_link(stage):
                shutil.rmtree(stage)
            raise

    def install_or_repair(self, action: str, confirmation: str) -> dict:
        if action not in {"INSTALL", "REPAIR"} or confirmation != action:
            raise BootstrapError("Операция требует отдельного подтверждения.")
        with self._lock():
            plan = self.preview(action)
            stage = self._stage(plan["requirements_sha256"])
            backup: Path | None = None
            try:
                if action == "REPAIR":
                    self._read_marker(self.runtime)  # revalidate ownership adjacent to mutation
                    backup = self.root / f"{RUNTIME_NAME}.backup-{secrets.token_hex(12)}"
                    self.runtime.rename(backup)
                elif self.runtime.exists() or _is_link(self.runtime):
                    raise BootstrapError("Цель заняли после проверки. Остановка без замены.")
                try:
                    stage.rename(self.runtime)
                    if self.status().state != "READY":
                        raise BootstrapError("Новый экземпляр не прошёл финальную проверку.")
                except Exception:
                    if self.runtime.is_dir() and not _is_link(self.runtime):
                        self._read_marker(self.runtime)
                        shutil.rmtree(self.runtime)
                    if backup is not None and backup.exists():
                        backup.rename(self.runtime)
                    raise
            finally:
                if stage.is_dir() and not _is_link(stage):
                    shutil.rmtree(stage)
            warning = None
            if backup is not None:
                try:
                    self._read_marker(backup)
                    shutil.rmtree(backup)
                except OSError:
                    warning = f"Старое окружение сохранено здесь: {backup} (можно удалить вручную позже)."
            return {"ok": True, "action": action, "runtime": str(self.runtime),
                    "status": "READY", "warning": warning, "settings_preserved": True}

    def uninstall(self, confirmation: str, *, archive_settings: bool = False) -> dict:
        if confirmation != "REMOVE":
            raise BootstrapError("Удаление требует явного подтверждения REMOVE.")
        with self._lock():
            self.preview("REMOVE")
            self._read_marker(self.runtime)
            settings_backup = None
            if archive_settings:
                from .settings import default_path, read
                path = default_path()
                if path.is_symlink():
                    raise BootstrapError("Файл пользовательских настроек — ссылка. Не удаляю.")
                if path.exists():
                    read(path)  # never archive a foreign or invalid config
                    candidate = path.with_name(f"settings.json.blazar-backup-{secrets.token_hex(8)}")
                    if candidate.exists() or _is_link(candidate):
                        raise BootstrapError("Каталог резервной копии занят.")
                    settings_backup = (path, candidate)
            if settings_backup:
                settings_backup[0].rename(settings_backup[1])
            try:
                # Only the exact owned venv, not the repo/home/another venv.
                shutil.rmtree(self.runtime)
            except OSError as exc:
                if settings_backup and settings_backup[1].is_file() and not settings_backup[0].exists():
                    settings_backup[1].rename(settings_backup[0])
                raise BootstrapError("Удаление окружения не завершено. Закрой запущенный мастер и проверь папку.") from exc
            return {"ok": True, "runtime_removed": str(self.runtime),
                    "settings_preserved": not settings_backup,
                    "settings_backup": str(settings_backup[1]) if settings_backup else None,
                    "recovery": "reinstall dependencies with Start BLAZAR; settings preserved by default"}

    def launch_wizard(self, *, no_browser: bool = False, port: int = 0) -> int:
        if self.status().state != "READY":
            raise BootstrapError("Окружение не готово — установи или восстанови его.")
        cmd = [str(_python_of(self.runtime)), "-m", "portable", "wizard", "--port", str(port)]
        if no_browser:
            cmd.append("--no-browser")
        return subprocess.call(cmd, cwd=str(self.root), env=_no_bytecode_env())


def _confirm(action: str, *, assume_yes: bool) -> str:
    if assume_yes:
        return action
    print(f"Для подтверждения набери {action} (иначе операция отменится): ", end="", flush=True)
    try:
        return action if input().strip() == action else ""
    except (EOFError, KeyboardInterrupt):
        return ""


def _show_plan(plan: dict) -> None:
    action = plan["action"]
    print("\nПлан без изменений системных служб:")
    if action == "INSTALL":
        print("  1. Создать новое изолированное окружение Python.")
        print(f"  2. Установить проверенный MCP SDK {REQUIRED_MCP_VERSION} (нужен Интернет).")
        print("  3. Проверить инструменты и открыть графический мастер.")
    elif action == "REPAIR":
        print("  1. Подготовить новое окружение рядом со старым.")
        print("  2. Проверить зависимости и только затем заменить своё окружение.")
        print("  3. Сохранить пользовательские настройки без изменений.")
    else:
        print("  1. Проверить принадлежность окружения BLAZAR Portable.")
        print("  2. Удалить только изолированную папку со скачанными пакетами.")
        print("  3. Сохранить пользовательские настройки для следующей установки.")
    print(f"  Папка: {plan['runtime']}")
    print("  Не меняются: системный Python, VPS, VPN, SSH, агенты и другие программы.\n")


def main(argv: list[str] | None = None) -> int:
    # Windows CI and some English Windows consoles default to cp1252, which
    # cannot print Russian instructions. Keep the human installer independent
    # of console locale even when launched directly rather than through .cmd.
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    parser = argparse.ArgumentParser(prog="blazar-bootstrap", description="Local Portable bootstrap; no admin rights")
    parser.add_argument("command", nargs="?", choices=["start", "status", "install", "repair", "uninstall"], default="start")
    parser.add_argument("--yes", action="store_true", help="Non-interactive approval for automated test machines only")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--archive-settings", action="store_true", help="Keep a backup of Portable settings while removing the active copy")
    args = parser.parse_args(argv)
    try:
        if os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0 and args.command != "status":
            raise BootstrapError("Не запускай установщик от root или через sudo.")
        if not 0 <= args.port <= 65535:
            raise BootstrapError("Номер локального порта должен быть 0–65535.")
        manager = BootstrapManager()
        status = manager.status()
        print(f"BLAZAR Portable: {status.state} — {status.message}")
        if args.command == "status":
            return 0 if status.state == "READY" else 1
        if args.command == "start":
            if status.state == "FOREIGN":
                raise BootstrapError("В целевой папке есть чужие данные. Не трогаю их.")
            if status.state != "READY":
                action = "INSTALL" if status.state == "MISSING" else "REPAIR"
                _show_plan(manager.preview(action))
                manager.install_or_repair(action, _confirm(action, assume_yes=args.yes))
                print("Окружение готово. Открываю мастер настройки…")
            return manager.launch_wizard(no_browser=args.no_browser, port=args.port)
        if args.command in {"install", "repair"}:
            action = args.command.upper()
            _show_plan(manager.preview(action))
            result = manager.install_or_repair(action, _confirm(action, assume_yes=args.yes))
            print(f"Готово: окружение {result['status']}. Настройки сохранены.")
            if result.get("warning"):
                print(result["warning"])
        elif args.command == "uninstall":
            _show_plan(manager.preview("REMOVE"))
            print("Будет удалено только окружение Portable. Прочие данные и настройки остаются.")
            result = manager.uninstall(_confirm("REMOVE", assume_yes=args.yes), archive_settings=args.archive_settings)
            print("Окружение Portable удалено. Его можно заново создать из этого проекта.")
            if result["settings_backup"]:
                print(f"Настройки сохранены в резервной копии: {result['settings_backup']}")
        return 0
    except BootstrapError as exc:
        print(f"BLAZAR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
