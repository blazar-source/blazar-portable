"""Typed local installation with an immutable, durable at-most-once receipt.

The browser never supplies a command, source directory, dependency switch or
credential. A receipt is claimed before starting the installer. After a crash,
an accepted receipt without a result is inspection-only; it is never rerun.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import threading
import time

from installers import install
from installers.safe_files import (
    InstallError, absolute_path, exclusive_lock, installed_target, json_bytes, no_links,
    private_new_file, private_staging, read_regular,
)
from . import linux_install_adapter


PREVIEW_SECONDS = 600
CONFIRMATION = "install-new-local-instance"
TASK_PATTERN = re.compile(r"install-[A-Za-z0-9_-]{8,48}\Z")
SOURCE_ROOT = Path(__file__).resolve().parents[1]


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha(value):
    return hashlib.sha256(json_bytes(value)).hexdigest()


def _error(code, message, status=409):
    # Late import avoids the setup.server -> controller -> server cycle.
    from setup.server import SetupError
    return SetupError(code, message, status)


def _safe_failure(error):
    if isinstance(error, InstallError):
        value = {"code": error.code, "message": error.message}
        # No subprocess output, exception repr, environment or credentials.
        for name in ("staging", "cause", "file"):
            if isinstance(error.details.get(name), str):
                value[name] = error.details[name]
        return value
    return {"code": "INSTALL_INTERRUPTED", "message": "Установщик не завершил операцию. Проверь сохранённый результат; повторный запуск автоматически не выполняется."}


class InstallController:
    def __init__(self, store, *, source=None):
        self.store = store
        self.source = absolute_path(source or SOURCE_ROOT)
        self.lock = threading.RLock()
        self.pending = {}
        self.workers = {}

    def capabilities(self):
        components = [name for name in ("server", "agent") if install.supports_component(name)]
        if linux_install_adapter.supported(self.source):
            components.append("linux-agent")
        return {"components": components, "default_target": str(Path.home() / "Blazar"),
                "default_targets": {"server": str(Path.home() / "Blazar"), "agent": str(Path.home() / "Blazar"),
                                    "linux-agent": str(Path.home() / "Blazar-Linux-Agent")},
                "preview_seconds": PREVIEW_SECONDS, "local_only": True,
                "new_instance_only": True, "installs_dependencies": True,
                "stdlib_only_components": ["linux-agent"],
                "starts_services": False}

    def _preflight(self, component, directory, target):
        if component == "linux-agent":
            return linux_install_adapter.preflight(directory / "config.json", directory / "linux-config.json", target, source=self.source)
        return install.preflight(component, directory / "config.json", target, source=self.source)

    def _directory(self, task_id):
        if not isinstance(task_id, str) or not TASK_PATTERN.fullmatch(task_id):
            raise _error("INSTALL_ID_INVALID", "Неизвестный номер установки.", 400)
        path = self.store.path / task_id
        no_links(path)
        if not path.is_dir():
            raise _error("INSTALL_NOT_FOUND", "Запись установки не найдена.", 404)
        return path

    def _read(self, directory, name):
        try:
            value = json.loads(read_regular(directory / name, 300_000, private=True))
            if not isinstance(value, dict):
                raise ValueError()
            return value
        except (OSError, ValueError, InstallError):
            raise _error("INSTALL_RECORD_UNREADABLE", "Журнал установки повреждён или недоступен. Он не перезаписан; повторное выполнение запрещено.") from None

    def _request(self, task_id):
        directory = self._directory(task_id)
        request = self._read(directory, "request.json")
        if (request.get("task_id") != task_id or request.get("schema_version") != 1
                or request.get("component") not in {"server", "agent", "linux-agent"}
                or not re.fullmatch(r"[0-9a-f]{64}", str(request.get("selected_manifest_sha256", "")))
                or not isinstance(request.get("target"), str)):
            raise _error("INSTALL_RECORD_UNREADABLE", "Неизвестный формат журнала; повторное выполнение запрещено.")
        if request["component"] == "linux-agent" and any(
                not re.fullmatch(r"[0-9a-f]{64}", str(request.get(field, "")))
                for field in ("runtime_config_sha256", "launch_sha256", "platform_plan_sha256")):
            raise _error("INSTALL_RECORD_UNREADABLE", "Нет обязательных хешей Linux-установки; повторное выполнение запрещено.")
        return directory, request

    def _claim(self, directory, request):
        # A dangling or unreadable receipt is still a prior claim. Never treat
        # it as absence and turn journal damage into permission to execute.
        if not os.path.lexists(directory / "accepted.json"):
            if os.path.lexists(directory / "result.json") or any(directory.glob("observed-*.json")):
                raise _error("INSTALL_RECORD_UNREADABLE", "В журнале есть результат без начальной записи. Повторное выполнение запрещено.")
            return None
        claim = self._read(directory, "accepted.json")
        if claim.get("task_id") != request["task_id"] or claim.get("preview_hash") != _sha(request):
            raise _error("INSTALL_RECORD_UNREADABLE", "Начальная запись не соответствует подтверждённому запросу. Повторное выполнение запрещено.")
        return claim

    def _write_record(self, directory, name, value):
        # Publish complete JSON without ever replacing another writer's receipt.
        temporary = directory / ("record-" + secrets.token_hex(12) + ".tmp")
        private_new_file(temporary, json_bytes(value))
        install.atomic_publish(temporary, directory / name)
        self._sync_directory(directory)

    def _all_requests(self):
        no_links(self.store.path)
        for directory in sorted(self.store.path.glob("install-*")):
            if TASK_PATTERN.fullmatch(directory.name):
                if not os.path.lexists(directory / "request.json") and not os.path.lexists(directory / "accepted.json"):
                    continue  # A failed preflight did not authorize installation.
                yield self._request(directory.name)

    def _check_outstanding_target(self, target, *, exclude=None):
        # A different preview must not turn an uncertain result into a retry.
        # Callers hold the same cross-process lock through the accepted claim.
        for directory, previous in self._all_requests():
            if (previous["task_id"] != exclude
                    and os.path.normcase(previous["target"]) == os.path.normcase(str(target))
                    and self._claim(directory, previous) is not None
                    and self.status(previous["task_id"])["task"]["phase"] in {"running", "unknown_result"}):
                raise _error("INSTALL_RESULT_UNKNOWN", "Предыдущая установка в эту папку имеет неизвестный результат. Сначала проверь её сохранённый результат; новая команда не запущена.")

    def prepare(self, component, target, expected_revision):
        if not isinstance(component, str) or component not in {"server", "agent", "linux-agent"}:
            raise _error("INSTALL_COMPONENT_INVALID", "Выбери Bridge, Windows Agent или Linux Agent.", 400)
        if not isinstance(target, str) or len(target) > 1024 or any(ord(c) < 32 for c in target):
            raise _error("INSTALL_TARGET_INVALID", "Укажи полный путь к новой папке на этом компьютере.", 400)
        with self.lock, exclusive_lock(self.store.path / "install-requests.lock"):
            config, revision = self.store.load()
            if not revision or revision != expected_revision:
                raise _error("INSTALL_SAVE_REQUIRED", "Сначала сохрани настройки и обнови предварительную проверку.")
            if any(worker.is_alive() for worker in self.workers.values()):
                raise _error("INSTALL_RUNNING", "Текущая установка ещё выполняется. Дождись результата.")
            target_path = absolute_path(target)
            self._check_outstanding_target(target_path)
            directory = private_staging(self.store.path, prefix="install-")
            task_id = directory.name
            private_new_file(directory / "config.json", json_bytes(config))
            if component == "linux-agent":
                private_new_file(directory / "linux-config.json", json_bytes(config["linux_agent"]))
            try:
                plan = self._preflight(component, directory, target_path)
            except InstallError as error:
                # No request/accepted record exists: this was only preflight.
                self._write_record(directory, "preflight-error.json", _safe_failure(error))
                raise _error(error.code, error.message, 400) from None
            request = {"schema_version": 1, "task_id": task_id, "component": component,
                       "target": plan["target"], "config_revision": revision,
                       "manifest_sha256": plan["manifest_sha256"],
                       "selected_manifest_sha256": hashlib.sha256(install.manifest_bytes(plan["selected_files"])).hexdigest(),
                       "created_at_utc": _now(), "expires_at": time.time() + PREVIEW_SECONDS,
                       "verified_files": plan["verified_files"],
                       "selected_files": len(plan["selected_files"]), "changes": plan["changes"],
                       "selected_role": plan["selected_role"], "selected_roots": plan["selected_roots"],
                       "agent_scope": plan["agent_scope"], "chrome_requested": plan["chrome_requested"],
                       "codex_write_requested": plan["codex_write_requested"]}
            if component == "linux-agent":
                request.update({name: plan[name] for name in (
                    "platform_plan_sha256", "runtime_config_sha256", "launch_sha256", "local_port")})
            preview_hash = _sha(request)
            self._write_record(directory, "request.json", request)
            self._sync_directory(directory)
            self._sync_directory(self.store.path)
            self.pending[task_id] = {"request": request, "preview_hash": preview_hash,
                                     "plan": plan, "deadline": time.monotonic() + PREVIEW_SECONDS}
            return {"ok": True, "task": {**request, "phase": "ready", "preview_hash": preview_hash,
                    "dependencies": plan.get("dependencies", "Отдельное Python-окружение и пакеты из requirements; потребуется доступ к источнику пакетов."),
                    "services_changed": False, "live_verified": False}}

    def _summary(self, request):
        return {name: request[name] for name in ("task_id", "component", "target", "config_revision",
                "manifest_sha256", "selected_manifest_sha256", "created_at_utc")}

    def status(self, task_id):
        with self.lock:
            directory, request = self._request(task_id)
            summary = self._summary(request)
            claim = self._claim(directory, request)
            observations = sorted(path.name for path in directory.glob("observed-*.json")
                                  if re.fullmatch(r"observed-\d{20}-[0-9a-f]{12}\.json", path.name))
            for filename in ([observations[-1]] if observations else []) + ["result.json"]:
                if os.path.lexists(directory / filename):
                    result = self._read(directory, filename)
                    phases = {"created", "failed", "unknown_result"} if filename == "result.json" else {"recovered", "unknown_result"}
                    if (result.get("phase") not in phases or result.get("live_verified") is not False
                            or result.get("services_changed") is not False):
                        raise _error("INSTALL_RECORD_UNREADABLE", "Неизвестный формат результата установки. Повторное выполнение запрещено.")
                    return {"ok": True, "task": {**summary, **result}}
            if claim is not None:
                worker = self.workers.get(task_id)
                running = worker is not None and worker.is_alive()
                return {"ok": True, "task": {**summary, "phase": "running" if running else "unknown_result",
                        "message": "Создаём отдельный экземпляр и проверяем установленный состав. Можно обновлять страницу." if running else
                                   "Связь с исполнением потеряна. Команда не будет повторена. Проверь созданную папку и журнал.",
                        "retry_allowed": False, "live_verified": False}}
            pending = self.pending.get(task_id)
            ready = pending is not None and time.monotonic() < pending["deadline"]
            return {"ok": True, "task": {**summary, "phase": "ready" if ready else "preview_expired",
                    "message": "Ожидает подтверждения." if ready else "Предварительная проверка истекла. Выполни новую проверку перед установкой.",
                    "live_verified": False}}

    def latest(self):
        requests = []
        for directory in self.store.path.glob("install-*"):
            if not TASK_PATTERN.fullmatch(directory.name) or not os.path.lexists(directory / "request.json"):
                continue
            try:
                _, request = self._request(directory.name)
                requests.append((request["created_at_utc"], directory.name))
            except (InstallError, KeyError, ValueError):
                continue
        if not requests:
            return None
        # Prefer any accepted operation to an unconfirmed preview left later.
        accepted = [item for item in requests if os.path.lexists(self.store.path / item[1] / "accepted.json")]
        return self.status(max(accepted or requests)[1])["task"]

    def apply(self, task_id, preview_hash, expected_revision, confirmation):
        if confirmation != CONFIRMATION:
            raise _error("INSTALL_CONFIRM_REQUIRED", "Подтверди показанную установку в новую папку.", 400)
        with self.lock, exclusive_lock(self.store.path / "install-requests.lock"):
            directory, request = self._request(task_id)
            pending = self.pending.get(task_id)
            if self._claim(directory, request) is not None:
                # A response may have been lost; return its receipt, never execute again.
                if preview_hash != _sha(request):
                    raise _error("INSTALL_PREVIEW_CHANGED", "Показанная проверка не совпадает с записью установки.")
                return self.status(task_id)
            if (not pending or time.monotonic() >= pending["deadline"]
                    or preview_hash != pending["preview_hash"] or request != pending["request"]):
                raise _error("INSTALL_PREVIEW_EXPIRED", "Проверка изменилась, истекла или мастер был перезапущен. Выполни preflight заново.")
            if any(worker.is_alive() for worker in self.workers.values()):
                raise _error("INSTALL_RUNNING", "Другая установка ещё выполняется.")
            self._check_outstanding_target(request["target"], exclude=task_id)
            with self.store.mutex, exclusive_lock(self.store.path / "config.lock"):
                config, revision = self.store.load()
                if revision != request["config_revision"] or revision != expected_revision or config != pending["plan"]["config"]:
                    raise _error("INSTALL_CONFIG_CHANGED", "Настройки изменились после проверки. Выполни preflight заново.")
                try:
                    fresh = self._preflight(request["component"], directory, request["target"])
                except InstallError as error:
                    raise _error(error.code, error.message, 400) from None
                if (fresh["manifest_sha256"] != request["manifest_sha256"] or fresh["config"] != config
                        or hashlib.sha256(install.manifest_bytes(fresh["selected_files"])).hexdigest() != request["selected_manifest_sha256"]):
                    raise _error("INSTALL_RELEASE_CHANGED", "Пакет или снимок настроек изменился после проверки. Установка не запущена.")
                if request["component"] == "linux-agent" and any(fresh[field] != request[field]
                        for field in ("platform_plan_sha256", "runtime_config_sha256", "launch_sha256")):
                    raise _error("INSTALL_PLATFORM_CHANGED", "Каталог или точный план Linux-установки изменился после проверки. Выполни preflight заново.")
                # Keep the target gate adjacent to the immutable claim too.
                # The shared lock also covers separate wizard processes.
                self._check_outstanding_target(request["target"], exclude=task_id)
                self._write_record(directory, "accepted.json", {"task_id": task_id, "preview_hash": preview_hash, "accepted_at_utc": _now()})
                self._sync_directory(directory)
                self._sync_directory(self.store.path)
            worker = threading.Thread(target=self._run, args=(task_id, fresh), name=f"blazar-{task_id}", daemon=False)
            self.workers[task_id] = worker
            try:
                worker.start()
            except RuntimeError:
                # The claim remains durable; a failed launch is not a retry ticket.
                return self.status(task_id)
            return self.status(task_id)

    @staticmethod
    def _sync_directory(directory):
        if os.name != "nt":
            fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

    @staticmethod
    def _inspect_root(root, entries):
        """Check root composition without importing anything from the target.

        Dependency contents and mutable device state are not attested here.
        Only the approved payload's roots and fixed installer-created entries
        may exist at the import root; namespace-package initializers must also
        be present in the approved manifest, never added after installation.
        """
        names = {name for name, _ in entries}
        expected = {"SHA256SUMS": "file", "setup-config.json": "file",
                    "installation.json": "file", "launch.sh": "file", "launch.ps1": "file"}
        namespace_directories = set()
        for name in names:
            path = PurePosixPath(name)
            expected[path.parts[0]] = "dir" if len(path.parts) > 1 else "file"
            if path.suffix == ".py":
                namespace_directories.update(str(parent) for parent in path.parents if str(parent) != ".")
        actual = {entry.name: entry for entry in root.iterdir()}
        if set(actual) - (set(expected) | {".venv"}) or set(expected) - set(actual):
            raise InstallError("INSTALL_ROOT_COMPOSITION_CHANGED", "В корне установки есть лишние или отсутствующие файлы. Состав не подтверждён; код из этой папки не запускался.")
        for name, entry in actual.items():
            no_links(entry)
            info = entry.lstat()
            kind = "dir" if name == ".venv" else expected[name]
            if not (stat.S_ISDIR(info.st_mode) if kind == "dir" else stat.S_ISREG(info.st_mode)):
                raise InstallError("INSTALL_ROOT_COMPOSITION_CHANGED", "Тип элемента в корне установки изменился. Состав не подтверждён.")
        code_suffixes = {".py", ".pyw", ".pyc", ".pyo", ".pyd", ".so", ".dll", ".dylib"}
        for directory in namespace_directories:
            for entry in (root / directory).iterdir():
                relative = str(PurePosixPath(directory) / entry.name)
                if entry.suffix.casefold() in code_suffixes and relative not in names:
                    code = "INSTALL_NAMESPACE_CHANGED" if entry.name.startswith("__init__.") else "INSTALL_EXECUTABLE_ADDED"
                    raise InstallError(code, "В Python import-каталог добавлен неутверждённый модуль. Состав не подтверждён; код не импортировался.")
                no_links(entry)
                # Cache contents and mutable non-code device data are not
                # attested. Check only immediate package initializers, never
                # recurse into dependencies or user workspaces.
                if entry.is_dir() and entry.name != "__pycache__":
                    for child in entry.iterdir():
                        child_relative = str(PurePosixPath(relative) / child.name)
                        if (child.name.startswith("__init__.") and child.suffix.casefold() in code_suffixes
                                and child_relative not in names):
                            raise InstallError("INSTALL_NAMESPACE_CHANGED", "В import-каталог добавлен неутверждённый Python package. Состав не подтверждён; package не импортировался.")

    def _inspect(self, directory, request):
        if request["component"] == "linux-agent":
            return linux_install_adapter.inspect(directory, request)
        root, metadata = installed_target(request["target"], request["component"])
        if metadata.get("source_manifest_sha256") != request["manifest_sha256"]:
            raise InstallError("INSTALL_IDENTITY_MISMATCH", "В папке находится другая версия установки; её результат не принят.")
        approved_manifest = request["selected_manifest_sha256"]
        entries, inspected_manifest = install.verify_manifest(root)
        if inspected_manifest != approved_manifest:
            raise InstallError("INSTALL_PAYLOAD_MISMATCH", "Установленный манифест отличается от состава, подтверждённого перед установкой.")
        self._inspect_root(root, entries)
        expected_config = install.read_config(directory / "config.json")
        if install.read_config(root / "setup-config.json") != expected_config:
            raise InstallError("INSTALL_CONFIG_MISMATCH", "Установленная конфигурация отличается от подтверждённой.")
        for relative, expected in install.runtime_config_files(request["component"], expected_config).items():
            try:
                actual = json.loads(read_regular(root / relative, 300_000, private=True))
            except (OSError, ValueError, InstallError):
                raise InstallError("INSTALL_RUNTIME_CONFIG_MISMATCH", "Созданные рабочие настройки отсутствуют или недоступны.", file=relative) from None
            if actual != expected:
                raise InstallError("INSTALL_RUNTIME_CONFIG_MISMATCH", "Рабочие настройки отличаются от подтверждённых при установке.", file=relative)
        for relative, expected in install.runtime_launcher_files(request["component"]).items():
            try:
                actual = read_regular(root / relative, 128_000, private=True)
            except (OSError, InstallError):
                raise InstallError("INSTALL_LAUNCHER_MISMATCH", "Скрипт запуска отсутствует, недоступен или имеет неподходящий тип. Код из установки не запускался.", file=relative) from None
            if actual != expected:
                raise InstallError("INSTALL_LAUNCHER_MISMATCH", "Скрипт запуска отличается от ожидаемого в этом релизе. Код из установки не запускался.", file=relative)
        installed_names = {name for name, digest in entries}
        required = install.COMMON_REQUIRED | (install.SERVER_REQUIRED if request["component"] == "server" else install.AGENT_REQUIRED)
        if not required.issubset(installed_names):
            raise InstallError("INSTALL_CLOSURE_MISSING", "В установленном экземпляре не хватает обязательных компонентов.")
        environment = root / ".venv"
        no_links(environment)
        python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        if metadata.get("dependency_state") == "dependencies_installed_not_live_verified" and not python.is_file():
            raise InstallError("DEPENDENCIES_MISSING", "Python-окружение установленного экземпляра отсутствует. Запуск не подтверждён.")
        return {"manifest_verified": True, "approved_payload_verified": True, "root_composition_verified": True,
                "config_verified": True, "runtime_settings_verified": True, "runtime_launchers_verified": True,
                "verified_files": len(entries),
                "dependency_environment_present": python.is_file(), "dependency_import_verified": False,
                "dependency_state": metadata.get("dependency_state", "dependency_unverified"),
                "services_changed": False, "live_verified": False}

    def _run(self, task_id, plan):
        directory, request = self._request(task_id)
        try:
            # No browser-facing copy-only/skip-dependencies switch exists.
            result = linux_install_adapter.apply(plan) if request["component"] == "linux-agent" else install.apply_install(plan)
            inspection = self._inspect(directory, request)
            value = {"phase": "created", "finished_at_utc": _now(), "inspection": inspection,
                     "dependency_state": result["dependency_state"], "services_changed": False,
                     "live_verified": False, "message": "Экземпляр создан, файлы и сохранённые настройки проверены. Сопряжение и проверка в ИИ — следующие шаги.",
                     "next": result["next"]}
        except Exception as error:
            value = {"phase": "unknown_result" if os.path.lexists(request["target"]) else "failed",
                     "finished_at_utc": _now(), "error": _safe_failure(error),
                     "retry_allowed": False, "services_changed": False, "live_verified": False}
        try:
            self._write_record(directory, "result.json", value)
        except (InstallError, OSError):
            # No invented success if writing the receipt failed. status is unknown.
            pass

    def inspect(self, task_id):
        with self.lock:
            directory, request = self._request(task_id)
            if self._claim(directory, request) is None:
                raise _error("INSTALL_NOT_ACCEPTED", "Эта установка ещё не запускалась.")
            worker = self.workers.get(task_id)
            if worker and worker.is_alive():
                return self.status(task_id)
            try:
                inspection = self._inspect(directory, request)
            except (InstallError, OSError, ValueError) as error:
                observation = {"phase": "unknown_result", "observed_at_utc": _now(),
                               "inspection_error": _safe_failure(error), "retry_allowed": False,
                               "message": "Последняя проверка не подтвердила установленный экземпляр. Команда установки не повторяется.",
                               "services_changed": False, "live_verified": False}
            else:
                observation = {"phase": "recovered", "observed_at_utc": _now(), "inspection": inspection,
                               "message": "Найдена установка с нужными файлами и настройками. Команда не повторялась; запуск служб и внешнее подключение не подтверждены.",
                               "services_changed": False, "live_verified": False}
            previous = [int(path.name.split("-")[1]) for path in directory.glob("observed-*.json")
                        if re.fullmatch(r"observed-\d{20}-[0-9a-f]{12}\.json", path.name)]
            stamp = max(time.time_ns(), max(previous, default=0) + 1)
            self._write_record(directory, f"observed-{stamp:020d}-{secrets.token_hex(6)}.json", observation)
            return {"ok": True, "task": {**self._summary(request), **observation}}

    def safe_report(self, config=None):
        task = self.latest()
        if not task:
            return None
        current, revision = self.store.load()
        value = {name: task[name] for name in ("phase", "component", "manifest_sha256", "live_verified") if name in task}
        value["matches_current_config"] = bool(revision and task["config_revision"] == revision
                                               and (config is None or config == current))
        return value
