"""Loopback-only graphical setup for the *local* BLAZAR Portable alpha.

This does not deploy agents, change system services, contact a VPS or read
credentials. After explicit confirmation, it saves Portable settings and,
only if selected on Windows, provisions the isolated Browser runtime.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import secrets
import sys
import threading
import time
from urllib.parse import urlsplit
import webbrowser

from . import VERSION
from .catalog import modules, enabled_tools
from .launcher import client_launch
from .server import build
from .settings import DEFAULTS, validate, write
from .module_manager import ModuleManager, ERRORS
from dataclasses import asdict
from installers.safe_files import InstallError


UI_DIR = Path(__file__).resolve().parent / "ui"
SOURCE_ROOT = Path(__file__).resolve().parent.parent
PREVIEW_TTL_SECONDS = 300


class WizardError(ValueError):
    """A safe, actionable error for an invalid or stale browser request."""


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _normalized_settings(selection: object) -> dict:
    if not isinstance(selection, dict) or not {"topology","enabled_modules"}.issubset(selection) or set(selection)-{"topology","enabled_modules","allowed_roots","gui_apps","blender","reaper","sfx","mail","linux-agent","gateway","chrome_file_access"}:
        raise WizardError("Некорректный состав мастера. Обнови страницу.")
    if selection["topology"] != "local":
        raise WizardError("В этой alpha поддерживается только локальное подключение.")
    enabled = selection["enabled_modules"]
    if (not isinstance(enabled, list) or any(not isinstance(v, str) for v in enabled)
            or len(enabled) > len(modules()) or "core" not in enabled):
        raise WizardError("Выбери Core; дополнительные модули необязательны.")
    data = copy.deepcopy(DEFAULTS)
    data["enabled_modules"] = sorted(enabled)
    if "allowed_roots" in selection:
        data["permissions"]["allowed_roots"] = selection["allowed_roots"]
    if "chrome_file_access" in selection:
        data["permissions"]["chrome_file_access"] = selection["chrome_file_access"]
    if "gui_apps" in selection:
        data["permissions"]["gui_apps"] = selection["gui_apps"]
    if "blender" in selection:
        if isinstance(selection["blender"],dict) and "scripts" in selection["blender"]:
            raise WizardError("Script grants must be approved through the local CLI")
        data["permissions"]["blender"] = selection["blender"]
    for name in ("reaper","sfx","mail","linux-agent","gateway"):
        if name in selection:
            data["permissions"][name] = selection[name]
    try:
        return validate(data)
    except ValueError as exc:
        raise WizardError(str(exc)) from exc


class WizardService:
    def __init__(self, config_path: Path):
        self.path = config_path.absolute()
        self.lock = threading.RLock()
        self.pending: dict | None = None
        self.manager = ModuleManager(self.path)
        self.inventory_cache = None

    def _snapshot(self) -> tuple[dict | None, str | None]:
        if self.path.is_symlink():
            raise WizardError("Настройки не могут быть символической ссылкой.")
        if not self.path.exists():
            return None, None
        try:
            data = self.path.read_bytes()
            if len(data) > 65536:
                raise WizardError("Существующий файл настроек слишком большой.")
            # Validate the same bytes we hash: no second read / revision mismatch.
            return validate(json.loads(data.decode("utf-8"))), _digest(data)
        except (ValueError, OSError) as exc:
            raise WizardError("Не удалось безопасно прочитать существующие настройки Portable.") from exc

    def workspace_suggestions(self) -> list[dict]:
        """Suggest existing common folders; never grant or create them."""
        if os.name != "nt":
            return []
        from .files_terminal import policy
        result = []
        for name, label in (("Downloads", "Загрузки"), ("Documents", "Документы"), ("Desktop", "Рабочий стол")):
            folder = Path.home() / name
            try:
                policy(self.path, [str(folder)])
            except ERRORS:
                continue
            result.append({"label": label, "path": str(folder)})
        return result

    def state(self) -> dict:
        with self.lock:
            current, revision = self._snapshot()
            browser_present = False
            if os.name == "nt":
                from .browser import state_root
                try:
                    browser_present = state_root(self.path).is_dir()
                except (OSError, InstallError):
                    pass
            states = self.manager.describe(current or DEFAULTS)
            # An existing Portable install needs read-only access to the
            # connection page; it must not go through a second Apply flow.
            existing_install = None
            if current is not None:
                try:
                    # Do not run asyncio tools during an HTTP state request:
                    # a synchronous UI test or another event loop may already
                    # be active. A real SDK check runs on explicit Verify.
                    names = sorted(enabled_tools(current))
                except (KeyError, ValueError, TypeError):
                    # If saved module selection is invalid, take the normal
                    # repair path instead of claiming the install is ready.
                    pass
                else:
                    existing_install = {
                        "installed": True, "unchanged": True,
                        "config_path": str(self.path),
                        "modules": current["enabled_modules"],
                        "tools": names,
                        "model_e2e": "NOT_RUN",
                    }
            saved_id = None
            if existing_install is not None:
                from .tunnel_lifecycle import saved_tunnel_id
                from .tunnel_process import OwnershipError
                try:
                    saved_id = saved_tunnel_id(self.path)
                except (OwnershipError, InstallError, OSError, ValueError, TypeError, KeyError):
                    # An unknown or damaged receipt never exposes private
                    # profile bytes and never blocks the whole wizard.
                    pass
            return {
                "existing_install": existing_install,
                "saved_tunnel_id": saved_id,
                "version": VERSION,
                "platform": platform.system(),
                "python": platform.python_version(),
                "config_path": str(self.path),
                "source_root": str(SOURCE_ROOT),
                "launch": client_launch(),
                "configured": current is not None,
                "revision": revision,
                "settings": current or copy.deepcopy(DEFAULTS),
                "modules": states,
                "scope": "local-stdio-only",
                "chrome_setup_available": os.name == "nt" and bool(getattr(sys, "frozen", False)),
                "workspace_suggestions": self.workspace_suggestions(),
                "browser_runtime_present": browser_present,
            }

    def inventory(self) -> dict:
        with self.lock:
            from .inventory import collect, compatibility
            if self.inventory_cache is None:
                self.inventory_cache = collect()
            current, _ = self._snapshot()
            states = self.manager.describe(current or DEFAULTS)
            return {"hardware": self.inventory_cache, "compatibility": {
                item["id"]: compatibility(item, self.inventory_cache) for item in states}}

    def diagnose_module(self, module: object) -> dict:
        if not isinstance(module, str):
            raise WizardError("Unknown module")
        with self.lock:
            current, _ = self._snapshot()
            return self.manager.diagnose(module, current or DEFAULTS)

    def _check_parent(self) -> None:
        """Read-only checks: never create folders during preview."""
        ancestor = self.path.parent
        while not ancestor.exists():
            if ancestor == ancestor.parent:
                raise WizardError("Не найден родительский каталог настроек.")
            if ancestor.is_symlink():
                raise WizardError("Путь настроек содержит символическую ссылку.")
            ancestor = ancestor.parent
        if not ancestor.is_dir() or ancestor.is_symlink():
            raise WizardError("Недопустимый каталог настроек.")
        if not os.access(ancestor, os.W_OK):
            raise WizardError("Нет права создавать настройки в выбранной папке.")
        if self.path.exists() and (not self.path.is_file() or self.path.is_symlink()):
            raise WizardError("Цель настроек не является обычным файлом.")

    @staticmethod
    def _tool_names(settings: dict) -> list[str]:
        from .catalog import enabled_tools
        names = sorted(enabled_tools(settings))
        # Exercise the actual SDK registry, not only the declarative manifest.
        actual = sorted(tool.name for tool in asyncio.run(build(settings).list_tools()))
        if actual != names:
            raise WizardError("Проверка каталога MCP не прошла. Установка остановлена.")
        return actual

    def preview(self, selection: object, revision: object, browser_maintenance: object = None, module_maintenance: object = None) -> dict:
        with self.lock:
            settings = _normalized_settings(selection)
            self._check_parent()
            existing, current_revision = self._snapshot()
            if revision != current_revision:
                raise WizardError("Настройки изменились в другом окне. Обнови страницу и повтори проверку.")
            if existing is not None:
                requested_roots = settings["permissions"]["allowed_roots"]
                requested_apps = settings["permissions"].get("gui_apps",[])
                requested_blender = settings["permissions"].get("blender")
                requested_audio = {name:settings["permissions"].get(name) for name in ("reaper","sfx","mail","linux-agent","gateway")}
                settings["permissions"] = copy.deepcopy(existing["permissions"])
                if "allowed_roots" in selection:
                    if requested_roots != existing["permissions"]["allowed_roots"]:
                        settings["permissions"].pop("terminal_commands", None)
                    settings["permissions"]["allowed_roots"] = requested_roots
                if "chrome_file_access" in selection:
                    settings["permissions"]["chrome_file_access"] = selection["chrome_file_access"]
                if "gui_apps" in selection:
                    settings["permissions"]["gui_apps"] = requested_apps
                if "blender" in selection:
                    previous_blender=settings["permissions"].get("blender",{})
                    if all(previous_blender.get(k)==requested_blender.get(k) for k in ("exe","root")) and "scripts" in previous_blender:
                        requested_blender["scripts"]=previous_blender["scripts"]
                    settings["permissions"]["blender"] = requested_blender
                for name in ("reaper","sfx","mail","linux-agent","gateway"):
                    if name in selection:
                        settings["permissions"][name] = requested_audio[name]
            tools = self._tool_names(settings)
            if browser_maintenance is not None:
                if module_maintenance is not None:
                    raise WizardError("Choose one maintenance operation")
                module_maintenance = {"module": "browser", "action": browser_maintenance}
            try:
                actions = self.manager.plan(existing, settings, module_maintenance)
            except ERRORS as exc:
                raise WizardError("Module preflight: " + str(exc)) from exc
            action = next((x.action for x in actions if x.module == "browser"), None)
            browser_selected = "browser" in settings["enabled_modules"]
            replace = existing is not None and existing != settings
            unchanged = existing == settings
            ticket = secrets.token_urlsafe(32)
            self.pending = {"ticket": ticket, "settings": settings,
                            "revision": current_revision, "browser_action": action, "module_actions": actions, "expires": time.monotonic() + PREVIEW_TTL_SECONDS}
            return {"ticket": ticket, "expires_in_seconds": PREVIEW_TTL_SECONDS,
                    "config_path": str(self.path), "topology": "local",
                    "modules": settings["enabled_modules"], "tools": tools,
                    "tool_count": len(tools), "replaces_settings": replace,
                    "unchanged": unchanged, "python": sys.executable,
                    "source_root": str(SOURCE_ROOT),
                    "changes": (["Файл настроек не требует изменений."] if unchanged else
                                ["Будет обновлён файл настроек Portable." if replace else
                                 "Будет создан файл настроек Portable."]),
                    "browser_setup": browser_selected,
                    "browser_action": action,
                    "module_actions": [asdict(x) for x in actions],
                    "allowed_roots": settings["permissions"]["allowed_roots"] if {"files-terminal","chrome"} & set(settings["enabled_modules"]) else [],
                    "chrome_file_access": settings["permissions"].get("chrome_file_access", "workspaces"),
                    "gui_apps": settings["permissions"].get("gui_apps",[]) if "computer-use" in settings["enabled_modules"] else [],
                    "blender": settings["permissions"].get("blender") if "blender" in settings["enabled_modules"] else None,
                    "reaper": settings["permissions"].get("reaper") if "reaper" in settings["enabled_modules"] else None,
                    "sfx": settings["permissions"].get("sfx") if "sfx" in settings["enabled_modules"] else None,
                    "mail": settings["permissions"].get("mail") if "mail" in settings["enabled_modules"] else None,
                    "linux_agent": settings["permissions"].get("linux-agent") if "linux-agent" in settings["enabled_modules"] else None,
                    "gateway": settings["permissions"].get("gateway") if "gateway" in settings["enabled_modules"] else None,
                    "not_changed": ["Службы и порты", "VPS/VPN/SSH", "Агенты, браузер и файлы проектов",
                                    "Другие экземпляры BLAZAR"]}

    def apply(self, ticket: object, confirmation: object, replace_existing: object) -> dict:
        with self.lock:
            plan = self.pending
            self.pending = None  # one-shot even on any failed attempt
            if not plan or not isinstance(ticket, str) or not secrets.compare_digest(ticket, plan["ticket"]):
                raise WizardError("Проверка устарела. Вернись на предыдущий шаг.")
            if time.monotonic() >= plan["expires"]:
                raise WizardError("Пять минут истекли. Выполни проверку ещё раз.")
            if confirmation != "create-portable-local-settings":
                raise WizardError("Не получено явное подтверждение установки.")
            self._check_parent()
            existing, revision = self._snapshot()
            if revision != plan["revision"]:
                raise WizardError("Файл настроек изменился после проверки. Ничего не записано.")
            settings = plan["settings"]
            self._tool_names(settings)
            if existing is not None and existing != settings and replace_existing is not True:
                raise WizardError("Обновление существующих настроек требует отдельного согласия.")
            try:
                results = self.manager.execute(plan["module_actions"])
            except ERRORS as exc:
                raise WizardError("Module setup: " + str(exc)) from exc
            maintenance_result = next((x for x in results if x["module"] == "browser"
                                       and x["action"] in ("repair", "remove")), None)
            if existing != settings:
                write(self.path, settings, create_only=existing is None)
            accepted, new_revision = self._snapshot()
            if accepted != settings:
                raise WizardError("Записанные настройки отличаются от проверенных.")
            return {"installed": True, "unchanged": existing == settings,
                    "revision": new_revision,
                    "config_path": str(self.path), "modules": settings["enabled_modules"],
                    "tools": self._tool_names(settings), "python": sys.executable,
                    "cwd": str(SOURCE_ROOT), "model_e2e": "NOT_RUN",
                    "browser_maintenance": maintenance_result,
                    "module_results": results,
                    "module_states": self.manager.describe(settings), "permissions": settings["permissions"]}

    def connect_chrome(self, revision: object) -> dict:
        """Explicit local button, using the existing owner registration path."""
        with self.lock:
            settings, current = self._snapshot()
            if settings is None or "chrome" not in settings["enabled_modules"]:
                raise WizardError("Сначала включи Chrome и сохрани настройки.")
            if revision != current:
                raise WizardError("Настройки изменились. Обнови мастер.")
            from .chrome_native import setup
            try:
                return setup(self.path)
            except ERRORS as exc:
                raise WizardError(str(exc)) from exc

    def check_chrome(self, revision: object) -> dict:
        with self.lock:
            settings, current = self._snapshot()
            if settings is None or "chrome" not in settings["enabled_modules"] or revision != current:
                raise WizardError("Сначала сохрани актуальные настройки Chrome.")
            from .chrome_native import call, default_root
            try:
                result = call(default_root(), self.path, "status")
            except ERRORS as exc:
                raise WizardError(str(exc)) from exc
            if not result.get("ok") or not result.get("connected"):
                raise WizardError(result.get("error", "Chrome ещё не подключён."))
            return {"connected": True, "version": result.get("version")}

    def prepare_chatgpt(self, revision: object, tunnel_id: object) -> dict:
        """Owner-initiated read-only local SDK check and tunnel command preview."""
        with self.lock:
            settings, current = self._snapshot()
            if settings is None or revision != current:
                raise WizardError("Сначала сохрани настройки Portable или обнови мастер.")
            from .chatgpt_tunnel import TunnelPreparationError, prepare_chatgpt_tunnel
            try:
                return prepare_chatgpt_tunnel(settings, self.path, client_launch(), tunnel_id)
            except TunnelPreparationError as exc:
                raise WizardError(str(exc)) from exc

    def check_tunnel_client(self, revision: object) -> dict:
        """Read-only detection of existing BLAZAR-managed or owner-installed CLI."""
        with self.lock:
            settings, current = self._snapshot()
            if settings is None or revision != current:
                raise WizardError("Сохрани настройки BLAZAR перед проверкой подключения.")
            from .tunnel_client_install import tunnel_client_status
            return tunnel_client_status(self.path)

    def install_tunnel_client(self, revision: object, scope: object,
                              confirmation: object) -> dict:
        """Explicit opt-in, no credentials. Native UAC only for system scope."""
        if scope not in {"user","system"}:
            raise WizardError("Выбери установку для себя или для всех пользователей.")
        with self.lock:
            settings, current = self._snapshot()
            if settings is None or revision != current:
                raise WizardError("Сначала сохрани настройки BLAZAR или обнови мастер.")
            from .tunnel_client_install import (install_tunnel_client,
                TunnelClientInstallError, CONFIRM_INSTALL)
            if scope == "user":
                try:
                    return install_tunnel_client(self.path,confirmation)
                except PermissionError:
                    return {"state":"admin_required","installed":False,"scope":"user",
                            "needs_uac":True,"retry_safe":False,
                            "message":"Для выбранной папки нужны права Windows. Выбери «Установить для всех» и подтверди UAC."}
                except TunnelClientInstallError as exc:
                    raise WizardError(str(exc)) from exc
            from .system_tunnel_uac import request_system_install
            result=request_system_install(client_launch(),confirmation)
            if not result["ok"] and result["state"] not in {
                "cancelled","denied","outcome_unknown","requires_bundle","unavailable"
            }:
                raise WizardError(result.get("message","Не удалось установить компонент через UAC."))
            return result

    def runtime_key_status(self, revision: object) -> dict:
        with self.lock:
            settings, current = self._snapshot()
            if settings is None or revision != current:
                raise WizardError("Сохрани настройки BLAZAR перед проверкой ключа.")
            from .tunnel_runtime_key import status
            return status(self.path)

    def enroll_runtime_key(self, revision: object, confirmation: object) -> dict:
        with self.lock:
            settings, current = self._snapshot()
            if settings is None or revision != current:
                raise WizardError("Сохрани настройки BLAZAR перед вводом ключа.")
            from .tunnel_runtime_key import (
                RuntimeKeyError, enroll_from_native_prompt
            )
            try:
                return enroll_from_native_prompt(self.path, confirmation)
            except RuntimeKeyError as exc:
                raise WizardError(str(exc)) from exc

    def revoke_runtime_key(self, revision: object, confirmation: object) -> dict:
        with self.lock:
            settings, current = self._snapshot()
            if settings is None or revision != current:
                raise WizardError("Сохрани настройки BLAZAR перед отзывом ключа.")
            from .tunnel_runtime_key import RuntimeKeyError, revoke
            try:
                return revoke(self.path, confirmation)
            except RuntimeKeyError as exc:
                raise WizardError(str(exc)) from exc

    def tunnel_action(self, revision: object, operation: str,
                      confirmation: object = None, tunnel_id: object = None) -> dict:
        with self.lock:
            settings, current = self._snapshot()
            if settings is None or revision != current:
                raise WizardError("Сначала сохрани настройки Portable или обнови мастер.")
            if operation != 'status' and confirmation != 'tunnel-' + operation:
                raise WizardError("Подтверди действие отдельной кнопкой.")
            if operation in {'connect', 'reconnect'} and 'core' not in settings['enabled_modules']:
                raise WizardError("Сначала установи и включи модуль Core.")
            from .tunnel_lifecycle import action
            return action(self.path, client_launch(), current, operation, tunnel_id=tunnel_id)

    def recovery_action(self, revision, operation, enabled=None, confirmation=None):
        with self.lock:
            settings, current = self._snapshot()
            if settings is None or revision != current:
                raise WizardError('SAVED_REVISION_CHANGED')
            from . import tunnel_recovery
            if operation == 'status':
                return tunnel_recovery.status(self.path)
            if operation == 'preview':
                return tunnel_recovery.preview(self.path, client_launch())
            if type(enabled) is not bool or confirmation != 'tunnel-recovery-set':
                raise WizardError('INVALID_RECOVERY_CONSENT')
            if enabled and 'core' not in settings['enabled_modules']:
                raise WizardError('CORE_REQUIRED')
            return tunnel_recovery.configure(self.path, client_launch(), current, enabled)

    def verify(self) -> dict:
        with self.lock:
            settings, _ = self._snapshot()
            if settings is None:
                raise WizardError("Локальные настройки ещё не созданы.")
            names = self._tool_names(settings)
            return {"ok": True, "modules": settings["enabled_modules"],
                    "tools": names, "tool_count": len(names), "model_e2e": "NOT_RUN"}


class PortableWizardServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, config_path: Path, port: int = 0):
        self.service = WizardService(config_path)
        self.csrf = secrets.token_urlsafe(32)
        from .external_flow import Flows
        self.external_flows = Flows(config_path.absolute())
        super().__init__(("127.0.0.1", port), WizardHandler)


class WizardHandler(BaseHTTPRequestHandler):
    server: PortableWizardServer

    def log_message(self, format: str, *args: object) -> None:
        # No request body, paths, config values or secrets are logged.
        pass

    def _headers(self, kind: str, size: int, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(size))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.end_headers()

    def _send(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._headers("application/json; charset=utf-8", len(body), status)
        self.wfile.write(body)

    def _valid_host(self) -> bool:
        host = self.headers.get("Host", "")
        expected_port = self.server.server_address[1]
        return host in {f"127.0.0.1:{expected_port}", f"localhost:{expected_port}"}

    def _origin(self) -> bool:
        origin = self.headers.get("Origin", "")
        try:
            parsed = urlsplit(origin)
            return (parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"}
                    and parsed.port == self.server.server_address[1]
                    and parsed.username is None and parsed.password is None
                    and not parsed.path and not parsed.query and not parsed.fragment)
        except ValueError:
            return False

    def do_GET(self) -> None:
        if not self._valid_host():
            self._send({"error": "Недопустимый Host."}, 403)
            return
        assets = {"/": ("index.html", "text/html; charset=utf-8"),
                  "/index.html": ("index.html", "text/html; charset=utf-8"),
                  "/onboarding.js": ("onboarding.js", "text/javascript; charset=utf-8"),
                  "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                  "/i18n.js": ("i18n.js", "text/javascript; charset=utf-8"),
                  "/style.css": ("style.css", "text/css; charset=utf-8"),
                  "/external": ("external.html","text/html; charset=utf-8"),
                  "/external.js": ("external.js","text/javascript; charset=utf-8")}
        if self.path == "/api/state":
            try:
                self._send({"csrf": self.server.csrf, **self.server.service.state()})
            except WizardError as exc:
                self._send({"error": str(exc)}, 409)
        elif self.path == "/api/external/state":
            from .external_ui import state
            try:
                self._send({"csrf":self.server.csrf,**state(self.server.service.path),
                            "flows":self.server.external_flows.public()})
            except Exception:
                self._send({"error":"Не удалось прочитать реестр внешних MCP."},409)
        elif self.path in assets:
            name, kind = assets[self.path]
            body = (UI_DIR / name).read_bytes()
            self._headers(kind, len(body))
            self.wfile.write(body)
        else:
            self._send({"error": "Не найдено."}, 404)

    def do_POST(self) -> None:
        if (not self._valid_host() or not self._origin()
                or self.headers.get("X-Blazar-CSRF") != self.server.csrf):
            # Discard only a bounded rejected body before closing HTTP/1.0.
            # Windows otherwise can reset a socket with unread request bytes,
            # hiding the 403. Never parse or dispatch this body.
            try:
                rejected_size=int(self.headers.get("Content-Length","0"))
                if 0<rejected_size<=16384:
                    self.connection.settimeout(2)
                    self.rfile.read(rejected_size)
            except (OSError,ValueError):
                pass
            self._send({"error": "Отказано: проверка браузера не пройдена."}, 403)
            return
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            self._send({"error": "Ожидается JSON."}, 415)
            return
        try:
            size = int(self.headers.get("Content-Length", "-1"))
            if not 0 <= size <= 16384:
                self._send({"error": "Недопустимый размер запроса."}, 413)
                return
            payload = json.loads(self.rfile.read(size))
            if not isinstance(payload, dict):
                raise WizardError("Некорректный запрос.")
            service = self.server.service
            if self.path.startswith("/api/external/"):
                from .external_ui import dispatch
                from .external_oauth import OAuthError
                from .external_connections import VaultError
                try:
                    action=self.path.removeprefix("/api/external/")
                    if action in {"authorize-start","authorize-cancel"}:
                        if set(payload)!={"id","confirm"} or payload["confirm"]!=action:
                            raise ValueError("Invalid OAuth flow action")
                        result=(self.server.external_flows.start(payload["id"]) if action=="authorize-start"
                                else self.server.external_flows.cancel(payload["id"]))
                    else:
                        result=dispatch(service.path,action,payload)
                except OAuthError as exc:
                    self._send({"error":str(exc)},409); return
                except VaultError:
                    self._send({"error":"Защищённое хранилище недоступно или требует восстановления."},409); return
                except InstallError as exc:
                    code=exc.code if exc.code in {"LOCKED","EXTERNAL_LEGACY_LOCK","EXTERNAL_LOCK_FAILED","EXTERNAL_LOCK_NOT_PRIVATE"} else "EXTERNAL_LOCAL_OPERATION_FAILED"
                    self._send({"error":code},409); return
                except Exception:
                    self._send({"error":"Операция внешнего MCP не завершена. Проверь настройки и состояние подключения."},409); return
            elif self.path == "/api/preview":
                result = service.preview(payload.get("selection"), payload.get("revision"),
                                         payload.get("browser_maintenance"), payload.get("module_maintenance"))
            elif self.path == "/api/apply":
                result = service.apply(payload.get("ticket"), payload.get("confirmation"),
                                       payload.get("replace_existing"))
            elif self.path == "/api/inventory":
                result = service.inventory()
            elif self.path == "/api/module-diagnose":
                result = service.diagnose_module(payload.get("module"))
            elif self.path == "/api/chrome-connect":
                result = service.connect_chrome(payload.get("revision"))
            elif self.path == "/api/chrome-check":
                result = service.check_chrome(payload.get("revision"))
            elif self.path in {'/api/tunnel-recovery-status', '/api/tunnel-recovery-preview', '/api/tunnel-recovery-set'}:
                operation = self.path.removeprefix('/api/tunnel-recovery-')
                fields = {'revision', 'enabled', 'confirmation'} if operation == 'set' else {'revision'}
                if set(payload) != fields:
                    raise WizardError('INVALID_RECOVERY_REQUEST')
                result = service.recovery_action(payload['revision'], operation,
                    payload.get('enabled'), payload.get('confirmation'))
            elif self.path in {"/api/tunnel-status", "/api/tunnel-connect",
                                "/api/tunnel-reconnect", "/api/tunnel-disconnect"}:
                operation = self.path.removeprefix('/api/tunnel-')
                fields = {'revision'} if operation == 'status' else {'revision', 'confirmation'}
                if operation == 'connect':
                    fields.add('tunnel_id')
                if set(payload) != fields:
                    raise WizardError("Некорректный запрос управления туннелем.")
                result = service.tunnel_action(payload['revision'], operation,
                    payload.get('confirmation'), payload.get('tunnel_id'))
            elif self.path == "/api/tunnel-client-status":
                if set(payload) != {"revision"}:
                    raise WizardError("Для проверки нужны только актуальные настройки Portable.")
                result = service.check_tunnel_client(payload["revision"])
            elif self.path == "/api/tunnel-client-install":
                if set(payload) != {"revision","scope","confirmation"}:
                    raise WizardError("В установку нельзя передавать ключи, пароли или произвольные команды.")
                result = service.install_tunnel_client(
                    payload["revision"],payload["scope"],payload["confirmation"])
            elif self.path == "/api/tunnel-key-status":
                if set(payload) != {"revision"}:
                    raise WizardError("Для проверки ключа нужны только настройки Portable.")
                result = service.runtime_key_status(payload["revision"])
            elif self.path == "/api/tunnel-key-enroll":
                if set(payload) != {"revision", "confirmation"}:
                    raise WizardError("Ключ вводится только в системном окне, не в браузере.")
                result = service.enroll_runtime_key(
                    payload["revision"], payload["confirmation"])
            elif self.path == "/api/tunnel-key-revoke":
                if set(payload) != {"revision", "confirmation"}:
                    raise WizardError("Некорректный запрос отзыва ключа.")
                result = service.revoke_runtime_key(
                    payload["revision"], payload["confirmation"])
            elif self.path == "/api/chatgpt-prepare":
                if set(payload) != {"revision", "tunnel_id"}:
                    raise WizardError("Неверные поля подключения. Ключи и пароли сюда не вводятся.")
                result = service.prepare_chatgpt(payload["revision"], payload["tunnel_id"])
            elif self.path == "/api/verify":
                result = service.verify()
            else:
                self._send({"error": "Не найдено."}, 404)
                return
            self._send(result)
        except (WizardError, ValueError, json.JSONDecodeError) as exc:
            self._send({"error": str(exc)}, 409)
        except OSError:
            self._send({"error": "Не удалось безопасно прочитать или сохранить настройки Portable."}, 409)


def serve(config_path: Path, *, port: int = 0, open_browser: bool = True) -> None:
    with PortableWizardServer(config_path, port) as server:
        address = f"http://127.0.0.1:{server.server_address[1]}/"
        print(f"BLAZAR Portable setup: {address}", flush=True)
        print("Only this computer can access the wizard. Ctrl+C to stop.", flush=True)
        if open_browser:
            webbrowser.open(address)
        try:
            server.serve_forever(poll_interval=0.2)
        except KeyboardInterrupt:
            pass
