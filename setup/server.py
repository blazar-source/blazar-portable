"""Loopback-only setup with explicit, typed installation of a NEW local instance."""
from __future__ import annotations

import argparse
import contextlib
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import queue
import re
import secrets
import socket
import ssl
import stat
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
import webbrowser

from . import VERSION
from installers.safe_files import InstallError

ASSETS = Path(__file__).resolve().parent
MAX_BODY = 65536
CLIENTS = {
    "chatgpt": "ChatGPT", "claude": "Claude", "openwebui": "Open WebUI",
    "codex": "Codex CLI", "mistral_vibe": "Mistral Vibe",
}
DEFAULT_CONFIG = {
    "schema_version": 1,
    "instance_name": "Мой BLAZAR",
    "deployment": {"mode": "vps", "public_url": "", "bind_host": "127.0.0.1", "port": 8766},
    "agent": {"url": "http://127.0.0.1:7000", "allowed_roots": [], "scope": "folders"},
    "linux_agent": {"allowed_roots": [], "port": 7100},
    "clients": ["chatgpt"], "features": {"am02": False},
    "access": {"role": "operator"},
    "automation": {"chrome": {"enabled": False, "executable_path": ""},
                   "codex": {"write_enabled": True, "windows_sandbox": "unelevated"}},
}
LEGACY_ACCESS = {"role": "viewer"}
LEGACY_LINUX_AGENT = {"allowed_roots": [], "port": 7100}
LEGACY_AUTOMATION = {"chrome": {"enabled": False, "executable_path": ""},
                     "codex": {"write_enabled": False, "windows_sandbox": "unelevated"}}


class SetupError(Exception):
    def __init__(self, code: str, message: str, status: int = 400, field: str | None = None):
        self.code, self.message, self.status, self.field = code, message, status, field
        super().__init__(message)

    def payload(self):
        return {"ok": False, "error": {"code": self.code, "message": self.message, "field": self.field}}


def _error(field, message):
    raise SetupError("INVALID_CONFIG", message, field=field)


def _keys(value, required, field):
    if not isinstance(value, dict) or set(value) != set(required):
        _error(field, "Неверный состав настроек. Используй поля этого мастера, без ключей и паролей.")


def _plain(value, field, limit=240):
    if not isinstance(value, str) or len(value) > limit or any(ord(c) < 32 or ord(c) == 127 for c in value):
        _error(field, "Ожидается обычный текст без управляющих символов.")
    return value.strip()


def _public_url(value):
    value = _plain(value, "deployment.public_url", 2048)
    if not value:
        return ""
    try:
        u = urlsplit(value)
        host = (u.hostname or "").lower()
        port = 443 if u.port is None else u.port
        host.encode("ascii")
        value.encode("ascii")
    except (ValueError, UnicodeError):
        _error("deployment.public_url", "Укажи HTTPS-адрес; международное имя домена — в формате punycode.")
    if u.scheme != "https" or not host or u.username is not None or u.password is not None or u.query or u.fragment:
        _error("deployment.public_url", "Нужен HTTPS-адрес MCP без логина, пароля, параметров и части после #.")
    if u.path != "/mcp":
        _error("deployment.public_url", "Для новой установки адрес MCP должен оканчиваться на /mcp.")
    if port != 443:
        _error("deployment.public_url", "Для облачных подключений используй стандартный HTTPS-порт 443.")
    authority = f"[{host}]" if ":" in host else host
    if u.netloc.lower() not in {authority, authority + ":443"}:
        _error("deployment.public_url", "Укажи адрес без порта или с явным :443, без пустого или неоднозначного порта.")
    if host.endswith(".") or "\\" in value or re.search(r"\s", value) or host.endswith((".local", ".localhost", ".internal", ".lan")):
        _error("deployment.public_url", "Нужен публичный домен, а не локальное имя компьютера.")
    try:
        addr = ipaddress.ip_address(host)
        if not addr.is_global:
            _error("deployment.public_url", "Внешний адрес не должен вести во внутреннюю или служебную сеть.")
    except ValueError:
        if re.fullmatch(r"[0-9.]+", host):
            _error("deployment.public_url", "Неоднозначный числовой адрес. Используй полное публичное доменное имя.")
        if not re.fullmatch(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", host) or "." not in host:
            _error("deployment.public_url", "Укажи полное доменное имя сервера.")
        if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") for label in host.split(".")):
            _error("deployment.public_url", "Проверь написание домена.")
    return f"https://{authority}/mcp"


def _root(value):
    value = _plain(value, "agent.allowed_roots", 260)
    if not value or ".." in re.split(r"[\\/]", value) or value.startswith(("~", "\\\\", "//")):
        _error("agent.allowed_roots", "Укажи полный путь к папке проекта без .., ~ и сетевых дисков.")
    if re.match(r"^[A-Za-z]:[\\/]", value):
        p = PureWindowsPath(value)
        parts = [part.lower() for part in p.parts[1:]]
        if not parts or any(":" in part for part in parts):
            _error("agent.allowed_roots", "Нельзя разрешить весь диск. Выбери отдельную папку проектов.")
        if any(part.endswith((" ", ".")) or part.split(".")[0] in {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))} for part in parts):
            _error("agent.allowed_roots", "В пути есть служебное имя Windows или неоднозначное окончание папки.")
        if parts[0] in {"windows", "program files", "program files (x86)", "programdata"}:
            _error("agent.allowed_roots", "Системные папки нельзя использовать как рабочую область.")
        if parts[0] in {"users", "documents and settings"} and len(parts) < 3:
            _error("agent.allowed_roots", "Выбери папку внутри профиля, а не весь профиль пользователя.")
        if any(part in {".ssh", ".aws", ".azure", ".gnupg", ".codex", "appdata"} for part in parts):
            _error("agent.allowed_roots", "Каталоги ключей, учётных данных и приложений нельзя разрешать.")
        return str(p)
    if value.startswith("/"):
        p = PurePosixPath(value)
        parts = p.parts[1:]
        if not parts or (parts[0] in {"home", "root"} and len(parts) < 3) or parts[0] in {"etc", "bin", "sbin", "usr", "var", "proc", "sys", "dev", "boot", "run"}:
            _error("agent.allowed_roots", "Выбери отдельную папку проекта, не системный каталог и не весь профиль.")
        if any(part in {".ssh", ".aws", ".azure", ".gnupg", ".codex", ".config"} for part in parts):
            _error("agent.allowed_roots", "Каталоги ключей и учётных данных нельзя разрешать.")
        return str(p)
    _error("agent.allowed_roots", "Пример полного пути: C:\\Projects\\MyApp или /home/user/projects.")


def _drive_root(value):
    # Shape-only on any OS. Existence and physical type are checked on Windows.
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z]:[\\/]", value):
        _error("agent.allowed_roots", "В режиме дисков укажи точные корни, например C:\\ и D:\\, по одному в строке. Без *, UNC, папок и потоков NTFS.")
    return value[0].upper() + ":\\"


def _linux_root(value):
    value = _plain(value, "linux_agent.allowed_roots", 1024)
    if (not value.startswith("/") or value.startswith("//") or "\\" in value
            or any(part in {".", ".."} for part in value.split("/"))):
        _error("linux_agent.allowed_roots", "Для Linux укажи полный POSIX-путь, например /home/user/projects, без .., ссылок и Windows-дисков.")
    path = PurePosixPath(value)
    protected = {"etc", "proc", "sys", "dev", "usr", "boot", "run", "bin", "sbin", "lib", "lib64"}
    if (str(path) in {"/", "/home", "/root", "/tmp", "/var", "/opt"}
            or len(path.parts) > 1 and path.parts[1] in protected
            or path.parts[1:2] == ("home",) and len(path.parts) < 4
            or any(part in {".ssh", ".aws", ".azure", ".gnupg", ".kube", ".config", ".mozilla", ".codex", "secrets"} for part in path.parts)):
        _error("linux_agent.allowed_roots", "Выбери отдельную папку проектов Linux, не весь профиль, системный каталог или хранилище учётных данных.")
    return str(path)


def _chrome_path(value):
    value = _plain(value, "automation.chrome.executable_path", 260)
    if not value:
        return ""
    if not re.match(r"^[A-Za-z]:[\\/]", value) or value.startswith(("\\\\", "//")):
        _error("automation.chrome.executable_path", "Нужен полный локальный Windows-путь к chrome.exe, не сетевой путь.")
    path = PureWindowsPath(value)
    parts = path.parts[1:]
    if (path.name.casefold() != "chrome.exe" or ".." in parts
            or any(any(char in part for char in ':"<>|?*') or part.endswith((" ", ".")) for part in parts)):
        _error("automation.chrome.executable_path", "Укажи точный путь к chrome.exe без параметров, .. и потоков NTFS.")
    return str(path)


def validate_config(value):
    required = set(DEFAULT_CONFIG) - {"access", "automation", "linux_agent"}
    if (not isinstance(value, dict) or not required.issubset(value)
            or set(value) - set(DEFAULT_CONFIG)):
        _error("config", "Неверный состав настроек. Используй поля этого мастера, без ключей и паролей.")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        _error("schema_version", "Эта версия мастера понимает только формат настроек 1.")
    name = _plain(value["instance_name"], "instance_name", 80)
    if not name:
        _error("instance_name", "Придумай короткое имя этой установки.")
    d, a, f = value["deployment"], value["agent"], value["features"]
    _keys(d, DEFAULT_CONFIG["deployment"], "deployment")
    if (not isinstance(a, dict) or not {"url", "allowed_roots"}.issubset(a)
            or set(a) - {"url", "allowed_roots", "scope"}):
        _error("agent", "Неверный состав настроек агента.")
    _keys(f, DEFAULT_CONFIG["features"], "features")
    if not isinstance(d["mode"], str) or d["mode"] not in {"vps", "home", "lan"}:
        _error("deployment.mode", "Выбери VPS, домашний сервер или локальную сеть.")
    if d["bind_host"] != "127.0.0.1":
        _error("deployment.bind_host", "Bridge должен слушать локально. Публичный доступ предоставляется через HTTPS-шлюз.")
    if type(d["port"]) is not int or not 1024 <= d["port"] <= 65535:
        _error("deployment.port", "Внутренний порт должен быть числом от 1024 до 65535.")
    endpoint = _public_url(d["public_url"])
    agent_url = _plain(a["url"], "agent.url", 100)
    try:
        au = urlsplit(agent_url)
        aport = au.port
    except ValueError:
        _error("agent.url", "Проверь локальный адрес агента.")
    if au.scheme != "http" or au.hostname != "127.0.0.1" or au.username is not None or au.password is not None or au.path not in {"", "/"} or au.query or au.fragment or aport is None or not 1024 <= aport <= 65535:
        _error("agent.url", "Агент доступен только через http://127.0.0.1:порт, без логина и параметров.")
    if not isinstance(a["allowed_roots"], list) or len(a["allowed_roots"]) > 20:
        _error("agent.allowed_roots", "Можно выбрать до 20 рабочих папок.")
    scope = a.get("scope", "folders")
    if not isinstance(scope, str) or scope not in {"folders", "drives"}:
        _error("agent.scope", "Выбери отдельные папки или явно выбранные физические диски.")
    if scope == "drives" and not a["allowed_roots"]:
        _error("agent.allowed_roots", "Явно укажи хотя бы один диск. Новые диски не подключаются автоматически.")
    roots = [(_drive_root(x) if scope == "drives" else _root(x)) for x in a["allowed_roots"]]
    if len(set(x.casefold() for x in roots)) != len(roots):
        _error("agent.allowed_roots", "Одна папка указана несколько раз.")
    clients = value["clients"]
    if not isinstance(clients, list) or not clients or len(clients) > len(CLIENTS) or any(not isinstance(x, str) or x not in CLIENTS for x in clients) or len(set(clients)) != len(clients):
        _error("clients", "Выбери хотя бы один из перечисленных клиентов без повторов.")
    if type(f["am02"]) is not bool:
        _error("features.am02", "Состояние дополнительного Linux-агента должно быть включено или выключено.")
    linux = value.get("linux_agent", LEGACY_LINUX_AGENT)
    _keys(linux, {"allowed_roots", "port"}, "linux_agent")
    if type(linux["port"]) is not int or not 1024 <= linux["port"] <= 65535:
        _error("linux_agent.port", "Локальный порт Linux Agent должен быть числом от 1024 до 65535.")
    if not isinstance(linux["allowed_roots"], list) or len(linux["allowed_roots"]) > 20:
        _error("linux_agent.allowed_roots", "Для Linux можно выбрать до 20 отдельных папок.")
    linux_roots = [_linux_root(item) for item in linux["allowed_roots"]]
    if len(set(linux_roots)) != len(linux_roots):
        _error("linux_agent.allowed_roots", "Одна папка Linux указана несколько раз.")
    access = value.get("access", LEGACY_ACCESS)
    automation = value.get("automation", LEGACY_AUTOMATION)
    _keys(access, {"role"}, "access")
    if not isinstance(access["role"], str) or access["role"] not in {"viewer", "operator"}:
        _error("access.role", "Выбери «Просмотр» или «Работа с изменениями».")
    _keys(automation, {"chrome", "codex"}, "automation")
    chrome, codex = automation["chrome"], automation["codex"]
    _keys(chrome, {"enabled", "executable_path"}, "automation.chrome")
    _keys(codex, {"write_enabled", "windows_sandbox"}, "automation.codex")
    if type(chrome["enabled"]) is not bool:
        _error("automation.chrome.enabled", "Включение Chrome должно быть отдельным переключателем.")
    chrome_path = _chrome_path(chrome["executable_path"])
    if chrome["enabled"] and not chrome_path:
        _error("automation.chrome.executable_path", "Для включения Chrome укажи точный путь к chrome.exe.")
    if type(codex["write_enabled"]) is not bool:
        _error("automation.codex.write_enabled", "Разрешение изменений Codex должно быть переключателем.")
    if not isinstance(codex["windows_sandbox"], str) or codex["windows_sandbox"] not in {"unelevated", "elevated"}:
        _error("automation.codex.windows_sandbox", "Выбери поддерживаемую Windows-песочницу. Отключение защиты здесь недоступно.")
    return {"schema_version": 1, "instance_name": name,
            "deployment": {"mode": d["mode"], "public_url": endpoint, "bind_host": "127.0.0.1", "port": d["port"]},
            "agent": {"url": f"http://127.0.0.1:{aport}", "allowed_roots": roots, "scope": scope},
            "linux_agent": {"allowed_roots": linux_roots, "port": linux["port"]},
            "clients": clients[:], "features": {"am02": f["am02"]},
            "access": {"role": access["role"]},
            "automation": {"chrome": {"enabled": chrome["enabled"], "executable_path": chrome_path},
                           "codex": {"write_enabled": codex["write_enabled"], "windows_sandbox": codex["windows_sandbox"]}}}


def _encode(config):
    return (json.dumps(config, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _no_links(path):
    for part in (path, *path.parents):
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise SetupError("UNSAFE_STATE_PATH", "Каталог настроек содержит ссылку или junction. Выбери обычную отдельную папку.", 409)


class ConfigStore:
    def __init__(self, path):
        self.path = Path(path).absolute()
        _no_links(self.path)
        self.path.mkdir(parents=True, exist_ok=True, mode=0o700)
        _no_links(self.path)
        self.file = self.path / "config.json"
        self.mutex = threading.Lock()

    def load(self):
        _no_links(self.file)
        if not self.file.exists():
            return json.loads(json.dumps(DEFAULT_CONFIG)), None
        try:
            if self.file.stat().st_size > MAX_BODY:
                raise ValueError("too large")
            fd = os.open(self.file, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                    raise ValueError("not a regular file")
                raw = stream.read(MAX_BODY + 1)
                if len(raw) > MAX_BODY:
                    raise ValueError("too large")
            config = validate_config(json.loads(raw))
            return config, hashlib.sha256(raw).hexdigest()
        except (ValueError, OSError, SetupError):
            raise SetupError("CONFIG_UNREADABLE", "Существующие настройки повреждены или имеют другой формат. Они не перезаписаны. Сохрани их копию и выбери новый каталог мастера.", 409) from None

    def save(self, config, expected_revision):
        config = validate_config(config)
        if expected_revision is not None and (not isinstance(expected_revision, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_revision)):
            raise SetupError("INVALID_REVISION", "Обнови страницу перед сохранением.", 409)
        with self.mutex:
            _no_links(self.file)
            lockfile = self.path / "config.lock"
            try:
                fd = os.open(lockfile, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                raise SetupError("CONFIG_LOCKED", "Другой мастер сохраняет настройки. Если предыдущий запуск аварийно завершился, сохрани копию и проверь файл config.lock вручную.", 409) from None
            tmp = None
            try:
                os.close(fd)
                _, revision = self.load()
                if revision != expected_revision:
                    raise SetupError("CONFIG_CONFLICT", "Настройки изменились в другом окне. Обнови страницу: чужие изменения не перезаписаны.", 409)
                data = _encode(config)
                fd, tmp = tempfile.mkstemp(prefix="config-", suffix=".tmp", dir=self.path)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                _no_links(self.file)
                os.replace(tmp, self.file)
                tmp = None
                if os.name != "nt":
                    fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                return {"ok": True, "config": config, "revision": hashlib.sha256(data).hexdigest(), "applied": False}
            finally:
                if tmp:
                    with contextlib.suppress(OSError):
                        os.unlink(tmp)
                with contextlib.suppress(OSError):
                    lockfile.unlink()


def _resolve_public(host, timeout=2.0):
    results = queue.Queue(maxsize=1)
    def worker():
        try:
            results.put(socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM))
        except OSError:
            results.put(None)
    threading.Thread(target=worker, daemon=True).start()
    try:
        answers = results.get(timeout=timeout)
    except queue.Empty:
        raise SetupError("DNS_TIMEOUT", "Домен не успел разрешиться. Проверь DNS и интернет.") from None
    if not answers:
        raise SetupError("DNS_FAILED", "Домен не найден. Проверь написание и DNS-запись.")
    addresses = list(dict.fromkeys(answer[4][0] for answer in answers))
    if any(not ipaddress.ip_address(address).is_global for address in addresses):
        raise SetupError("PRIVATE_ENDPOINT", "Домен ведёт во внутреннюю или служебную сеть. Внешняя проверка остановлена.")
    return addresses


_probe_lock = threading.Lock()


def probe_endpoint(endpoint):
    endpoint = _public_url(endpoint)
    if not endpoint:
        return {"id": "https", "status": "pending", "title": "Адрес сервера ещё не указан", "detail": "Можно сохранить план и добавить адрес позже."}
    if not _probe_lock.acquire(blocking=False):
        return {"id": "https", "status": "pending", "title": "Проверка уже выполняется", "detail": "Повтори через несколько секунд."}
    try:
        parsed = urlsplit(endpoint)
        addresses = _resolve_public(parsed.hostname)
        # Pin the checked address: never resolve again after the public-IP check.
        with socket.create_connection((addresses[0], 443), timeout=3) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=parsed.hostname) as secured:
                secured.settimeout(3)
                request = f"HEAD {parsed.path or '/'} HTTP/1.1\r\nHost: {parsed.netloc}\r\nUser-Agent: BLAZAR-Setup/{VERSION}\r\nConnection: close\r\n\r\n"
                secured.sendall(request.encode("ascii"))
                data, deadline = b"", time.monotonic() + 3
                while b"\r\n\r\n" not in data and len(data) < 16384:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError()
                    secured.settimeout(remaining)
                    chunk = secured.recv(min(4096, 16384 - len(data)))
                    if not chunk:
                        break
                    data += chunk
                first = data.split(b"\r\n", 1)[0]
                match = re.match(br"HTTP/1\.[01] ([1-5][0-9]{2})(?: |$)", first)
                if not match:
                    raise SetupError("BAD_HTTP", "TLS работает, но сервер не вернул понятный HTTP-ответ.")
                status = int(match.group(1))
        if 300 <= status < 400:
            return {"id": "https", "status": "warning", "title": f"HTTPS отвечает: HTTP {status}", "detail": "Перенаправление не выполнено. Укажи конечный адрес MCP; вход в ИИ ещё не проверен."}
        if status in {200, 204, 400, 401, 403, 405, 406}:
            return {"id": "https", "status": "pass", "title": f"HTTPS и сертификат доступны: HTTP {status}", "detail": "Это проверка сети, не доказательство MCP-совместимости или авторизации. Выполни пробную команду в выбранном ИИ."}
        return {"id": "https", "status": "warning", "title": f"Сервер ответил HTTP {status}", "detail": "TLS работает; проверь путь MCP и настройки сервера. Авторизация не выполнялась."}
    except SetupError as error:
        return {"id": "https", "status": "fail", "title": error.message, "detail": error.code}
    except ssl.SSLCertVerificationError:
        return {"id": "https", "status": "fail", "title": "Сертификат HTTPS не прошёл проверку", "detail": "Проверь домен, срок сертификата и цепочку доверия. Проверка сертификатов не отключается."}
    except (OSError, ssl.SSLError, TimeoutError):
        return {"id": "https", "status": "fail", "title": "Не удалось подключиться по HTTPS", "detail": "Проверь интернет, домен и порт 443. Внутренние порты агента не открывай наружу."}
    finally:
        _probe_lock.release()


def check_config(config, probe=False):
    config = validate_config(config)
    config_detail = ("В настройках нет секретов и публичного порта агента. В плане — явно выбранные диски целиком; Windows Agent ещё должен проверить их физический тип и доступ."
                     if config["agent"]["scope"] == "drives" else
                     "В настройках нет секретов и публичного порта агента. Режим выбранных папок — без доступа к дискам целиком.")
    checks = [{"id": "config", "status": "pass", "title": "Формат настроек проверен", "detail": config_detail},
              {"id": "runtime", "status": "pass", "title": "Локальный мастер работает", "detail": "Это не установка Bridge или агента."},
              {"id": "roots", "status": "pass" if config["agent"]["allowed_roots"] else "pending", "title": "Рабочие папки выбраны" if config["agent"]["allowed_roots"] else "Выбери рабочие папки", "detail": "Существование и права папок проверит установщик на целевом компьютере."}]
    if probe:
        checks.append(probe_endpoint(config["deployment"]["public_url"]))
    else:
        checks.append({"id": "https", "status": "not_run", "title": "Внешняя сеть не проверялась", "detail": "Проверка адреса запускается только по твоему выбору."})
    if config["deployment"]["mode"] == "lan" and any(c in {"chatgpt", "claude"} for c in config["clients"]):
        checks.append({"id": "cloud", "status": "warning", "title": "Облачный ИИ не видит локальную сеть напрямую", "detail": "Нужен доступный ему защищённый HTTPS-адрес; либо выбери локальный MCP-клиент."})
    role = config["access"]["role"]
    if config["agent"]["scope"] == "drives":
        checks.append({"id": "drive_scope", "status": "pending", "title": "Выбран доступ к дискам целиком",
                       "detail": "Только явно записанные корни. Физические Basic fixed NTFS-разделы проверит Windows Agent; виртуальные, сетевые, съёмные и будущие диски не подключаются. Права Windows и запреты секретных файлов сохраняются."})
    checks.append({"id": "access", "status": "pending", "title": "Выбрана работа с изменениями" if role == "operator" else "Выбран режим просмотра",
                   "detail": "Выбранная роль попадёт в команду выдачи доступа. Доступ ещё не выдан; сохранение плана не меняет действующие токены."})
    chrome, codex = config["automation"]["chrome"], config["automation"]["codex"]
    checks.append({"id": "chrome", "status": "pending" if chrome["enabled"] else "not_run", "title": "Chrome выбран — подпись проверит установщик" if chrome["enabled"] else "Управление Chrome выключено в плане",
                   "detail": "Проверка строки пути не доказывает наличие или подлинность программы. Установщик отдельно проверит файл и подпись Google LLC на Windows; затем нужна проверка окна."})
    checks.append({"id": "codex", "status": "warning" if codex["windows_sandbox"] == "elevated" else "pending",
                   "title": "Codex: требуется отдельная подготовка владельцем" if codex["windows_sandbox"] == "elevated" else "Codex: выбран штатный запуск обычного пользователя",
                   "detail": "Elevated не запускается этим мастером. Подготовь его штатно с владельцем; команда запуска пока не выдаётся." if codex["windows_sandbox"] == "elevated" else "С записью в отдельной worktree; перенос результата — только после review/apply." if codex["write_enabled"] else "Команда подготовки будет без --write: задача Codex останется только для чтения."})
    if config["features"]["am02"]:
        checks.append({"id": "am02", "status": "pending", "title": "Запрошено отдельное Linux-устройство",
                       "detail": "Linux Agent устанавливается отдельным компонентом на нужном Linux-компьютере. Выбор не включает существующее устройство: запуск, защищённый канал и сопряжение выполняются отдельно."})
    if config["linux_agent"]["allowed_roots"]:
        checks.append({"id": "linux_roots", "status": "pending", "title": "Папки Linux Agent выбраны",
                       "detail": "Наличие папок, отсутствие ссылок, права владельца и отделение от runtime проверит Linux preflight на выбранном компьютере."})
    checks.extend([
        {"id": "install", "status": "pending", "title": "Установка и сопряжение — следующий шаг", "detail": "Мастер не менял службы, не открывал порты и не копировал ключи."},
        {"id": "client", "status": "pending", "title": "Вход в ИИ и пробная MCP-команда ещё не проверены", "detail": "Нужны твой аккаунт, подтверждение доступа и проверка в выбранном клиенте."}])
    return {"ok": True, "checks": checks, "installed": False, "mcp_verified": False,
            "commands": command_plan(config),
            "summary": "План готов к проверке установщиком. Это не отметка о завершённой установке."}


def command_plan(config):
    """Validated plan to explicit commands; never executes them or embeds secrets."""
    config = validate_config(config)
    role, codex = config["access"]["role"], config["automation"]["codex"]
    fallback_repo = (config["agent"]["allowed_roots"][0] + r"Projects\MyApp") if config["agent"]["scope"] == "drives" else r"C:\Projects\MyApp"
    repo = next((x for x in config["agent"]["allowed_roots"] if re.match(r"^[A-Za-z]:[\\/]", x) and len(x) > 3), fallback_repo)
    quoted_repo = "'" + repo.replace("'", "''") + "'"
    prepare = ("python -m codex_tasks --state-dir 'C:\\BLAZAR-Tasks' prepare --repo " + quoted_repo
               + " --task-id 'my-task-001' --prompt-file 'C:\\BLAZAR-Tasks\\task.txt'"
               + (" --write" if codex["write_enabled"] else ""))
    run = ("python -m codex_tasks --state-dir 'C:\\BLAZAR-Tasks' run 'my-task-001' "
           "--codex-bin 'C:\\Tools\\Codex\\codex.exe' --windows-sandbox unelevated") if codex["windows_sandbox"] == "unelevated" else None
    issue = ("python installers/manage_access.py issue --target /home/USER/blazar "
             "--client my-chat --out /absolute/private-exchange/my-chat.token --role " + role)
    lines = ["# Шаблоны команд. Не выполняются мастером.",
             "# Замени USER, каталоги задач/токена и путь native codex.exe своими.",
             "# Подготовь task.txt, новый task-id и чистый Git-проект с коммитом.",
             "", "# Linux: выдать выбранную роль после установки и подтверждения", issue,
             "", "# Windows PowerShell: отдельная задача Codex", prepare]
    lines.append(run if run else "# Запуск НЕ сформирован: elevated требует отдельной подготовки владельцем.")
    lines.extend(["", "# Далее review/diff, тесты и отдельный подтверждённый apply — см. docs/CODEX.md."])
    return {"role": role, "write_enabled": codex["write_enabled"], "windows_sandbox": codex["windows_sandbox"],
            "issue": issue, "prepare": prepare, "run": run, "text": "\n".join(lines) + "\n", "executed": False}


def instructions(config):
    config = validate_config(config)
    mode = {"vps": "Linux VPS", "home": "домашний Linux-сервер", "lan": "локальная сеть"}[config["deployment"]["mode"]]
    names = ", ".join(CLIENTS[c] for c in config["clients"])
    return f"""# Установка BLAZAR: личный маршрут

Вариант: {mode}. ИИ-клиенты: {names}.
Этот файл — инструкция, не свидетельство выполненной установки.

1. Сохрани setup-config.json из мастера рядом с дистрибутивом. Он не содержит ключей и паролей, но содержит выбранные тобой адрес и папки: не публикуй его как общий шаблон.
2. Подготовь сервер. Для VPS или домашнего сервера нужен поддерживаемый Linux. Для облачного чата — публично доступный HTTPS-адрес с действующим сертификатом. Статический IP сам по себе не настраивает HTTPS. В LAN облачные клиенты напрямую недоступны.
3. Нужен Python 3.11 или новее. Для новой локальной установки можно остаться в мастере: сохрани настройки, выбери компонент и новую папку, нажми «Проверить установку», прочитай состав и SHA-256, затем явно подтверди «Установить в новую папку». Для Bridge и Windows Agent мастер создаёт Python-окружение и устанавливает зависимости. Linux Agent использует стандартную библиотеку Python и устанавливается без venv, pip и загрузок. Результат остаётся в журнале; при потере связи обновляй результат, не запускай установку повторно. Альтернатива через терминал — инструкция README. Для Bridge на Linux выполни только проверку: `bash installers/install-server.sh --config setup-config.json --target /home/<user>/blazar` (замени <user> своим именем). На Windows: `powershell -NoProfile -File installers/install-agent.ps1 -Config .\\setup-config.json -Target "$env:LOCALAPPDATA\\Blazar"`. Посмотри результаты. Только после своего подтверждения повтори Linux-команду с `--apply`, Windows-команду с `-Apply`. Это новая пользовательская установка; существующий целевой каталог не перезаписывается. Если нужны права администратора для HTTPS/служб, остановись и выполни этот шаг лично или через RDP/SSH.
4. Подключи Windows Agent по инструкции дистрибутива. Проверь выбранную файловую область: отдельные папки или конкретные физические диски. Агент должен оставаться на 127.0.0.1; его внутренний порт не публикуется в интернет. Новые ключи и токены создаются отдельно для твоей установки, не берутся из чужой. Сопряжение выполняется через installers/pairing.py и защищённый канал по README; токен не вводится в HTML-мастер.
5. Открой docs/CLIENTS.md и инструкцию своего ИИ. Используй свой аккаунт и собственный MCP-адрес. Пароли вводи только в официальном окне провайдера. Не вставляй ключи в этот мастер или в чат. Подтверди права, затем выполни одну безопасную команду, например проверку статуса.
6. Вернись в мастер и нажми «Проверить». HTTPS-проверка оценивает только сеть и сертификат. Затем проверь в ИИ доступность агента, безопасную команду, результат и отзыв доступа. Запиши реальные результаты, прежде чем считать систему принятой.
7. Для следующего изменения снова запусти python -m setup. Мастер загрузит сохранённый план. Обновления: сначала список изменений и резервная копия, затем твоё подтверждение и штатный установщик. Не запускай повторно задание, если исход неизвестен.

Для Linux Agent запусти мастер обычным пользователем на нужном Linux-компьютере, задай отдельные POSIX-папки и порт в разделе «Папки и порт Linux Agent», затем выбери компонент Linux Agent. Подробный маршрут: setup/LINUX-AGENT.md. Вариант через терминал использует отдельный экспорт linux-agent-config.json и installers/install-linux-agent.py. Установка не запускает устройство, службу или SSH. Сопряжение с Bridge выполняется отдельно через `pairing.py import --component server --peer linux`; включение канала требует явного `launch.py --enable-linux-agent` и успешной подписанной проверки здоровья. Сохранённый переключатель Linux сам по себе ничего не включает.

Если что-то не работает: ничего не отключай «для проверки». Сохрани отчёт без личных данных и открой docs/SETUP.md. Повреждённые настройки мастер не перезаписывает.

Важно: один комплект — одна личная инсталляция. Для жены или друга подготовь отдельные учётные данные и явные права. Общего административного токена нет.

## Выбранные права и автоматизация

Роль нового рабочего клиента: `{config['access']['role']}`. Это выбор для отдельной выдачи доступа, не изменение уже выданных ключей.
Файловая область: `{config['agent']['scope']}`; явно выбранные корни: {', '.join(config['agent']['allowed_roots']) or 'пока не выбраны'}.
Linux Agent: отдельные POSIX-папки {', '.join(config['linux_agent']['allowed_roots']) or 'пока не выбраны'}; локальный порт `127.0.0.1:{config['linux_agent']['port']}`.
В режиме drives Windows отдельно проверит физические Basic fixed NTFS-разделы. Это доступ к обычным файлам выбранных дисков по правам пользователя, включая программы и конфигурацию приложений; не административные права и не снятие запретов на секретные файлы. Новые диски сами не добавляются.
Chrome: {'включить после проверки подписи установщиком' if config['automation']['chrome']['enabled'] else 'оставить выключенным'}.
Codex: {'разрешить изменения в отдельной worktree' if config['automation']['codex']['write_enabled'] else 'только чтение'}; Windows mode: `{config['automation']['codex']['windows_sandbox']}`.
Сохранено ≠ применено ≠ проверено в ИИ. Настройки не поднимают права автоматически.

Команды ниже сформированы из выбранных параметров. Замени показанные учебные пути и ID, подготовь файл задания. Значения токенов в команды не включаются.

```text
{command_plan(config)['text']}```
"""


def report(config):
    config = validate_config(config)
    return {"report_version": 1, "wizard_version": VERSION, "configuration_valid": True,
            "deployment_mode": config["deployment"]["mode"], "https_endpoint_entered": bool(config["deployment"]["public_url"]), "agent_scope": config["agent"]["scope"],
            "allowed_roots_count": len(config["agent"]["allowed_roots"]), "clients": config["clients"],
            "linux_agent_requested": config["features"]["am02"], "installed_by_wizard": False,
            "linux_root_count": len(config["linux_agent"]["allowed_roots"]),
            "selected_role": config["access"]["role"], "chrome_requested": config["automation"]["chrome"]["enabled"],
            "codex_write_requested": config["automation"]["codex"]["write_enabled"],
            "windows_sandbox_requested": config["automation"]["codex"]["windows_sandbox"],
            "authentication_tested": False, "provider_e2e_tested": False,
            "privacy": "Личные имена, адреса, пути, токены, пароли и журналы в отчёт не включены."}


class SetupServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, store, *, install_source=None):
        if address[0] != "127.0.0.1":
            raise ValueError("Setup must bind to 127.0.0.1")
        self.store, self.csrf = store, secrets.token_urlsafe(32)
        self.last_check = None
        from .install_controller import InstallController
        self.installation = InstallController(store, source=install_source)
        super().__init__(address, Handler)
        self.origin = f"http://127.0.0.1:{self.server_address[1]}"


class Handler(BaseHTTPRequestHandler):
    server_version = "BLAZAR-Setup"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_message(self, *args):
        pass  # Never log request bodies, credential-like text or personal paths.

    def _headers(self, status, mime="application/json; charset=utf-8", length=0, filename=None):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()

    def _json(self, value, status=200):
        raw = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self._headers(status, length=len(raw))
        self.wfile.write(raw)

    def _guard(self, mutate=False):
        expected = self.server.origin.removeprefix("http://")
        if self.headers.get_all("Host", []) != [expected]:
            raise SetupError("HOST_DENIED", "Открой мастер по локальному адресу, показанному при запуске.", 403)
        origins = self.headers.get_all("Origin", [])
        if (mutate and origins != [self.server.origin]) or (origins and origins != [self.server.origin]):
            raise SetupError("ORIGIN_DENIED", "Запрос разрешён только из локального окна мастера.", 403)
        if mutate and not secrets.compare_digest(self.headers.get("X-Blazar-CSRF", ""), self.server.csrf):
            raise SetupError("CSRF_DENIED", "Обнови страницу мастера и повтори действие.", 403)
        if self.headers.get("Sec-Fetch-Site") in {"cross-site", "same-site"}:
            raise SetupError("SITE_DENIED", "Внешний сайт не может управлять мастером.", 403)

    def _body(self):
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) != 1:
            raise SetupError("BODY_LENGTH", "Неверная длина запроса.", 411)
        try:
            length = int(self.headers["Content-Length"])
        except ValueError:
            raise SetupError("BODY_LENGTH", "Неверная длина запроса.", 400) from None
        if not 0 < length <= MAX_BODY:
            raise SetupError("BODY_TOO_LARGE", "Запрос слишком большой.", 413)
        if self.headers.get_content_type() != "application/json":
            raise SetupError("BODY_TYPE", "Ожидается JSON.", 415)
        try:
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError()
            value = json.loads(raw)
        except (ValueError, UnicodeError, TimeoutError):
            raise SetupError("BODY_JSON", "Не удалось прочитать настройки.", 400) from None
        if not isinstance(value, dict):
            raise SetupError("BODY_JSON", "Ожидается объект настроек.", 400)
        return value

    def do_GET(self):
        try:
            self._guard()
            if self.path == "/api/state":
                config, revision = self.server.store.load()
                task = self.server.installation.latest()
                self._json({"ok": True, "config": config, "revision": revision, "csrf": self.server.csrf,
                            "version": VERSION, "installed": bool(task and revision
                                and task["config_revision"] == revision and task["phase"] in {"created", "recovered"}),
                            "installation": {"capabilities": self.server.installation.capabilities(), "task": task}})
                return
            assets = {"/": ("index.html", "text/html; charset=utf-8"), "/index.html": ("index.html", "text/html; charset=utf-8"),
                      "/app.js": ("app.js", "text/javascript; charset=utf-8"), "/style.css": ("style.css", "text/css; charset=utf-8")}
            if self.path not in assets:
                raise SetupError("NOT_FOUND", "Страница не найдена.", 404)
            filename, mime = assets[self.path]
            raw = (ASSETS / filename).read_bytes()
            self._headers(200, mime, len(raw))
            self.wfile.write(raw)
        except SetupError as error:
            self._json(error.payload(), error.status)
        except InstallError as error:
            self._json(SetupError(error.code, error.message, 409).payload(), 409)
        except (OSError, ValueError):
            self._json(SetupError("STATE_ERROR", "Не удалось открыть мастер или настройки. Файлы не изменены.", 500).payload(), 500)

    def do_POST(self):
        try:
            self._guard(mutate=True)
            body = self._body()
            if self.path == "/api/install/preflight":
                if set(body) != {"component", "target", "expected_revision"}:
                    raise SetupError("BODY_KEYS", "Нужны компонент, новая папка и версия сохранённых настроек.")
                self._json(self.server.installation.prepare(body["component"], body["target"], body["expected_revision"]))
            elif self.path == "/api/install/apply":
                if set(body) != {"task_id", "preview_hash", "expected_revision", "confirmation"}:
                    raise SetupError("BODY_KEYS", "Подтверди конкретную предварительную проверку.")
                self._json(self.server.installation.apply(body["task_id"], body["preview_hash"], body["expected_revision"], body["confirmation"]), 202)
            elif self.path in {"/api/install/status", "/api/install/inspect"}:
                if set(body) != {"task_id"}:
                    raise SetupError("BODY_KEYS", "Нужен только номер известной установки.")
                action = self.server.installation.status if self.path.endswith("/status") else self.server.installation.inspect
                self._json(action(body["task_id"]))
            elif self.path == "/api/save":
                if set(body) != {"config", "expected_revision"}:
                    raise SetupError("BODY_KEYS", "Нужны настройки и ожидаемая версия.")
                self._json(self.server.store.save(body["config"], body["expected_revision"]))
            elif self.path == "/api/validate":
                if set(body) != {"config"}:
                    raise SetupError("BODY_KEYS", "Нужны только настройки.")
                self._json({"ok": True, "config": validate_config(body["config"])})
            elif self.path == "/api/commands":
                if set(body) != {"config"}:
                    raise SetupError("BODY_KEYS", "Нужны только настройки.")
                self._json({"ok": True, "commands": command_plan(body["config"])})
            elif self.path == "/api/check":
                if set(body) != {"config", "probe_endpoint"} or type(body["probe_endpoint"]) is not bool:
                    raise SetupError("BODY_KEYS", "Нужно явно выбрать, проверять ли сеть.")
                config = validate_config(body["config"])
                result = check_config(config, body["probe_endpoint"])
                self.server.last_check = (hashlib.sha256(_encode(config)).hexdigest(), {
                    "checked_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "network_requested": body["probe_endpoint"], "checks": result["checks"]})
                self._json(result)
            elif self.path == "/api/export":
                if set(body) != {"config", "kind"}:
                    raise SetupError("BODY_KEYS", "Выбери вид экспорта.")
                config = validate_config(body["config"])
                kind = body["kind"]
                if kind == "config":
                    raw, filename, mime = _encode(config), "setup-config.json", "application/json; charset=utf-8"
                elif kind == "linux-config":
                    raw, filename, mime = _encode(config["linux_agent"]), "linux-agent-config.json", "application/json; charset=utf-8"
                elif kind == "instructions":
                    raw, filename, mime = instructions(config).encode("utf-8"), "BLAZAR-next-steps.md", "text/markdown; charset=utf-8"
                elif kind == "report":
                    value = report(config)
                    value["last_install"] = self.server.installation.safe_report(config)
                    value["installed_by_wizard"] = bool(value["last_install"]
                        and value["last_install"]["matches_current_config"]
                        and value["last_install"]["phase"] in {"created", "recovered"})
                    last = self.server.last_check
                    value["last_check"] = last[1] if last and last[0] == hashlib.sha256(_encode(config)).hexdigest() else None
                    raw, filename, mime = _encode(value), "BLAZAR-safe-report.json", "application/json; charset=utf-8"
                else:
                    raise SetupError("EXPORT_KIND", "Неизвестный вид экспорта.")
                self._headers(200, mime, len(raw), filename)
                self.wfile.write(raw)
            else:
                raise SetupError("NOT_FOUND", "Действие не найдено.", 404)
        except SetupError as error:
            self._json(error.payload(), error.status)
        except InstallError as error:
            self._json(SetupError(error.code, error.message, 409).payload(), 409)
        except (OSError, ValueError, TypeError):
            self._json(SetupError("STATE_ERROR", "Операция не завершена. Проверь каталог настроек; рабочие службы не изменялись.", 500).payload(), 500)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Локальный мастер BLAZAR. Новая установка — только после preflight и подтверждения; службы не меняются.")
    parser.add_argument("--state-dir", type=Path, default=Path.home() / ".blazar" / "setup")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)
    if sys.version_info < (3, 11):
        parser.error("Нужен Python 3.11 или новее.")
    if not 0 <= args.port <= 65535:
        parser.error("Порт должен быть числом от 0 до 65535.")
    try:
        store = ConfigStore(args.state_dir)
        httpd = SetupServer(("127.0.0.1", args.port), store)
    except (OSError, SetupError) as error:
        parser.error(error.message if isinstance(error, SetupError) else "Не удалось открыть каталог или порт. Выбери --state-dir / --port.")
    print(f"BLAZAR Setup {VERSION}: {httpd.origin}", flush=True)
    print("Только локальное окно. Службы не меняются. Остановка: Ctrl+C.", flush=True)
    if not args.no_browser:
        webbrowser.open(httpd.origin)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
