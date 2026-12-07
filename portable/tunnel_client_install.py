"""Opt-in installer for OpenAI's official tunnel-client release.

Does not execute the downloaded binary, touch existing tunnel profiles,
register services, ask for keys, or change system PATH. Downloads begin ONLY
after a CSRF-protected POST with explicit owner confirmation.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import tempfile
import urllib.parse
import urllib.request
import zipfile

OFFICIAL_DOCS = "https://developers.openai.com/api/docs/guides/secure-mcp-tunnels"
OFFICIAL_RELEASE = "https://github.com/openai/tunnel-client/releases/latest"
API_RELEASE = "https://api.github.com/repos/openai/tunnel-client/releases/latest"
RELEASE_PREFIX = "https://github.com/openai/tunnel-client/releases/download/"
MAX_ARCHIVE_BYTES = 90 * 1024 * 1024
MAX_MANIFEST_BYTES = 128 * 1024
MAX_UNCOMPRESSED_BYTES = 240 * 1024 * 1024
MAX_FILES = 80
CONFIRM_INSTALL = "install-official-tunnel-client"
TAG_PATTERN = re.compile(r"v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\Z")
HASH_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
ALLOWED_REDIRECT_HOSTS = frozenset({
    "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com",
    "api.github.com",
})


class TunnelClientInstallError(ValueError):
    """User-actionable error with no credentials or untrusted URLs."""


def supported_target(system: str | None = None, machine: str | None = None) -> str | None:
    system = system or platform.system()
    machine = (machine or platform.machine()).lower()
    arch = "amd64" if machine in {"amd64", "x86_64"} else (
        "arm64" if machine in {"arm64", "aarch64"} else None)
    if system not in {"Windows", "Linux"} or arch is None:
        return None
    return system.lower() + "-" + arch


def _safe_parents(path: Path) -> None:
    # Refuse symlink/reparse traversal for any existing parent.
    for p in (path, *path.parents):
        if p.is_symlink() or (p.exists() and
                getattr(p.lstat(), "st_file_attributes", 0) &
                getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
            raise TunnelClientInstallError("Папка установки содержит ссылку. Выбери обычную пользовательскую папку.")


def _installation_root(config: Path) -> Path:
    return config.absolute().parent / "tools" / "tunnel-client"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _download(url: str, limit: int, *, opener=None) -> bytes:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_REDIRECT_HOSTS:
        raise TunnelClientInstallError("Источник загрузки не принадлежит OpenAI/GitHub.")
    request = urllib.request.Request(url, headers={
        "User-Agent": "BLAZAR-Portable-tunnel-installer/1",
        "Accept": "application/vnd.github+json" if parsed.hostname == "api.github.com"
                  else "application/octet-stream",
    })
    fetch = opener or urllib.request.urlopen
    try:
        with fetch(request, timeout=30) as response:
            final = urllib.parse.urlsplit(response.geturl())
            if final.scheme != "https" or final.hostname not in ALLOWED_REDIRECT_HOSTS:
                raise TunnelClientInstallError("Загрузка перенаправлена на незнакомый сайт.")
            size = 0
            chunks: list[bytes] = []
            while True:
                block = response.read(1024 * 1024)
                if not block:
                    break
                size += len(block)
                if size > limit:
                    raise TunnelClientInstallError("Официальный файл больше допустимого размера.")
                chunks.append(block)
            return b"".join(chunks)
    except TunnelClientInstallError:
        raise
    except (OSError, TimeoutError, ValueError) as exc:
        raise TunnelClientInstallError(
            "Не удалось скачать официальный компонент. Проверь интернет или открой ссылку на релизы OpenAI."
        ) from exc


def _release_manifest(*, opener=None) -> tuple[str, dict, dict]:
    try:
        release = json.loads(_download(API_RELEASE, MAX_MANIFEST_BYTES, opener=opener))
        tag = release["tag_name"]
        if not isinstance(tag, str) or not TAG_PATTERN.fullmatch(tag) or (
            release.get("draft") or release.get("prerelease")):
            raise TunnelClientInstallError("Официальный релиз не прошёл проверку версии.")
        assets = release["assets"]
        if not isinstance(assets, list):
            raise TunnelClientInstallError("Нет списка файлов официального релиза.")
        by_name = {}
        for a in assets:
            if isinstance(a, dict) and isinstance(a.get("name"), str):
                if a["name"] in by_name:
                    raise TunnelClientInstallError("Найдены повторяющиеся файлы релиза.")
                by_name[a["name"]] = a
        sums = by_name["SHA256SUMS.txt"]
        return tag, by_name, sums
    except (TypeError, KeyError, json.JSONDecodeError) as exc:
        raise TunnelClientInstallError("Не удалось проверить метаданные официального релиза.") from exc


def _asset_url(asset: dict, tag: str) -> str:
    name = asset["name"]
    url = asset.get("browser_download_url")
    if url != RELEASE_PREFIX + tag + "/" + name:
        raise TunnelClientInstallError("Адрес файла официального релиза не совпадает с GitHub.")
    return url


def _asset_digest(asset: dict) -> str:
    raw = asset.get("digest")
    if not isinstance(raw, str) or not raw.startswith("sha256:"):
        raise TunnelClientInstallError("GitHub не сообщил SHA-256 файла.")
    digest = raw.removeprefix("sha256:").lower()
    if not HASH_PATTERN.fullmatch(digest):
        raise TunnelClientInstallError("Некорректная SHA-256 в метаданных GitHub.")
    return digest


def _manifest_hash(sums: bytes, filename: str) -> str:
    matches = []
    try:
        for line in sums.decode("utf-8").splitlines():
            if "  " not in line:
                continue
            digest, name = line.split("  ", 1)
            if name == filename and HASH_PATTERN.fullmatch(digest.lower()):
                matches.append(digest.lower())
    except UnicodeError as exc:
        raise TunnelClientInstallError("Неверный формат SHA256SUMS.txt.") from exc
    if len(matches) != 1:
        raise TunnelClientInstallError("Проверочная сумма нужного архива отсутствует или повторяется.")
    return matches[0]


def _archive_members(blob: bytes, *, system: str) -> dict[str, bytes]:
    import io
    found: dict[str, bytes] = {}
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as arc:
            info = arc.infolist()
            if len(info) > MAX_FILES:
                raise TunnelClientInstallError("Слишком много файлов в официальном ZIP.")
            for member in info:
                name = member.filename
                path = PurePosixPath(name)
                if (not name or name.startswith("/") or "\\" in name or
                    len(path.parts) != 1 or name in {".", ".."} or
                    member.is_dir() or member.flag_bits & 1 or name in found):
                    raise TunnelClientInstallError("ZIP содержит недопустимый путь или повтор.")
                mode = member.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise TunnelClientInstallError("ZIP содержит ссылку вместо файла.")
                total += member.file_size
                if total > MAX_UNCOMPRESSED_BYTES or member.file_size > 100 * 1024 * 1024:
                    raise TunnelClientInstallError("ZIP содержит слишком большие файлы.")
                data = arc.read(member)
                if len(data) != member.file_size:
                    raise TunnelClientInstallError("Повреждён файл внутри ZIP.")
                found[name] = data
    except (zipfile.BadZipFile, RuntimeError) as exc:
        raise TunnelClientInstallError("Архив повреждён или имеет неожиданный формат.") from exc

    executable = "tunnel-client.exe" if system == "Windows" else "tunnel-client"
    if executable not in found or "LICENSE" not in found or "NOTICE" not in found:
        raise TunnelClientInstallError("В архиве отсутствуют программа или лицензия OpenAI.")
    return found


def _managed_status_at(root: Path, *, system: str, machine: str, scope: str) -> dict | None:
    if not root.exists():
        return None
    _safe_parents(root)
    target = supported_target(system, machine)
    if target is None:
        return None
    # Prefer newest local valid version, no network request and no execution.
    versions = sorted(root.glob("v*-" + target), reverse=True)
    for folder in versions:
        try:
            _safe_parents(folder)
            receipt = json.loads((folder / "blazar-install-receipt.json").read_text(encoding="utf-8"))
            exe = folder / ("tunnel-client.exe" if system == "Windows" else "tunnel-client")
            files = receipt.get("files", {})
            if (not exe.is_file() or exe.is_symlink() or receipt.get("target") != target or
                receipt.get("tag") not in folder.name or
                _sha(exe.read_bytes()) != receipt.get("exe_sha256") or
                not isinstance(files, dict) or not files):
                continue
            if any(not isinstance(name,str) or not isinstance(digest,str) or
                   name.startswith(".") or "/" in name or "\\" in name or
                   not (folder/name).is_file() or (folder/name).is_symlink() or
                   _sha((folder/name).read_bytes()) != digest for name,digest in files.items()):
                continue
            return {"state": "MANAGED", "installed": True, "client_path": str(exe),
                    "version": receipt["tag"], "source": "official_github_verified",
                    "scope": scope}
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return None


def _managed_status(config: Path, *, system: str, machine: str) -> dict | None:
    return _managed_status_at(_installation_root(config),system=system,machine=machine,scope="user")


def _system_install_root() -> Path:
    if os.name != "nt":
        raise TunnelClientInstallError("Для системной установки требуется Windows.")
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r"SOFTWARE\Microsoft\Windows\CurrentVersion") as key:
        program_files = winreg.QueryValueEx(key,"ProgramFilesDir")[0]
    root=Path(program_files)
    if not root.is_absolute() or str(root).startswith("\\\\"):
        raise TunnelClientInstallError("Невозможно безопасно определить Program Files.")
    return root/"BLAZAR"/"TunnelClient"


def system_install_status(*, system: str | None = None, machine: str | None = None,
                          root: Path | None = None) -> dict:
    system=system or platform.system()
    machine=machine or platform.machine()
    if system != "Windows" or supported_target(system,machine) is None:
        return {"state":"UNSUPPORTED","installed":False,"scope":"system"}
    folder=root if root is not None else _system_install_root()
    result=_managed_status_at(folder,system=system,machine=machine,scope="system")
    return result or {"state":"MISSING","installed":False,"scope":"system"}


def tunnel_client_status(config: Path, *, system: str | None = None,
                         machine: str | None = None, path_lookup=None) -> dict:
    system = system or platform.system()
    machine = machine or platform.machine()
    supported = supported_target(system, machine)
    existing = _managed_status(config, system=system, machine=machine)
    if existing is None and system == "Windows":
        try:
            verified_system=system_install_status(system=system,machine=machine)
            existing=verified_system if verified_system["installed"] else None
        except (OSError,TunnelClientInstallError):
            existing=None
    if existing is None:
        which = path_lookup if path_lookup is not None else shutil.which
        binary = which("tunnel-client.exe" if system == "Windows" else "tunnel-client")
        if binary:
            existing = {"state": "PATH", "installed": True, "client_path": binary,
                        "version": "existing", "source": "system_path_unverified",
                        "scope":"existing"}
    if existing is None:
        existing = {"state": "MISSING" if supported else "UNSUPPORTED",
                    "installed": False, "client_path": None,
                    "version": None, "source": None, "scope":"user"}
    return {**existing, "platform_supported": bool(supported),
            "can_install": supported is not None and not existing["installed"],
            "official_download": OFFICIAL_RELEASE,
            "official_guide": OFFICIAL_DOCS,
            "action": "USE_EXISTING" if existing["installed"] else
                      ("INSTALL" if supported else "OPEN_MANUAL")}


def install_tunnel_client(
    config: Path, confirmation: object, *, system: str | None = None,
    machine: str | None = None, opener=None, path_lookup=None,
) -> dict:
    if confirmation != CONFIRM_INSTALL:
        raise TunnelClientInstallError("Нажми «Установить» и подтверди загрузку компонента OpenAI.")
    system = system or platform.system()
    machine = machine or platform.machine()
    target = supported_target(system, machine)
    if target is None:
        raise TunnelClientInstallError("Автоматическая установка для этой системы недоступна. Открой официальный сайт OpenAI.")
    existing = tunnel_client_status(config, system=system, machine=machine, path_lookup=path_lookup)
    if existing["installed"]:
        return {**existing, "changed": False}
    root = _installation_root(config)
    return _install_verified_release(root, system=system, machine=machine, opener=opener,
                                     scope="user")


def _install_verified_release(root: Path, *, system: str, machine: str,
                              opener=None, scope: str) -> dict:
    if scope not in {"user","system"}:
        raise TunnelClientInstallError("Неверная область установки.")
    if supported_target(system,machine) is None:
        raise TunnelClientInstallError("Нет официальной сборки для этой платформы.")
    _safe_parents(root)
    target=supported_target(system,machine)
    tag, assets, sums_meta = _release_manifest(opener=opener)
    asset_name = f"tunnel-client-{tag}-{target}.zip"
    if asset_name not in assets:
        raise TunnelClientInstallError("Для этой системы нет официальной сборки tunnel-client.")
    asset = assets[asset_name]
    sums_data = _download(_asset_url(sums_meta, tag), MAX_MANIFEST_BYTES, opener=opener)
    if _sha(sums_data) != _asset_digest(sums_meta):
        raise TunnelClientInstallError("Контрольная сумма SHA256SUMS.txt не совпала.")
    expected = _asset_digest(asset)
    if _manifest_hash(sums_data, asset_name) != expected:
        raise TunnelClientInstallError("GitHub и SHA256SUMS.txt сообщают разные суммы.")
    blob = _download(_asset_url(asset, tag), MAX_ARCHIVE_BYTES, opener=opener)
    if _sha(blob) != expected:
        raise TunnelClientInstallError("Контрольная сумма tunnel-client не совпала. Ничего не установлено.")
    members = _archive_members(blob, system=system)
    exe_name = "tunnel-client.exe" if system == "Windows" else "tunnel-client"
    exe_digest = _sha(members[exe_name])
    _safe_parents(root)
    root.mkdir(parents=True, exist_ok=True)
    final = root / (tag + "-" + target)
    if final.exists() or final.is_symlink():
        raise TunnelClientInstallError("Папка этой версии уже существует. Проверь установку; перезапись отключена.")
    with tempfile.TemporaryDirectory(prefix=".install-", dir=root) as tmp:
        stage = Path(tmp) / "complete"
        stage.mkdir()
        for filename, data in members.items():
            dest = stage / filename
            with dest.open("xb") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
            if system != "Windows" and filename in {"tunnel-client", "cloudflared"}:
                dest.chmod(0o700)
        receipt = {"tag": tag, "target": target, "asset": asset_name,
                   "archive_sha256": expected, "exe_sha256": exe_digest,
                   "files": {name: _sha(data) for name,data in members.items()},
                   "source": "https://github.com/openai/tunnel-client"}
        with (stage / "blazar-install-receipt.json").open("x", encoding="utf-8") as file:
            json.dump(receipt, file, sort_keys=True)
            file.flush()
            os.fsync(file.fileno())
        if final.exists():
            raise TunnelClientInstallError("Появилась другая установка. Ничего не перезаписываем.")
        stage.rename(final)
    return {"state": "MANAGED", "installed": True,
            "client_path": str(final / exe_name), "version": tag, "scope":scope,
            "source": "official_github_verified", "changed": True,
            "can_install": False, "action": "USE_EXISTING",
            "official_download": OFFICIAL_RELEASE}


def system_install_worker(*, opener=None, root: Path | None = None,
                          is_admin=None, system: str | None = None,
                          machine: str | None = None) -> dict:
    """Fixed privileged operation, never accepts a destination from browser/CLI."""
    system=system or platform.system()
    machine=machine or platform.machine()
    if system != "Windows":
        raise TunnelClientInstallError("Только Windows.")
    if is_admin is None:
        import ctypes
        is_admin=bool(ctypes.windll.shell32.IsUserAnAdmin())
    if not is_admin:
        raise TunnelClientInstallError("Системная установка требует подтверждения Windows UAC.")
    location=root if root is not None else _system_install_root()
    current=system_install_status(system=system,machine=machine,root=location)
    if current["installed"]:
        return {**current, "changed":False}
    return _install_verified_release(location,system=system,machine=machine,
                                     opener=opener,scope="system")
