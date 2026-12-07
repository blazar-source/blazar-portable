"""Issue/revoke independent client credentials. Registry stores hashes only."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import secrets
import sys

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from installers.safe_files import (InstallError, absolute_path, atomic_json, cli_error,
    exclusive_lock, installed_target, is_inside, private_new_file, read_regular)


def registry_path(target):
    target, _ = installed_target(target, "server")
    return target, target / "bridge/secrets/clients.json"


def read_registry(path):
    try:
        raw = read_regular(path)
        value = json.loads(raw)
    except (ValueError, OSError):
        raise InstallError("REGISTRY_INVALID", "Реестр доступа повреждён или отсутствует. Он не будет заменён пустым.") from None
    if not isinstance(value, dict) or set(value) != {"version", "clients"} or type(value["version"]) is not int or value["version"] != 1 or not isinstance(value["clients"], list) or len(value["clients"]) > 100:
        raise InstallError("REGISTRY_INVALID", "Неизвестный формат реестра доступа.")
    seen, seen_hashes = set(), set()
    for record in value["clients"]:
        if not isinstance(record, dict) or set(record) != {"id", "role", "enabled", "token_sha256"}:
            raise InstallError("REGISTRY_INVALID", "Неизвестная запись в реестре.")
        client = record["id"]
        if not isinstance(client, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", client) or client in seen or not isinstance(record["role"], str) or record["role"] not in {"viewer", "operator"} or type(record["enabled"]) is not bool or not isinstance(record["token_sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", record["token_sha256"]):
            raise InstallError("REGISTRY_INVALID", "Некорректная запись или повтор клиента в реестре.")
        seen.add(client)
        if record["token_sha256"] in seen_hashes:
            raise InstallError("REGISTRY_INVALID", "Повтор токена в реестре доступа. Выдай отдельный токен каждому клиенту.")
        seen_hashes.add(record["token_sha256"])
    return value, hashlib.sha256(raw).hexdigest()


def issue(target, client, out, role="viewer"):
    if not isinstance(client, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", client):
        raise InstallError("CLIENT_ID_INVALID", "Имя клиента: латинские строчные буквы, цифры, дефис или подчёркивание, до 64 символов.")
    if role not in {"viewer", "operator"}:
        raise InstallError("ROLE_INVALID", "Допустимы только viewer и operator; по умолчанию viewer.")
    target, registry = registry_path(target)
    out = absolute_path(out)
    if is_inside(out, target) or out == registry or out == registry.with_suffix(".lock"):
        raise InstallError("TOKEN_OVERLAP", "Файл выдачи токена должен находиться отдельно от каталога установки и реестра.")
    if out.exists():
        raise InstallError("FILE_EXISTS", "Файл токена уже существует и не перезаписывается.")
    with exclusive_lock(registry.with_suffix(".lock")):
        value, revision = read_registry(registry)
        if len(value["clients"]) >= 100:
            raise InstallError("CLIENT_LIMIT", "Достигнут предел 100 клиентских записей.")
        if any(record["id"] == client for record in value["clients"]):
            raise InstallError("CLIENT_EXISTS", "Такой ID уже существует. Для смены токена отзови старый доступ и создай новый ID; скрытой ротации нет.")
        raw = secrets.token_urlsafe(48).encode("ascii")
        fingerprint = hashlib.sha256(raw).hexdigest()
        private_new_file(out, raw + b"\n")
        value["clients"].append({"id": client, "role": role, "enabled": True, "token_sha256": fingerprint})
        try:
            atomic_json(registry, value, revision)
        except Exception:
            raise InstallError("ISSUE_INCOMPLETE", "Реестр не подтверждён; приватный файл сохранён, но токен нельзя считать выданным. Проверь list и не повторяй выдачу вслепую.", token_file=str(out)) from None
    return {"ok": True, "operation": "issued", "client": client, "role": role, "file": str(out),
            "fingerprint_sha256": fingerprint, "message": "Значение токена не выводится. Настрой его в официальном клиенте; не отправляй в чат и не публикуй."}


def revoke(target, client):
    _, registry = registry_path(target)
    with exclusive_lock(registry.with_suffix(".lock")):
        value, revision = read_registry(registry)
        record = next((item for item in value["clients"] if item["id"] == client), None)
        if record is None:
            raise InstallError("CLIENT_NOT_FOUND", "Клиент не найден. Другие записи не изменены.")
        changed = record["enabled"]
        if changed:
            record["enabled"] = False
            atomic_json(registry, value, revision)
    return {"ok": True, "operation": "revoked", "client": client, "changed": changed,
            "message": "Следующий HTTP-запрос с этим токеном будет отклонён. Уже выполняющаяся операция автоматически не отменяется."}


def list_access(target):
    _, registry = registry_path(target)
    value, _ = read_registry(registry)
    return {"ok": True, "clients": [{"id": c["id"], "role": c["role"], "enabled": c["enabled"], "fingerprint": c["token_sha256"][:16]} for c in value["clients"]]}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Manage per-client BLAZAR access; viewer by default, hashes in registry.")
    commands = parser.add_subparsers(dest="command", required=True)
    new = commands.add_parser("issue"); new.add_argument("--target", type=Path, required=True); new.add_argument("--client", required=True); new.add_argument("--out", type=Path, required=True); new.add_argument("--role", choices=["viewer", "operator"], default="viewer")
    rem = commands.add_parser("revoke"); rem.add_argument("--target", type=Path, required=True); rem.add_argument("--client", required=True)
    ls = commands.add_parser("list"); ls.add_argument("--target", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        value = issue(args.target, args.client, args.out, args.role) if args.command == "issue" else revoke(args.target, args.client) if args.command == "revoke" else list_access(args.target)
        print(json.dumps(value, ensure_ascii=False, indent=2))
        return 0
    except Exception as error:
        return cli_error(error)


if __name__ == "__main__":
    raise SystemExit(main())
