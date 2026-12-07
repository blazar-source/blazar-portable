"""Generate/import one per-installation agent token, never display its value."""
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
from installers.safe_files import InstallError, absolute_path, cli_error, installed_target, private_new_file, read_regular


def token_bytes(path):
    try:
        raw = read_regular(path, 1024, private=True).decode("ascii").strip()
    except (UnicodeError, OSError):
        raise InstallError("TOKEN_FILE_INVALID", "Не удалось прочитать приватный файл сопряжения.") from None
    if not re.fullmatch(r"[A-Za-z0-9_-]{43,256}", raw):
        raise InstallError("TOKEN_FORMAT", "Неверный формат токена. Используй generate этого установщика.")
    return raw.encode("ascii")


def generate(out):
    out = absolute_path(out)
    raw = secrets.token_urlsafe(48).encode("ascii")
    private_new_file(out, raw + b"\n")
    return {"ok": True, "operation": "generated", "file": str(out), "fingerprint_sha256": hashlib.sha256(raw).hexdigest(),
            "message": "Значение не выводится. Передай файл только защищённым каналом; не включай в bundle или GitHub."}


def import_token(target, component, source, peer="windows"):
    if peer not in {"windows", "linux"} or (peer == "linux" and component != "server"):
        raise InstallError("PAIRING_PEER_INVALID", "Linux peer импортируется только в Linux Bridge; Linux Agent принимает pairing при своей новой установке.")
    target, _ = installed_target(target, component)
    source = absolute_path(source)
    destination = target / ("bridge/secrets/am02.token" if peer == "linux" else
                            "bridge/secrets/agent.token" if component == "server" else "agents/windows/token.txt")
    if source == destination:
        raise InstallError("TOKEN_OVERLAP", "Входной и выходной файлы должны различаться.")
    raw = token_bytes(source)
    private_new_file(destination, raw + b"\n")
    return {"ok": True, "operation": "imported", "component": component, "peer": peer, "file": str(destination),
            "fingerprint_sha256": hashlib.sha256(raw).hexdigest(), "live_verified": False,
            "message": "Файл сопряжения установлен без перезапуска. Проверь совпадение fingerprint на обеих сторонах и защищённый канал."}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Agent pairing: explicit private file operations; secrets are never printed.")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("generate"); create.add_argument("--out", type=Path, required=True)
    imp = commands.add_parser("import"); imp.add_argument("--target", type=Path, required=True); imp.add_argument("--component", choices=["server", "agent"], required=True); imp.add_argument("--from", dest="source", type=Path, required=True)
    imp.add_argument("--peer", choices=["windows", "linux"], default="windows", help="server pairing peer; does not enable or start the peer")
    args = parser.parse_args(argv)
    try:
        value = generate(args.out) if args.command == "generate" else import_token(args.target, args.component, args.source, args.peer)
        print(json.dumps(value, ensure_ascii=False, indent=2))
        return 0
    except Exception as error:
        return cli_error(error)


if __name__ == "__main__":
    raise SystemExit(main())
