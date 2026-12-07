"""Launch only known entry points; no arbitrary command or privileged service."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from installers.safe_files import InstallError, cli_error, installed_target, no_links, read_regular


def check_agent_settings(python, agent_directory, env):
    """Validate actual runtime roots without importing side-effectful agent.py."""
    source = ("import pathlib,sys; sys.path.insert(0,sys.argv[1]); "
              "from agent_settings import load_settings; "
              "load_settings(pathlib.Path(sys.argv[1]))")
    result = subprocess.run([str(python), "-I", "-c", source, str(agent_directory)],
                            capture_output=True, timeout=30, env=env, creationflags=0x08000000 if os.name == "nt" else 0)
    if result.returncode:
        raise InstallError("AGENT_SETTINGS_INVALID", "Agent настройки или файловая область недоступны. Проверь scope/allowed_roots: для drives нужны физические Basic fixed NTFS-диски и доступ к Windows Storage/CIM. Запуск остановлен; права и ACL не изменялись.")


def check_linux_connection(root, config):
    """Explicit opt-in checks the intended signed peer without changing it."""
    from agents.linux.storage import StateDirectory
    from bridge.server.agent_channel import AgentChannelClient, ChannelError
    endpoint = "http://127.0.0.1:" + str(config["linux_agent"]["port"])
    try:
        with StateDirectory(root / "bridge/secrets") as state:
            token = state.read("am02.token", 1024).decode("ascii").strip()
        response = AgentChannelClient(token).request_json(endpoint + "/health", timeout=5)
        if response.get("ok") is not True or response.get("agent") != "blazar-linux-agent":
            raise ValueError("wrong peer")
    except (OSError, ValueError, UnicodeError, ChannelError):
        raise InstallError("LINUX_PEER_UNVERIFIED", "Linux Agent не подтверждён. Проверь приватный pairing-файл, разрешённый loopback-туннель и подписанный health. Узел не запускается автоматически.") from None
    return endpoint


def launch(root, check=False, enable_linux_agent=False):
    from setup.server import validate_config
    root, metadata = installed_target(root)
    config = validate_config(json.loads(read_regular(root / "setup-config.json")))
    component = metadata["component"]
    linux_endpoint = None
    if enable_linux_agent:
        if component != "server" or not config["features"]["am02"]:
            raise InstallError("LINUX_ENABLE_NOT_REQUESTED", "Включение Linux Agent допустимо только для Bridge с явно сохранённым запросом Linux Agent.")
        linux_endpoint = check_linux_connection(root, config)
    python = root / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    # Python venv executables can intentionally be symlinks on Linux. The venv
    # directory itself and installation remain no-link; interpreter import is tested.
    no_links(root / ".venv")
    if not python.is_file():
        raise InstallError("DEPENDENCIES_MISSING", "Python-окружение не подготовлено. Copy-only сборка не готова к запуску; смотри installers/README.md.")
    with tempfile.TemporaryDirectory(prefix="blazar-launch-check-") as temporary:
        probe_env = os.environ.copy()
        probe_env.update({"BLAZAR_HOME": temporary, "BLAZAR_AM02_ENABLED": "0", "BLAZAR_AGENT_URL": config["agent"]["url"], "BLAZAR_STDIO_ROLE": "viewer"})
        probe_env.pop("BLAZAR_VPN_HOST", None)
        if component == "server":
            modules = "import sys; sys.path.insert(0,sys.argv[1]); import mcp, uvicorn; import server"
            probe = [str(python), "-I", "-c", modules, str(root / "bridge/server")]
        else:
            # Importing agent starts its token handling and watchdog: do not do it.
            modules = "import pathlib,sys; sys.path.insert(0,sys.argv[1]); import winpty,PIL; [compile(p.read_bytes(),str(p),'exec') for p in pathlib.Path(sys.argv[1]).glob('*.py')]"
            probe = [str(python), "-I", "-c", modules, str(root / "agents/windows")]
        result = subprocess.run(probe, capture_output=True, timeout=30, env=probe_env, creationflags=0x08000000 if os.name == "nt" else 0)
        if not result.returncode and component == "agent":
            check_agent_settings(python, root / "agents/windows", probe_env)
    if result.returncode:
        raise InstallError("DEPENDENCIES_MISSING", "Импорт зависимостей/серверного ядра или компиляция Agent не прошли. См. requirements и инструкцию; ready не выставлен.")
    if component == "agent":
        if os.name != "nt":
            raise InstallError("WRONG_OS", "Windows Agent запускается только на Windows.")
        token = root / "agents/windows/token.txt"
        if not token.is_file():
            raise InstallError("PAIRING_REQUIRED", "Сначала выполни pairing: новый Agent не подключён.")
        no_links(token)
        from installers.pairing import token_bytes
        token_bytes(token)  # Validate private pairing file without printing it.
        command = [str(python), "-u", str(root / "agents/windows/agent.py")]
        cwd = root / "agents/windows"
    else:
        registry = root / "bridge/secrets/clients.json"
        no_links(registry)
        if not registry.is_file():
            raise InstallError("ACCESS_REGISTRY_MISSING", "Отсутствует закрытый реестр клиентов. Без него сервер не запускается.")
        command = [str(python), "-u", str(root / "bridge/server/gateway.py"), "--port", str(config["deployment"]["port"]), "--clients-file", str(registry)]
        if config["deployment"]["public_url"]:
            command += ["--public-url", config["deployment"]["public_url"]]
        cwd = root / "bridge/server"
    if check:
        return {"ok": True, "dependency_import_probe": True, "component": component,
                "original_dependency_state": metadata["dependency_state"], "live_verified": False,
                "linux_agent_enabled": False, "linux_agent_connection_verified": linux_endpoint is not None,
                "message": "Проверены локальные зависимости и ядро. Настройки Agent и существование рабочих папок проверены отдельно без импорта agent.py; серверный импорт выполнен с временным BLAZAR_HOME. " +
                ("По явному запросу проверен подписанный health уже доступного Linux Agent через loopback. Службы и устройства не запускались."
                 if linux_endpoint is not None else "Службы не запускались; сетевое подключение к Agent не выполнялось.")}
    env = os.environ.copy()
    env["BLAZAR_HOME"] = str(root / "bridge")
    env["BLAZAR_AGENT_URL"] = config["agent"]["url"]
    env["BLAZAR_STDIO_ROLE"] = "viewer"
    # A new instance must not silently inherit personal infrastructure options.
    env["BLAZAR_AM02_ENABLED"] = "1" if linux_endpoint is not None else "0"
    for key in ("BLAZAR_AM02_URL", "BLAZAR_AM02_CWD", "BLAZAR_VPN_HOST"):
        env.pop(key, None)
    if linux_endpoint is not None:
        env["BLAZAR_AM02_URL"] = linux_endpoint
        if config["linux_agent"]["allowed_roots"]:
            env["BLAZAR_AM02_CWD"] = config["linux_agent"]["allowed_roots"][0]
    if config["agent"]["allowed_roots"]:
        env["BLAZAR_WINDOWS_CWD"] = config["agent"]["allowed_roots"][0]
    else:
        env.pop("BLAZAR_WINDOWS_CWD", None)
    os.chdir(cwd)
    os.execve(str(python), command, env)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Start the installed BLAZAR component manually, or check imports only.")
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--enable-linux-agent", action="store_true", help="explicitly verify and enable the separately paired Linux Agent; never starts a device")
    args = parser.parse_args(argv)
    try:
        result = launch(args.root, args.check, args.enable_linux_agent)
        if result is not None: print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except Exception as error:
        return cli_error(error)


if __name__ == "__main__":
    raise SystemExit(main())
