"""Read-only, secret-free Secure MCP Tunnel preparation for ChatGPT web.

This module DOES NOT create a tunnel, read/store API keys, start a daemon,
write profiles, contact OpenAI, or claim a ChatGPT model call passed.
Existing Personal Bridge tunnels and agent processes are never touched.
"""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
import platform
import re
import shlex
import shutil

from .server import build


TUNNEL_ID_PATTERN = re.compile(r"tunnel_[A-Za-z0-9_-]{16,128}\Z")
OPENAI_TUNNEL_DOCS = "https://developers.openai.com/api/docs/guides/secure-mcp-tunnels"
CHATGPT_HELP = "https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt"


class TunnelPreparationError(ValueError):
    """Owner-actionable validation failure without sensitive inputs."""


def _validate_tunnel_id(value: object) -> str:
    if not isinstance(value, str) or not TUNNEL_ID_PATTERN.fullmatch(value):
        raise TunnelPreparationError(
            "Нужен существующий tunnel_id из OpenAI Platform (tunnel_...), "
            "без пробелов, URL и ключей."
        )
    return value


def _powershell_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _launch_line(launcher: dict, config: Path, system: str) -> str:
    args = [launcher["command"], *launcher["args_prefix"], "--config", str(config), "mcp"]
    if system == "Windows":
        # OpenAI tunnel-client parses --mcp-command with POSIX shellwords,
        # EVEN on Windows. list2cmdline + backslashes loses separators.
        # POSIX quoting with forward slashes keeps spaces and drive letters.
        args[0] = args[0].replace(chr(92), "/")
        args[-2] = args[-2].replace(chr(92), "/")
    return shlex.join(args)


def prepare_chatgpt_tunnel(
    settings: dict, config: Path, launch: dict, tunnel_id: object,
    *, system: str | None = None,
    client_on_path: bool | None = None,
) -> dict:
    """Validate a saved local MCP, then prepare a copyable, non-secret tunnel plan.

    An in-process actual SDK tool call is stronger than only checking catalog
    registration. It is NOT a ChatGPT app/remote-tunnel end-to-end result.
    """
    tid = _validate_tunnel_id(tunnel_id)
    if system is None:
        system = platform.system()
    if system not in {"Windows", "Linux"}:
        raise TunnelPreparationError("Для этой сборки доступна Windows или Linux.")
    if launch.get("kind") not in {"source", "bundled"}:
        raise TunnelPreparationError("Неизвестный тип локального MCP-запуска.")
    if not isinstance(launch.get("command"), str) or not isinstance(launch.get("args_prefix"), list):
        raise TunnelPreparationError("Не найдена команда локального MCP.")
    if not isinstance(settings, dict) or "core" not in settings.get("enabled_modules", []):
        raise TunnelPreparationError("Сначала установи и включи модуль Core.")

    async def probe():
        result = await build(settings).call_tool("portable_status", {})
        # The real SDK returns non-empty MCP content only on a successful call.
        if not result or getattr(result[0], "type", None) not in {"text", "image"}:
            raise TunnelPreparationError("Локальный portable_status не ответил.")
        if getattr(result[0], "type", None) != "text":
            raise TunnelPreparationError("portable_status вернул неверный формат.")
        return True

    if not asyncio.run(probe()):
        raise TunnelPreparationError("Нет ответа от локального MCP.")

    bundled = launch["kind"] == "bundled"
    from .tunnel_client_install import tunnel_client_status
    from .tunnel_profile_check import inspect_official_profile
    from .tunnel_lifecycle import profile_directory
    from .tunnel_runtime_key import lookup, status as vault_status, RuntimeKeyError
    vault = vault_status(config, system=system)
    runtime_key = None
    if vault["enrolled"]:
        try:
            runtime_key = lookup(config, system=system)
        except RuntimeKeyError:
            vault = {**vault, "enrolled":False, "next_action":"REPAIR_VAULT"}
    detected = None
    if client_on_path is None:
        detected = tunnel_client_status(config,system=system)
        cli_present = detected["installed"]
        executable = detected["client_path"] if cli_present else "tunnel-client"
    else:
        cli_present = bool(client_on_path)
        executable = "tunnel-client"
    profile = "blazar-" + hashlib.sha256(str(config.absolute()).encode("utf-8")).hexdigest()[:12]
    # Profile lookup invokes only a SHA-256 verified official BLAZAR-managed
    # CLI. Arbitrary PATH binaries are shown as unverified, never executed.
    if bundled and detected and detected.get("source") == "official_github_verified":
        profile_check = inspect_official_profile(executable, profile,
                                               profile_dir=profile_directory(config),
                                               runtime_key=runtime_key)
    else:
        state = ("CLIENT_UNVERIFIED" if cli_present and detected else
                 ("CLIENT_MISSING" if not cli_present else "NOT_CHECKED"))
        profile_check = {
            "state": state, "profile": profile, "found": False,
            "doctor_checked": False, "doctor_pass": False,
            "needs_runtime_key": False, "tunnel_id_verified": False,
            "chatgpt_connected": False, "model_e2e": "NOT_RUN",
        }

    from .external_preflight import inspect as inspect_external
    external = asyncio.run(inspect_external(settings, config, launch))
    if external["state"] in {"CATALOG_MISMATCH","LOCAL_PROBE_FAILED"}:
        raise TunnelPreparationError(
            "Локальный каталог внешних MCP не совпадает с опубликованным. "
            "Проверь подключения в разделе «Внешние MCP» и обнови инструменты."
        )
    result = {
        "external_catalog": external,
        "local_tool_call": "PASS",
        "local_tool": "portable_status",
        "model_e2e": "NOT_RUN",
        "chatgpt_connected": False,
        "tunnel_connected": False,
        "runtime": launch["kind"],
        "tunnel_client_found": cli_present,
        "profile": profile,
        "tunnel_id": tid,
        "profile_check": profile_check,
        "runtime_key_status": vault,
        "next_action": "INSTALL_PORTABLE" if not bundled else
                       ("INSTALL_TUNNEL_CLIENT" if not cli_present else "CONFIGURE_TUNNEL"),
        "docs_url": OPENAI_TUNNEL_DOCS,
        "chatgpt_help_url": CHATGPT_HELP,
        "plugin_path": "ChatGPT → Plugins → + → Add custom MCP server → Connection: Tunnel",
        "profile_commands": None,
        "secret_handling": (
            "CONTROL_PLANE_API_KEY вводится только локально для tunnel-client, "
            "не в ChatGPT, не в URL и не в эту форму."
        ),
    }
    if not bundled:
        return result

    mcp_command = _launch_line(launch, config, system)
    args = [
        "init", "--sample", "sample_mcp_stdio_local", "--profile", profile,
        "--tunnel-id", tid, "--mcp-command", mcp_command,
        "--profile-dir", str(profile_directory(config)),
    ]
    if system == "Windows":
        init = "& " + _powershell_quote(executable) + " " + " ".join(_powershell_quote(a) for a in args)
        doctor = "& " + _powershell_quote(executable) + " doctor --profile " + _powershell_quote(profile) + " --explain"
        run = "& " + _powershell_quote(executable) + " run --profile " + _powershell_quote(profile)
    else:
        init = shlex.join([executable, *args])
        doctor = shlex.join([executable, "doctor", "--profile", profile, "--explain"])
        run = shlex.join([executable, "run", "--profile", profile])
    directory_flag = " --profile-dir " + (_powershell_quote(str(profile_directory(config)))
        if system == "Windows" else shlex.quote(str(profile_directory(config))))
    doctor += directory_flag
    run += directory_flag
    # Never recommend creating/overwriting a profile that already exists.
    # A doctor's green result still does NOT prove that ChatGPT can call it,
    # nor that its tunnel_id equals the one pasted into this wizard.
    result["profile_commands"] = {
        "init": None if profile_check["found"] else init,
        "doctor": doctor, "run": run,
    }
    if profile_check["found"]:
        result["next_action"] = (
            "VERIFY_EXISTING_TUNNEL_ID" if profile_check["doctor_pass"]
            else ("PROVIDE_RUNTIME_KEY" if profile_check["needs_runtime_key"]
                  else "CHECK_EXISTING_PROFILE")
        )
    return result
