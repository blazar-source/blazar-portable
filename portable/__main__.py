"""No-VPS local alpha journey: init -> enable -> selftest -> MCP stdio."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import platform
import sys

from . import VERSION
from .catalog import SUPPORTED_TOPOLOGIES, modules
from .server import build, run
from .settings import DEFAULTS, default_path, read, write
from installers.safe_files import InstallError


def receipt(settings: dict) -> dict:
    tools = asyncio.run(build(settings).list_tools())
    normalized = sorted(({"name": t.name, "description": t.description or "",
                          "inputSchema": t.inputSchema} for t in tools), key=lambda t: t["name"])
    serial = json.dumps(normalized, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
    expected = {tool for module in settings["enabled_modules"] for tool in modules()[module]["tools"]}
    actual = {tool["name"] for tool in normalized}
    return {"version": VERSION, "topology": settings["topology"], "system": platform.system(),
            "enabled_modules": settings["enabled_modules"], "tool_count": len(actual),
            "tool_catalog_sha256": hashlib.sha256(serial).hexdigest(),
            "checks": {"module_registry": "PASS" if actual == expected else "FAIL",
                       "mcp_sdk_registration": "PASS" if tools else "FAIL"},
            "model_e2e": "NOT_RUN"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="blazar-portable", description="BLAZAR Portable (private alpha)")
    parser.add_argument("--config", type=Path, default=default_path())
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="Create a Core-only local configuration")
    init.add_argument("--topology", choices=sorted(SUPPORTED_TOPOLOGIES), default="local")
    sub.add_parser("modules", help="List available/planned modules")
    sub.add_parser("inventory", help="Read-only hardware and supported software inventory")
    sub.add_parser("tunnel-key-status",help="Check local OS-protected tunnel key; no secret output")
    sub.add_parser("tunnel-recovery-once", help="One opt-in Portable recovery tick")
    sub.add_parser("tunnel-recovery-run", help="Run opted-in Portable recovery without the wizard")
    vault_enroll=sub.add_parser("tunnel-key-enroll",help="Enter tunnel runtime key locally with hidden terminal input")
    vault_enroll.add_argument("--confirm",required=True,choices=["STORE-LOCAL-RUNTIME-KEY"])
    vault_revoke=sub.add_parser("tunnel-key-revoke",help="Revoke local tunnel key after confirmation")
    vault_revoke.add_argument("--confirm",required=True,choices=["REVOKE-LOCAL-RUNTIME-KEY"])
    sysclient=sub.add_parser("tunnel-client-system-install",help=argparse.SUPPRESS)
    sysclient.add_argument("--confirm",required=True,
        choices=["INSTALL-VERIFIED-OFFICIAL-TUNNEL"])
    admin_check = sub.add_parser("admin-check-hyperv", help="Local read-only Hyper-V query using native Windows UAC")
    admin_check.add_argument("--confirm", required=True, choices=["CHECK-HYPERV"])
    toggle = sub.add_parser("enable", help="Enable a supported optional module")
    toggle.add_argument("module")
    toggle = sub.add_parser("disable", help="Disable an optional module")
    toggle.add_argument("module")
    chrome_connect=sub.add_parser("chrome-connect",help="Register local Native Messaging host and show extension setup")
    chrome_connect.add_argument("--confirm",required=True,choices=["CONNECT-CHROME"])
    login = sub.add_parser("browser-owner-login", help="Locally open native Chrome for manual service sign-in")
    login.add_argument("--url", required=True)
    maintenance = sub.add_parser("repair-browser", help="Restore bundled Browser files; keep profile")
    maintenance.add_argument("--confirm", required=True, choices=["REPAIR-BROWSER"])
    maintenance = sub.add_parser("remove-browser", help="Remove disabled Browser components; keep profile")
    maintenance.add_argument("--confirm", required=True, choices=["REMOVE-BROWSER"])
    for verb in ("repair", "remove", "diagnose"):
        command = sub.add_parser(verb, help=f"{verb.capitalize()} a module")
        command.add_argument("module")
        if verb != "diagnose":
            command.add_argument("--confirm", required=True)
    for verb, help_text in (
        ("copy-file", "Copy or resume one explicitly selected local file"),
        ("copy-status", "Read the local file transfer checkpoint"),
        ("copy-tree", "Copy or resume an explicitly selected local folder"),
        ("copy-tree-status", "Read the local folder batch receipt"),
    ):
        transfer = sub.add_parser(verb, help=help_text)
        transfer.add_argument("source")
        transfer.add_argument("destination")
    roots = sub.add_parser("workspace", help="Set explicit local workspace roots")
    roots.add_argument("roots", nargs="+")
    roots.add_argument("--confirm", required=True, choices=["ALLOW-WORKSPACE"])
    grant = sub.add_parser("grant-command", help="Enroll exact local argv; not a sandbox")
    grant.add_argument("id")
    grant.add_argument("--cwd", required=True)
    grant.add_argument("--argv-json", required=True)
    grant.add_argument("--interactive", action="store_true", help="Explicitly allow interactive PTY input; full application/owner rights")
    grant.add_argument("--confirm", required=True, choices=["ALLOW-COMMAND","ALLOW-INTERACTIVE-COMMAND"])
    revoke = sub.add_parser("revoke-command", help="Revoke local command grant")
    revoke.add_argument("id")
    pairing = sub.add_parser("pair-linux", help="Import an owner-selected private pairing file")
    pairing.add_argument("--from",dest="source",type=Path,required=True)
    pairing.add_argument("--confirm",required=True,choices=["PAIR-LINUX"])
    for verb in ("gateway-init","gateway-add-client","gateway-revoke-client"):
        client = sub.add_parser(verb,help="Local Gateway client credential management")
        client.add_argument("client_id")
        if verb!="gateway-revoke-client":
            client.add_argument("--role",required=True,choices=["viewer","operator"])
        client.add_argument("--confirm",required=True,choices=["MANAGE-GATEWAY-CLIENT"])
    sub.add_parser("gateway",help="Run authenticated loopback HTTP gateway; no public TLS provisioning")
    sub.add_parser("terminal-job-runner",help="Run owner-local durable terminal job queue")
    worker = sub.add_parser("terminal-job-worker",help=argparse.SUPPRESS)
    worker.add_argument("job_id")
    sub.add_parser("blender-job-runner",help="Run local Blender durable job queue")
    bw=sub.add_parser("blender-job-worker",help=argparse.SUPPRESS)
    bw.add_argument("job_id")
    bg=sub.add_parser("blender-grant-script",help="Approve exact reviewed bpy script; full owner OS rights")
    bg.add_argument("script_id")
    bg.add_argument("--path",type=Path,required=True)
    bg.add_argument("--confirm",required=True,choices=["ALLOW-BPY-SCRIPT"])
    br=sub.add_parser("blender-revoke-script",help="Revoke local bpy script grant")
    br.add_argument("script_id")
    sub.add_parser("sfx-job-runner",help="Run owner-local Stable Audio job queue")
    sw=sub.add_parser("sfx-job-worker",help=argparse.SUPPRESS)
    sw.add_argument("job_id")
    sub.add_parser("selftest", help="Validate actual MCP tool schemas; no external calls")
    sub.add_parser("mcp", help="Run MCP stdio (local clients only)")
    wizard = sub.add_parser("wizard", help="Open the loopback-only six-step graphical wizard")
    wizard.add_argument("--no-browser", action="store_true", help="Print URL without opening a browser")
    wizard.add_argument("--port", type=int, default=0, help="Local port (0 = random free port)")
    args = parser.parse_args(argv)
    try:
        if args.command in {"sfx-job-runner","sfx-job-worker"}:
            from .sfx_neural import SfxJournal
            from .terminal_jobs import runner,worker
            if args.command=="sfx-job-worker":return worker(args.config,args.job_id,SfxJournal)
            try:return runner(args.config,SfxJournal,"sfx-job-worker")
            except KeyboardInterrupt:return 0
        if args.command in {"blender-job-runner","blender-job-worker"}:
            from .blender_jobs import BlenderJournal
            from .terminal_jobs import runner,worker
            if args.command=="blender-job-worker":
                return worker(args.config,args.job_id,BlenderJournal)
            try:return runner(args.config,BlenderJournal,"blender-job-worker")
            except KeyboardInterrupt:return 0
        if args.command == "terminal-job-runner":
            from .terminal_jobs import runner
            try:return runner(args.config)
            except KeyboardInterrupt:return 0
        if args.command == "terminal-job-worker":
            from .terminal_jobs import worker
            return worker(args.config,args.job_id)
        if args.command == "wizard":
            from .wizard import serve
            if not 0 <= args.port <= 65535:
                raise ValueError("wizard port must be 0-65535")
            serve(args.config, port=args.port, open_browser=not args.no_browser)
            return 0
        if args.command == "init":
            settings = json.loads(json.dumps(DEFAULTS))
            settings["topology"] = args.topology
            write(args.config, settings, create_only=True)
            print(f"Created: {args.config}")
            print("Next: python -m portable --config <path> selftest")
            return 0
        if args.command in {"tunnel-recovery-once", "tunnel-recovery-run"}:
            from . import tunnel_recovery
            if args.command == "tunnel-recovery-run":
                return tunnel_recovery.run(args.config.absolute())
            result = tunnel_recovery.once(args.config.absolute())
            print(json.dumps(result))
            return 2 if result['state'] == 'ERROR' else 0
        if args.command == "admin-check-hyperv":
            from .windows_uac import query_hyperv
            result = query_hyperv(confirmed=args.confirm == "CHECK-HYPERV")
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result["ok"] else 2
        if args.command == "tunnel-client-system-install":
            # Fixed privileged UAC operation, does not read user settings,
            # accept arbitrary destination or evaluate a shell command.
            from .tunnel_client_install import system_install_worker
            result = system_install_worker()
            print(json.dumps({key:result[key] for key in ("state","version","scope","installed")},ensure_ascii=False))
            return 0 if result["installed"] else 2
        if args.command in {"tunnel-key-status","tunnel-key-enroll","tunnel-key-revoke"}:
            from . import tunnel_runtime_key as vault
            if not args.config.is_file() or args.config.is_symlink():
                raise ValueError("Сначала сохрани настройки Portable.")
            if args.command == "tunnel-key-status":
                print(json.dumps(vault.status(args.config),ensure_ascii=False))
                return 0
            if args.command == "tunnel-key-enroll":
                import getpass
                if not sys.stdin.isatty() or not sys.stderr.isatty():
                    raise ValueError("Введи runtime-ключ локально в интерактивном терминале.")
                if vault.status(args.config)["enrolled"]:
                    print("Ключ уже хранится в OS vault. Повторный ввод не требуется.")
                    return 0
                key=getpass.getpass("BLAZAR runtime API key (ввод скрыт): ")
                try:
                    result=vault.enroll(args.config,key)
                finally:
                    del key
                print(json.dumps(result,ensure_ascii=False))
                return 0
            if args.command == "tunnel-key-revoke":
                result=vault.revoke(args.config,vault.CONFIRM_REVOKE)
                print(json.dumps(result,ensure_ascii=False))
                return 0
        if args.command == "inventory":
            from .inventory import collect
            print(json.dumps(collect(), ensure_ascii=False))
            return 0
        settings = read(args.config)
        from .module_manager import ModuleManager
        manager = ModuleManager(args.config)
        if args.command == "modules":
            for item in manager.describe(settings):
                state = "ENABLED" if item["enabled"] else item["health"].upper()
                print(f"{item['id']:16} {state:16} {item['name']}")
        elif args.command in {"enable", "disable"}:
            definition = modules().get(args.module)
            if not definition:
                raise ValueError("unknown module")
            if args.module == "core" and args.command == "disable":
                raise ValueError("Core cannot be disabled")
            if definition["state"] != "available":
                raise ValueError("module is not available in this release")
            selected = set(settings["enabled_modules"])
            selected.add(args.module) if args.command == "enable" else selected.discard(args.module)
            target = {**settings, "enabled_modules": sorted(selected)}
            manager.execute(manager.plan(settings, target))
            write(args.config, target)
            print("Modules updated. Restart/reconnect the MCP client to refresh tools/list.")
        elif args.command == "chrome-connect":
            from .chrome_native import setup
            print(json.dumps(setup(args.config),ensure_ascii=False))
        elif args.command == "browser-owner-login":
            if "browser" not in settings["enabled_modules"]:raise ValueError("Enable Browser first")
            from .browser import check_runtime
            import subprocess
            root=check_runtime(args.config)
            helper=Path(__file__).resolve().parents[1]/"installers/browser-owner-login.ps1"
            if os.name!="nt" or not helper.is_file():raise ValueError("Local Windows owner login only")
            powershell=Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
            return subprocess.run([str(powershell),"-NoProfile","-File",str(helper),"-BrowserRoot",str(root),"-Url",args.url],check=False).returncode
        elif args.command in {"repair-browser", "remove-browser"}:
            verb = args.command.split("-")[0]
            from .module_manager import Action
            print(json.dumps(manager.execute([Action("browser", verb)])[0], ensure_ascii=False))
        elif args.command in {"copy-file", "copy-status", "copy-tree", "copy-tree-status"}:
            from .resumable_transfer import resume_copy, status as copy_status
            from .folder_transfer import copy_tree, folder_status
            def progress(done, total):
                print(json.dumps({"state": "copying", "bytes": done,
                                  "total_bytes": total}), file=sys.stderr, flush=True)
            def batch_progress(value):
                print(json.dumps({key: value[key] for key in ("state", "files", "bytes", "directories")},
                                 ensure_ascii=False), file=sys.stderr, flush=True)
            try:
                if args.command == "copy-file":
                    result = resume_copy(args.config, args.source, args.destination, progress=progress)
                elif args.command == "copy-tree":
                    result = copy_tree(args.config, args.source, args.destination, progress=batch_progress)
                elif args.command == "copy-status":
                    result = copy_status(args.config, args.source, args.destination)
                else:
                    result = folder_status(args.config, args.source, args.destination)
            except (KeyboardInterrupt, InterruptedError):
                print(json.dumps({"ok": False, "state": "paused",
                                  "provider_completion": "not_checked"}))
                return 130
            print(json.dumps(result, ensure_ascii=False))
            if args.command in {"copy-file", "copy-tree"}:
                return 0 if result["state"] == "copied" else 130 if result["state"] == "paused" else 2
        elif args.command == "workspace":
            from .files_terminal import policy
            policy(args.config, args.roots)
            settings["permissions"]["allowed_roots"] = args.roots
            settings["permissions"]["terminal_commands"] = []
            write(args.config,settings)
            print("Workspace updated; old command grants cleared. Reconnect MCP.")
        elif args.command == "grant-command":
            if args.confirm != ("ALLOW-INTERACTIVE-COMMAND" if args.interactive else "ALLOW-COMMAND"):
                raise ValueError("Interactive command requires explicit local enrollment")
            from .files_terminal import policy, executable_hash, validate_grants
            paths=policy(args.config,settings["permissions"]["allowed_roots"])
            paths.check(args.cwd)
            argv=json.loads(args.argv_json)
            if not isinstance(argv,list) or not argv or not isinstance(argv[0],str):
                raise ValueError("Expected exact JSON argv array")
            grants=settings["permissions"].get("terminal_commands",[])
            entry={"id":args.id,"argv":argv,"cwd":args.cwd,"sha256":executable_hash(argv[0])}
            if args.interactive:
                entry["interactive"]=True
            grants=[x for x in grants if x["id"]!=args.id]+[entry]
            validate_grants(grants)
            settings["permissions"]["terminal_commands"]=grants
            write(args.config,settings)
            print("Exact command enrolled. Reconnect MCP.")
        elif args.command == "revoke-command":
            settings["permissions"]["terminal_commands"]=[x for x in settings["permissions"].get("terminal_commands",[]) if x["id"]!=args.id]
            write(args.config,settings)
            print("Command revoked. Reconnect MCP.")
        elif args.command in {"blender-grant-script","blender-revoke-script"}:
            from .blender_jobs import enroll_script,revoke_script
            result=enroll_script(args.config,args.script_id,args.path) if args.command=="blender-grant-script" else revoke_script(args.config,args.script_id)
            print(json.dumps(result))
        elif args.command == "pair-linux":
            from .linux_module import import_pairing
            print(json.dumps(import_pairing(args.config,args.source)))
        elif args.command in {"gateway-init","gateway-add-client","gateway-revoke-client"}:
            from .gateway_module import init,change_client
            if args.command=="gateway-init":
                result=init(args.config,args.client_id,args.role)
            else:
                result=change_client(args.config,args.client_id,getattr(args,"role",None))
            print(json.dumps(result))
        elif args.command == "gateway":
            from .gateway_module import serve
            serve(args.config,settings)
        elif args.command == "diagnose":
            print(json.dumps(manager.diagnose(args.module, settings), ensure_ascii=False))
        elif args.command in {"repair", "remove"}:
            if args.confirm != f"{args.command.upper()}-{args.module.upper()}":
                raise ValueError("Explicit module confirmation required")
            from .module_manager import Action
            print(json.dumps(manager.execute([Action(args.module, args.command)])[0], ensure_ascii=False))
        elif args.command == "selftest":
            result = receipt(settings)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0 if all(v == "PASS" for v in result["checks"].values()) else 1
        elif args.command == "mcp":
            run(settings, args.config)
        return 0
    except (ValueError, OSError, json.JSONDecodeError, InstallError) as error:
        print(f"BLAZAR error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
