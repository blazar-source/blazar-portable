"""Shared local module lifecycle. Only registered adapters can change runtime state."""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
from .catalog import modules
from installers.safe_files import InstallError

ERRORS = (OSError, ValueError, RuntimeError, InstallError)

@dataclass(frozen=True)
class Action:
    module: str
    action: str

class EmbeddedAdapter:
    """Core/Diagnostics ship inside the app; no separate files."""
    def inspect(self, config):
        return {"installed": True, "health": "not_checked", "operations": []}

    def plan(self, config, selected, was_enabled, requested):
        if requested is not None:
            raise ValueError("Embedded module has no separate runtime; use application repair")
        return None

    def execute(self, config, action):
        raise ValueError("Embedded module has no separate runtime")

    def diagnose(self, config, module=None):
        import asyncio
        from .server import build
        from .settings import DEFAULTS
        chosen = {**DEFAULTS, "enabled_modules": ["core"] if module == "core" else ["core", module]}
        expected = {tool for name in chosen["enabled_modules"] for tool in modules()[name]["tools"]}
        actual = {tool.name for tool in asyncio.run(build(chosen).list_tools())}
        return {"health": "ready" if actual == expected else "error"}

class BrowserAdapter:
    def inspect(self, config):
        from .browser import state_root
        from .browser_maintenance import owner_root
        from .browser_deps import PAYLOAD
        root = state_root(config)
        if not root.exists():
            return {"installed": False, "health": "not_installed", "operations": []}
        installed = (root / "browser-worker").is_dir()
        try:
            owner_root(config,allow_upgrade=True)
            managed = PAYLOAD.is_dir()
        except ERRORS:
            managed = False
        return {"installed": installed, "profile_retained": True,
                "health": "not_checked" if installed else "not_installed",
                "operations": (["repair", "remove"] if installed else ["repair"]) if managed else []}

    def plan(self, config, selected, was_enabled, requested):
        from .browser import prerequisites, state_root, check_runtime
        from .browser_maintenance import owner_root, check_worker_path
        from .browser_deps import check_payload
        root = state_root(config)
        if requested == "remove":
            if selected or was_enabled:
                raise ValueError("Disable Browser and save settings before removing its runtime")
            owner_root(config,allow_upgrade=True)
            check_worker_path(root / "browser-worker")
            check_payload()
            return "remove"
        if requested == "repair" and not selected:
            raise ValueError("Select Browser before repairing its runtime")
        if not selected:
            return None
        if root.exists():
            if requested == "repair" or not (root / "browser-worker").exists():
                owner_root(config,allow_upgrade=True)
                check_worker_path(root / "browser-worker")
                check_payload()
                return "repair"
            check_runtime(config)
            return None
        if requested == "repair":
            raise ValueError("Browser is not installed; select normal setup")
        prerequisites()
        return "install"

    def execute(self, config, action):
        from .browser import provision
        from .browser_maintenance import repair, remove
        if action == "install":
            provision(config)
            return {"ok": True, "action": "install"}
        if action == "repair":
            return repair(config)
        if action == "remove":
            return remove(config)
        raise ValueError("Unknown lifecycle operation")

    def diagnose(self, config, module=None):
        from .browser import check_runtime
        check_runtime(config)
        return {"health": "ready"}

class ChromeAdapter(EmbeddedAdapter):
    def inspect(self,config):
        from .chrome_native import default_root,owner_config,connection
        try:
            root=default_root()
            if owner_config(root)!=config.absolute():raise ValueError("Different configuration")
            connection(root)
            return {"installed":True,"health":"connected","operations":[]}
        except ERRORS:
            return {"installed":True,"health":"owner_connection_required","operations":[]}
    def diagnose(self,config,module=None):
        return self.inspect(config)

ADAPTERS = {"core": EmbeddedAdapter(), "diagnostics": EmbeddedAdapter(),
            "chrome": ChromeAdapter(), "browser": BrowserAdapter(), "files-terminal": EmbeddedAdapter(), "computer-use": EmbeddedAdapter(), "blender": EmbeddedAdapter(), "reaper": EmbeddedAdapter(), "sfx": EmbeddedAdapter(), "mail": EmbeddedAdapter(), "linux-agent": EmbeddedAdapter(), "gateway": EmbeddedAdapter()}

class ModuleManager:
    def __init__(self, config: Path):
        self.config = config.absolute()

    def describe(self, settings):
        enabled = set(settings["enabled_modules"])
        result = []
        for name, definition in modules().items():
            adapter = ADAPTERS.get(name) if definition["state"] == "available" else None
            state = {"installed": False, "health": "planned", "operations": []}
            if adapter:
                try:
                    state = adapter.inspect(self.config)
                except ERRORS:
                    state = {"installed": None, "health": "error", "operations": []}
            result.append({**definition, **state, "enabled": name in enabled,
                           "tool_count": len(definition["tools"]) if name in enabled else 0})
        return result

    def plan(self, existing, target, requested=None):
        if requested is not None:
            if (not isinstance(requested, dict) or set(requested) != {"module", "action"}
                    or not isinstance(requested["module"], str)
                    or requested["action"] not in ("repair", "remove")):
                raise ValueError("Invalid module maintenance request")
            name = requested["module"]
            if name not in ADAPTERS or modules().get(name, {}).get("state") != "available":
                raise ValueError("Module does not support maintenance")
        from .settings import validate
        validate(target)
        if "chrome" in target["enabled_modules"]:
            from .chrome_file_access import mode
            if mode(target["permissions"]) == "workspaces" and target["permissions"]["allowed_roots"]:
                from .files_terminal import policy
                policy(self.config,target["permissions"]["allowed_roots"])
        if "files-terminal" in target["enabled_modules"]:
            from .files_terminal import policy
            paths=policy(self.config,target["permissions"]["allowed_roots"])
            for grant in target["permissions"].get("terminal_commands",[]):
                paths.check(grant["cwd"])
        if "computer-use" in target["enabled_modules"]:
            from .computer_use import validate_apps
            apps=target["permissions"].get("gui_apps",[])
            if not apps:raise ValueError("Choose supported GUI application paths")
            validate_apps(apps,exists=True)
            try:
                import PIL
            except ImportError as exc:
                raise ValueError("Computer Use needs the bundled Pillow dependency") from exc
        if "blender" in target["enabled_modules"]:
            from .blender_module import preflight
            preflight(self.config,target["permissions"].get("blender"))
        if "reaper" in target["enabled_modules"]:
            from .reaper_module import preflight
            preflight(self.config,target["permissions"].get("reaper"))
        if "sfx" in target["enabled_modules"]:
            from .sfx_module import preflight
            preflight(self.config,target["permissions"].get("sfx"))
        if "mail" in target["enabled_modules"]:
            from .mail_module import preflight
            preflight(self.config,target["permissions"].get("mail"))
        if "linux-agent" in target["enabled_modules"]:
            from .linux_module import preflight
            preflight(self.config,target["permissions"].get("linux-agent"))
        if "gateway" in target["enabled_modules"]:
            from .gateway_module import preflight
            preflight(self.config,target["permissions"].get("gateway"))
        previous = set(existing["enabled_modules"]) if existing else set()
        selected = set(target["enabled_modules"])
        actions = []
        for name, definition in modules().items():
            if definition["state"] != "available":
                continue
            adapter = ADAPTERS.get(name)
            if adapter is None:
                raise ValueError("Available module lacks a lifecycle adapter")
            action = adapter.plan(self.config, name in selected, name in previous,
                                  requested["action"] if requested and requested["module"] == name else None)
            if action:
                actions.append(Action(name, action))
        return actions

    def execute(self, actions):
        results = []
        for item in actions:
            if item.module not in ADAPTERS or item.action not in {"install", "repair", "remove"}:
                raise ValueError("Invalid module action")
            if modules().get(item.module, {}).get("state") != "available":
                raise ValueError("Unavailable module")
            result = ADAPTERS[item.module].execute(self.config, item.action)
            if not result.get("ok"):
                raise ValueError("Module operation failed")
            results.append({"module": item.module, **result})
        return results

    def diagnose(self, name, settings):
        entry = next((x for x in self.describe(settings) if x["id"] == name), None)
        if entry is None:
            raise ValueError("Unknown module")
        if entry["installed"] and name in ADAPTERS:
            try:
                entry.update(ADAPTERS[name].diagnose(self.config, name))
            except ERRORS:
                entry["health"] = "error"
        return entry
