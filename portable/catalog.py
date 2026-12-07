"""Strict, declarative module and installation-state catalog."""

from __future__ import annotations

import json
import os
from pathlib import Path

CATALOG_PATH = Path(__file__).resolve().parent / "modules.json"
SUPPORTED_TOPOLOGIES = frozenset({"local"})  # Additional topologies require real deployment acceptance.


class CatalogError(ValueError):
    pass


def modules() -> dict[str, dict]:
    catalog = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    if not isinstance(catalog, dict) or catalog.get("schema_version") != 1:
        raise CatalogError("unsupported module manifest version")
    values = catalog.get("modules")
    if not isinstance(values, list) or not values:
        raise CatalogError("module manifest is empty")
    result: dict[str, dict] = {}
    exposed_tools: set[str] = set()
    for item in values:
        if not isinstance(item, dict) or set(item) != {
            "id", "version", "name", "state", "description", "tools", "permissions", "dependencies", "platforms"
        }:
            raise CatalogError("invalid module descriptor")
        identifier = item["id"]
        if (not isinstance(identifier, str) or not identifier or
                not all(c.islower() or c.isdigit() or c == "-" for c in identifier) or
                identifier in result):
            raise CatalogError("invalid or duplicated module id")
        if item["state"] not in {"available", "planned"}:
            raise CatalogError("invalid module state")
        if not all(isinstance(item[key], str) and item[key] for key in ("version", "name", "description")):
            raise CatalogError("invalid module labels")
        for key in ("tools", "permissions", "dependencies", "platforms"):
            if not isinstance(item[key], list) or any(not isinstance(v, str) for v in item[key]):
                raise CatalogError(f"invalid {key} list")
        if identifier in {"chrome", "browser", "files-terminal", "computer-use", "blender", "reaper", "sfx", "mail"} and os.name != "nt":
            item = {**item, "state": "planned", "tools": []}
        if item["state"] == "available":
            if not item["tools"] or exposed_tools.intersection(item["tools"]):
                raise CatalogError("missing or duplicate available-tool mapping")
            exposed_tools.update(item["tools"])
        elif item["tools"]:
            raise CatalogError("planned modules must not advertise tools")
        result[identifier] = item
    if "core" not in result or result["core"]["state"] != "available":
        raise CatalogError("core must be available")
    return result


def enabled_tools(settings: dict) -> set[str]:
    definitions = modules()
    enabled = settings["enabled_modules"]
    unknown = set(enabled) - set(definitions)
    unavailable = [name for name in enabled if name in definitions and definitions[name]["state"] != "available"]
    if unknown or unavailable:
        raise CatalogError("unavailable modules: " + ", ".join(sorted(unknown | set(unavailable))))
    return {tool for module in enabled for tool in definitions[module]["tools"]}
