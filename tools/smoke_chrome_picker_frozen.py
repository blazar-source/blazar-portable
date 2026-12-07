"""Frozen Chrome 0.3.7 end-to-end fixture, with an isolated native host alias.

Uses only a disposable browser profile, certificate pin and synthetic files.
Production registry name, Chrome extension directory and owner config remain
untouched. No external website or account is contacted.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import winreg

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from portable import chrome_native as native
from portable.settings import write


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "chromium", "openssl", "workspace-parent", "node-modules"):
        parser.add_argument("--" + name, required=True, type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--delivery", action="store_true", help="Test automatic large download delivery instead of picker")
    group.add_argument("--batch", action="store_true", help="Test batch file and folder picker")
    parser.add_argument("--fixture-timeout", type=int, default=900, help="Test-harness deadline, not a product transfer limit")
    parser.add_argument("--inactive-root", action="store_true", help="Test preserved missing workspace root in user-files mode")
    a = parser.parse_args()
    exe = a.exe.resolve(strict=True)
    bundle = exe.parent
    extension = bundle / "_internal" / "portable" / "chrome_extension"
    manifest = json.loads((extension / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["version"] in ({"0.3.8"} if a.batch else {"0.3.7", "0.3.8"})
    with tempfile.TemporaryDirectory(prefix="blazar-frozen-picker-",
                                     dir=a.workspace_parent) as tmp:
        root = Path(tmp).resolve()
        appdata = root / "appdata"
        cfg = root / "settings" / "settings.json"
        work = root / "work"
        work.mkdir()
        write(cfg, {"schema_version": 1, "topology": "local",
                    "enabled_modules": ["core", "chrome"],
                    "permissions": {"allowed_roots": [str(work / "missing-old-workspace")] if a.inactive_root else [],
                                    "chrome_file_access": "user_files"}})
        native.provision_root(appdata / "Blazar" / "ChromeBridge", cfg)
        name = "com.blazar.picker_fixture_" + secrets.token_hex(8)
        native_manifest = root / "native.json"
        native_manifest.write_text(json.dumps({
            "name": name, "description": "Disposable native picker fixture",
            "path": str(exe), "type": "stdio",
            "allowed_origins": [native.ORIGIN]}), encoding="utf-8")
        keys = []
        try:
            for product in ("Google\\Chrome", "Chromium"):
                reg = "Software\\" + product + "\\NativeMessagingHosts\\" + name
                for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
                    try:
                        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg, 0,
                                            winreg.KEY_READ | view):
                            # Windows may share registry views; accept only our
                            # already-created identical alias, never a foreign key.
                            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg, 0,
                                                winreg.KEY_READ | view) as prior:
                                if winreg.QueryValueEx(prior, None)[0] != str(native_manifest):
                                    raise RuntimeError("Fixture registration collision")
                            if (reg, view) not in keys:
                                keys.append((reg, view))
                            continue
                    except FileNotFoundError:
                        pass
                    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, reg, 0,
                                           winreg.KEY_SET_VALUE | view) as key:
                        winreg.SetValueEx(key, None, 0, winreg.REG_SZ, str(native_manifest))
                    keys.append((reg, view))
            env = {**os.environ, "NODE_PATH": str(a.node_modules.resolve()),
                   "BLAZAR_PICKER_FIXTURE_ROOT": str(root),
                   "BLAZAR_PICKER_APPDATA": str(appdata),
                   "BLAZAR_PICKER_CONFIG": str(cfg),
                   "BLAZAR_PICKER_EXE": str(exe),
                   "BLAZAR_PICKER_EXTENSION": str(extension),
                   "BLAZAR_PICKER_NATIVE_ALIAS": name,
                   "BLAZAR_PICKER_VERSION": manifest["version"],
                   "BLAZAR_PICKER_PYTHON": sys.executable}
            node = bundle / "_internal" / "portable" / "browser_payload" / "node.exe"
            script = ("smoke_chrome_batch_picker_frozen.cjs" if a.batch else
                      "smoke_chrome_delivery_frozen.cjs" if a.delivery else "smoke_chrome_picker_frozen.cjs")
            subprocess.run([str(node), str(ROOT / "tools" / script),
                            str(a.chromium.resolve(strict=True)), str(a.openssl.resolve(strict=True))],
                           cwd=ROOT, env=env, timeout=a.fixture_timeout, check=True)
        finally:
            for reg, view in reversed(keys):
                try:
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg, 0,
                                        winreg.KEY_READ | view) as key:
                        if winreg.QueryValueEx(key, None)[0] != str(native_manifest):
                            raise RuntimeError("Fixture registration changed; not deleting")
                    winreg.DeleteKeyEx(winreg.HKEY_CURRENT_USER, reg, view, 0)
                except FileNotFoundError:
                    pass
    with exe.open("rb") as stream:
        exe_sha = hashlib.file_digest(stream, "sha256").hexdigest()
    print(json.dumps({"result": "FROZEN_CHROME_BATCH_E2E_PASS" if a.batch else "FROZEN_CHROME_DELIVERY_E2E_PASS" if a.delivery else "FROZEN_CHROME_PICKER_E2E_PASS",
                      "extension_version": manifest["version"],
                      "exe_sha256": exe_sha,
                      "production_changed": False}), flush=True)


if __name__ == "__main__":
    main()
