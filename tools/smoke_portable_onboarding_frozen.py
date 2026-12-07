"""Exercise the packaged Windows quick start without modifying the owner's Chrome registration."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import time
from urllib.request import urlopen

from playwright.sync_api import expect, sync_playwright
from tools.smoke_portable_binary import no_python_env, temporary_port


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--workspace-parent", type=Path, required=True)
    args = parser.parse_args()
    exe = args.bundle.resolve() / "BLAZAR-Portable.exe"
    assert exe.is_file()
    with tempfile.TemporaryDirectory(prefix="blazar-onboarding-", dir=args.workspace_parent) as temp:
        base = Path(temp)
        config = base / "config" / "settings.json"
        work = base / "workspace"
        work.mkdir()
        port = temporary_port()
        address = f"http://127.0.0.1:{port}"
        process = subprocess.Popen(
            [str(exe), "--config", str(config), "wizard", "--no-browser", "--port", str(port)],
            cwd=exe.parent, env=no_python_env(), stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="utf-8"
        )
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError(process.communicate(timeout=5))
                try:
                    with urlopen(address + "/api/state", timeout=1) as response:
                        state = json.load(response)
                    break
                except OSError:
                    time.sleep(.2)
            else:
                raise RuntimeError("Frozen wizard did not start")
            assert state["chrome_setup_available"] and state["launch"]["kind"] == "bundled"
            assert not config.exists()
            errors = []
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                page = browser.new_page(viewport={"width": 1440, "height": 1000}, locale="en-US")
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.goto(address, wait_until="networkidle")
                expect(page.locator("html")).to_have_attribute("lang","en")
                expect(page.locator("#quick-start")).to_have_text("Quick Start")
                page.locator("#quick-start").click()
                for name in ("core", "diagnostics", "chrome"):
                    assert page.locator(f'input[data-module="{name}"]').is_checked(), name
                assert not config.exists()
                page.locator("#next").click()
                page.locator("#workspace-roots").fill(str(work))
                page.locator("#language").select_option("ru")
                assert page.locator("#workspace-roots").input_value() == str(work)
                page.locator("#language").select_option("en")
                assert page.locator("#workspace-roots").input_value() == str(work)
                page.locator("#next").click()
                page.locator("#preview").click()
                # 12 Chrome tools (including chrome_view) + 2 Core/Diagnostics.
                expect(page.locator("#tool-count")).to_have_text("14", timeout=10000)
                assert not config.exists()
                page.locator("#language").select_option("ru")
                expect(page.locator("#tool-count")).to_have_text("14")
                page.locator("#language").select_option("en")
                page.locator("#next").click()
                page.locator("#explicit-confirm").check()
                page.locator("#apply").click()
                expect(page.locator("#installed")).to_be_visible(timeout=10000)
                expect(page.locator("#chrome-onboarding")).to_be_visible()
                expect(page.locator("#chrome-setup")).to_be_enabled()
                expect(page.locator("#chrome-setup")).to_have_text("Prepare Chrome")
                expect(page.locator("#copy-json")).to_have_text("Copy settings")
                assert page.locator("#chrome-setup-result").is_hidden()
                actual = json.loads(config.read_text(encoding="utf-8"))
                assert actual["enabled_modules"] == ["chrome", "core", "diagnostics"]
                assert actual["permissions"]["allowed_roots"] == [str(work)]
                client = json.loads(page.locator("#client-config").input_value())["mcpServers"]["blazar-portable"]
                assert Path(client["command"]) == exe and client["args"][-1] == "mcp"
                assert str(config) in client["args"]
                page.locator("#verify").click()
                expect(page.locator("#verify-result")).to_contain_text("PASS: 14 MCP tools", timeout=10000)
                before = config.read_bytes()
                client_before = page.locator("#client-config").input_value()
                page.locator("#language").select_option("ru")
                expect(page.locator("#chrome-setup")).to_have_text("Подготовить Chrome")
                expect(page.locator("#verify-result")).to_contain_text("PASS: 14 MCP-")
                page.locator("#language").select_option("en")
                expect(page.locator("#verify-result")).to_contain_text("PASS: 14 MCP tools")
                assert page.locator("#client-config").input_value() == client_before
                assert config.read_bytes() == before
                assert not errors, errors
                browser.close()
            print("FROZEN_BILINGUAL_WINDOWS_QUICK_START_PASS 14 tools; RU/EN preserve workspace and verified config; actual owner registration untouched")
        finally:
            process.terminate()
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate(timeout=5)


if __name__ == "__main__":
    main()
