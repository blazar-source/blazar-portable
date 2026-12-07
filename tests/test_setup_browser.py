"""Real Chromium wizard acceptance test; skips only when Playwright is absent."""
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import threading
import unittest

from setup.server import ConfigStore, SetupServer

try:
    from playwright.sync_api import expect, sync_playwright
except ImportError:
    sync_playwright = None


@unittest.skipIf(sync_playwright is None, "Playwright is not installed; HTTP tests remain available")
class BrowserAcceptance(unittest.TestCase):
    def test_desktop_mobile_save_and_export(self):
        with tempfile.TemporaryDirectory() as folder:
            store = ConfigStore(Path(folder) / "state")
            server = SetupServer(("127.0.0.1", 0), store)
            worker = threading.Thread(target=server.serve_forever, daemon=True); worker.start()
            screenshot_dir = Path(os.environ.get("BLAZAR_SETUP_SCREENSHOT_DIR", folder))
            try:
                with sync_playwright() as playwright:
                    executable = os.environ.get("BLAZAR_CHROMIUM") or shutil.which("chromium") or shutil.which("google-chrome")
                    browser = playwright.chromium.launch(headless=True, **({"executable_path": executable} if executable else {}))
                    page = browser.new_page(viewport={"width": 1400, "height": 1000}, device_scale_factor=1)
                    errors, outgoing = [], []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.on("request", lambda request: outgoing.append(request.url))
                    page.goto(server.origin, wait_until="networkidle")
                    page.locator("#content").wait_for(state="visible")
                    page.screenshot(path=str(screenshot_dir / "setup-desktop.png"), full_page=True)
                    page.locator("#instance-name").fill("Наша мастерская")
                    page.locator("#next").click()
                    page.locator('input[name="mode"][value="home"]').check()
                    page.locator("#public-url").fill("https://bridge.example.com/mcp")
                    page.locator("#next").click()
                    page.locator("#roots").fill("C:\\")
                    page.locator("#next").click()
                    page.locator("#error").wait_for(state="visible")
                    self.assertIn("весь диск", page.locator("#error").inner_text())
                    page.locator("#roots").fill("C:\\Projects\\MyApp")
                    self.assertTrue(page.locator("#role-operator").is_checked())
                    self.assertTrue(page.locator("#codex-write").is_checked())
                    self.assertTrue(page.locator("#sandbox-user").is_checked())
                    self.assertTrue(page.locator("#sandbox-admin").is_disabled())
                    page.locator("#chrome-enabled").check()
                    page.locator("#next").click()
                    page.locator("#error").wait_for(state="visible")
                    self.assertIn("chrome.exe", page.locator("#error").inner_text())
                    page.locator("#chrome-path").fill(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
                    page.screenshot(path=str(screenshot_dir / "setup-settings-desktop.png"), full_page=True)
                    page.locator("#next").click()
                    page.locator('input[name="client"][value="claude"]').check()
                    page.locator('input[name="client"][value="openwebui"]').check()
                    page.locator("#next").click()
                    page.locator("#check").click()
                    page.get_by_text("Формат настроек проверен", exact=True).wait_for()
                    page.get_by_text("Вход в ИИ и пробная MCP-команда ещё не проверены", exact=True).wait_for()
                    self.assertFalse(page.locator("#probe").is_checked())
                    page.locator("#next").click()
                    expect(page.locator("#command-preview")).to_have_value(re.compile(r"--role operator"))
                    self.assertIn(" --write", page.locator("#command-preview").input_value())
                    self.assertIn("--windows-sandbox unelevated", page.locator("#command-preview").input_value())
                    page.locator("#save").click()
                    page.get_by_text("План сохранён · не применён", exact=True).wait_for()
                    self.assertEqual(store.load()[0]["instance_name"], "Наша мастерская")
                    self.assertEqual(store.load()[0]["clients"], ["chatgpt", "claude", "openwebui"])
                    self.assertEqual(store.load()[0]["access"], {"role": "operator"})
                    self.assertTrue(store.load()[0]["automation"]["chrome"]["enabled"])
                    self.assertEqual(page.locator("#plan-status").inner_text(), "Сохранён")
                    self.assertIn("Ожидает подтверждения", page.locator(".readiness-strip").inner_text())
                    for kind, expected_name in [("config", "setup-config.json"), ("instructions", "BLAZAR-next-steps.md"), ("report", "BLAZAR-safe-report.json")]:
                        with page.expect_download() as download_info:
                            page.locator(f'[data-export="{kind}"]').click()
                        download = download_info.value
                        self.assertEqual(download.suggested_filename, expected_name)
                        data = Path(download.path()).read_text("utf-8")
                        if kind == "report":
                            self.assertNotIn("Наша мастерская", data)
                            self.assertNotIn("bridge.example.com", data)
                            self.assertFalse(json.loads(data)["installed_by_wizard"])
                    page.screenshot(path=str(screenshot_dir / "setup-ready-desktop.png"), full_page=True)
                    page.set_viewport_size({"width": 390, "height": 844})
                    self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), 390)
                    page.screenshot(path=str(screenshot_dir / "setup-ready-mobile.png"), full_page=True)
                    page.reload(wait_until="networkidle")
                    self.assertEqual(page.locator("#instance-name").input_value(), "Наша мастерская")
                    page.locator('[data-step="2"]').click()
                    self.assertTrue(page.locator("#chrome-enabled").is_checked())
                    self.assertTrue(page.locator("#sandbox-admin").is_disabled())
                    page.locator("#role-viewer").check()
                    page.locator("#codex-write").uncheck()
                    page.locator('[data-step="5"]').click()
                    expect(page.locator("#command-preview")).to_have_value(re.compile(r"--role viewer"))
                    self.assertNotIn("--write", page.locator("#command-preview").input_value())
                    self.assertEqual(page.locator("#plan-status").inner_text(), "Не сохранён")
                    page.locator("#save").click()
                    page.get_by_text("План сохранён · не применён", exact=True).wait_for()
                    self.assertEqual(store.load()[0]["access"], {"role": "viewer"})
                    self.assertFalse(store.load()[0]["automation"]["codex"]["write_enabled"])
                    self.assertEqual(errors, [])
                    self.assertTrue(all(url.startswith(server.origin + "/") for url in outgoing))
                    browser.close()
            finally:
                server.shutdown(); server.server_close(); worker.join(2)


if __name__ == "__main__":
    unittest.main()
