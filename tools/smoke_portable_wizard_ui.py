"""Optional visible-flow smoke. Requires Python Playwright + Chromium installed.

Uses only temporary Portable settings, a private localhost HTTP listener and an
isolated headless browser. Does not access the owner's Chrome profile.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import tempfile
import threading

from portable.wizard import PortableWizardServer


def smoke(screenshot: Path | None = None) -> None:
    from playwright.sync_api import expect, sync_playwright

    with tempfile.TemporaryDirectory(prefix="blazar-wizard-ui-") as temp:
        path = Path(temp) / "settings.json"
        with PortableWizardServer(path) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            errors: list[str] = []
            try:
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch(headless=True)
                    page = browser.new_page(viewport={"width": 1440, "height": 1000}, locale="en-US")
                    page.on("pageerror", lambda exc: errors.append(str(exc)))
                    page.goto(f"http://127.0.0.1:{server.server_address[1]}/", wait_until="networkidle")
                    page.locator("#h0").wait_for(timeout=5000)
                    expect(page.locator("html")).to_have_attribute("lang", "en")
                    expect(page.locator("#quick-start")).to_have_text("Quick Start")
                    page.locator("#language").select_option("ru")
                    expect(page.locator("#quick-start")).to_have_text("Быстрый старт")
                    expect(page.locator("html")).to_have_attribute("lang", "ru")
                    page.locator('#quick-start').click()
                    expect(page.locator('[data-panel="2"]')).to_be_visible()
                    assert page.locator('#module-list input[data-module="core"]').is_disabled()
                    assert page.locator('#module-list input[data-module="telegram"]').is_disabled()
                    assert page.locator('#module-list input[data-module="diagnostics"]').is_checked()
                    assert not path.exists(), "quick start must not save settings"
                    page.locator("#language").select_option("en")
                    expect(page.locator("#h2")).to_have_text("Only the tools you need.")
                    import re
                    for message in page.locator(".wizard-step-help").all_text_contents():
                        assert not re.search(r"[А-Яа-яЁё]",message), "Untranslated stage guidance: "+message
                    assert page.locator('#module-list input[data-module="diagnostics"]').is_checked()
                    expect(page.locator('#module-list label').filter(has=page.locator('input[data-module="diagnostics"]'))).to_contain_text("Diagnostics")
                    page.locator("#language").select_option("ru")
                    assert page.locator('#module-list input[data-module="diagnostics"]').is_checked()
                    assert not page.locator('#module-list input[data-module="chrome"]').is_checked()  # source fixture
                    page.locator('[data-step="4"]').click()
                    page.locator('#preview').click()
                    expect(page.locator('#tool-count')).to_have_text("2", timeout=10000)
                    assert not path.exists(), "preview wrote files"
                    page.locator("#language").select_option("en")
                    expect(page.locator("#preview-description")).to_contain_text("The Portable settings file will be created.")
                    expect(page.locator("#tool-count")).to_have_text("2")
                    assert not path.exists(), "language switch wrote files"
                    page.locator("#language").select_option("ru")
                    page.locator('[data-step="5"]').click()
                    page.locator('#explicit-confirm').check()
                    page.locator('#apply').click()
                    page.locator('#installed:not(.hidden)').wait_for(timeout=10000)
                    assert path.is_file()
                    launch = page.locator('#launch-command').input_value()
                    assert (launch.startswith('Set-Location -LiteralPath ') if
                            server.service.state()['platform'] == 'Windows' else launch.startswith('cd -- '))
                    client = json.loads(page.locator('#client-config').input_value())
                    assert client['mcpServers']['blazar-portable']['args'][-1] == 'mcp'
                    page.locator('#verify').click()
                    expect(page.locator('#verify-result')).to_contain_text("PASS: 2 MCP-", timeout=10000)
                    # Newly added ChatGPT tunnel guide: one existing tunnel ID,
                    # real local SDK tool check, never claim a cloud E2E pass.
                    tid="tunnel_0123456789abcdef0123456789abcdef"
                    assert page.locator("#chatgpt-onboarding").is_visible()
                    page.locator("#chatgpt-tunnel-id").fill(tid)
                    page.locator("#prepare-chatgpt").click()
                    expect(page.locator("#chatgpt-setup-status")).to_contain_text("PASS",timeout=10000)
                    expect(page.locator("#chatgpt-remote-proof")).to_contain_text("пока не проверен")
                    expect(page.locator("#chatgpt-local-ready")).to_contain_text("настройки BLAZAR сохранены")
                    # No browser credential field: key is requested only via
                    # the native OS masked prompt (not invoked by automation).
                    assert page.locator("#tunnel-runtime-vault").is_visible()
                    expect(page.locator("#tunnel-key-status")).to_contain_text(
                        "Ключ ещё не сохранён",timeout=10000)
                    assert page.locator("#enroll-tunnel-key").is_enabled()
                    assert page.locator("#revoke-tunnel-key").is_disabled()
                    page.locator("#tunnel-key-revoke-details summary").click()
                    page.locator("#tunnel-key-revoke-confirm").check()
                    assert page.locator("#revoke-tunnel-key").is_disabled()
                    page.locator("#tunnel-key-revoke-confirm").uncheck()
                    assert not page.locator("#tunnel-runtime-vault input[type=password]").count()

                    expect(page.locator("#chatgpt-step-3")).to_have_class("connect-step step-complete")
                    for number in range(1,5):
                        assert page.locator(f"#chatgpt-step-{number}").is_visible()
                    assert page.locator("#chatgpt-test-prompt").input_value().startswith("Вызови инструмент")
                    assert page.locator("#chatgpt-tunnel-help").inner_text().startswith("Он начинается")
                    expect(page.locator("#chatgpt-next-action")).to_contain_text("Следующее действие:")
                    assert page.locator("#chatgpt-admin-steps").is_hidden()  # source checkout isn't installable cloud runtime
                    assert not page.locator("#chatgpt-profile-commands").input_value()
                    page.locator("#chatgpt-tunnel-id").fill("tunnel_not-valid!")
                    page.locator("#prepare-chatgpt").click()
                    expect(page.locator("#error")).to_contain_text("Tunnel ID")
                    expect(page.locator("#chatgpt-setup-status")).to_contain_text("Ошибка проверки:")
                    assert page.locator("#chatgpt-setup-result").is_hidden()
                    page.locator("#chatgpt-tunnel-id").fill(tid)
                    page.locator("#prepare-chatgpt").click()
                    expect(page.locator("#chatgpt-setup-status")).to_contain_text("PASS",timeout=10000)
                    assert "CONTROL_PLANE_API_KEY" not in page.locator("#client-config").input_value()
                    settings_before = path.read_bytes()
                    config_before = page.locator("#client-config").input_value()
                    page.locator("#language").select_option("en")
                    expect(page.locator("#installed-note")).to_contain_text("Configuration saved")
                    expect(page.locator("#verify-result")).to_contain_text("PASS: 2 MCP tools")
                    expect(page.locator("#chatgpt-title")).to_have_text("Connect ChatGPT — four steps")
                    expect(page.locator("#chatgpt-step-2 h4")).to_have_text("Step 2. Find your Tunnel ID")
                    expect(page.locator("#chatgpt-step-3 h4")).to_have_text("Step 3. Check BLAZAR")
                    expect(page.locator("#chatgpt-local-ready")).to_contain_text("BLAZAR settings are saved")
                    expect(page.locator("#chatgpt-remote-proof")).to_contain_text("ChatGPT is not verified")
                    expect(page.locator("#chatgpt-step-4 h4")).to_have_text("Step 4. Add BLAZAR to ChatGPT")
                    expect(page.locator("#tunnel-runtime-vault h5")).to_have_text("Runtime key for Secure MCP Tunnel")
                    expect(page.locator("#tunnel-key-status")).to_contain_text("No saved key yet")

                    assert "Check for tunnel-client" in page.locator("#tunnel-client-installation").inner_text()
                    assert not re.search(r"[А-Яа-яЁё]",page.locator("#tunnel-client-installation").inner_text()), "Untranslated tunnel installer section"
                    assert page.locator("#chatgpt-test-prompt").input_value() == "Call the portable_status tool and show its actual response."
                    import re
                    remaining_cyrillic = [
                        line.strip() for line in page.locator("#chatgpt-onboarding").inner_text().splitlines()
                        if re.search(r"[А-Яа-яЁё]", line)
                    ]
                    assert not remaining_cyrillic, "English guided UI contains untranslated text: " + repr(remaining_cyrillic)
                    assert page.locator("#chatgpt-tunnel-id").get_attribute("type") == "text"
                    expect(page.locator("#tunnel-client-status")).to_contain_text("tunnel-client", timeout=10000)
                    assert page.locator("#tunnel-client-installation").is_visible()
                    assert page.locator("#install-tunnel-client-system").is_disabled()
                    if page.locator("#tunnel-client-install-options").is_visible():
                        page.locator("#tunnel-install-admin-options summary").click()
                        page.locator("#tunnel-admin-confirm").check()
                        assert page.locator("#install-tunnel-client-system").is_enabled()
                        page.locator("#tunnel-admin-confirm").uncheck()
                        assert page.locator("#install-tunnel-client-system").is_disabled()
                    assert page.locator("#client-config").input_value() == config_before
                    assert path.read_bytes() == settings_before
                    if screenshot:
                        page.screenshot(path=str(screenshot.with_name("wizard-en.png")), full_page=True)
                    page.locator("#language").select_option("ru")
                    expect(page.locator("#verify-result")).to_contain_text("PASS: 2 MCP-")
                    if screenshot:
                        screenshot.parent.mkdir(parents=True, exist_ok=True)
                        page.screenshot(path=str(screenshot), full_page=True)
                    page.locator('[data-step="2"]').click()
                    page.locator('#module-list input[data-module="diagnostics"]').uncheck()
                    page.locator('[data-step="4"]').click()
                    page.locator('#preview').click()
                    expect(page.locator('#tool-count')).to_have_text("1", timeout=10000)
                    page.locator('[data-step="5"]').click()
                    page.locator('#replace-existing').check()
                    page.locator('#explicit-confirm').check()
                    page.locator('#apply').click()
                    page.locator('#installed:not(.hidden)').wait_for(timeout=10000)
                    page.locator('#verify').click()
                    expect(page.locator('#verify-result')).to_contain_text("PASS: 1 MCP-", timeout=10000)
                    assert not errors, errors
                    # A non-secret Tunnel ID is restored only from the
                    # HMAC-authenticated owner-local profile receipt.
                    from portable import tunnel_lifecycle as life
                    signed_root = life.profile_directory(path).parent
                    life._ensure_root(signed_root)
                    life._write(signed_root, "profile.json", {"binding": {
                        "config": str(path.absolute()), "tunnel_id": tid}})
                    # A second browser context uses its own preferred locale.
                    ru_page = browser.new_page(locale="ru-RU")
                    saved_before_reopen = path.read_bytes()
                    ru_page.goto(f"http://127.0.0.1:{server.server_address[1]}/", wait_until="networkidle")
                    expect(ru_page.locator("html")).to_have_attribute("lang", "ru")
                    expect(ru_page.locator("#quick-start")).to_have_text("Быстрый старт")
                    # An existing install reopens ChatGPT onboarding directly,
                    # without another Apply or any secrets in the browser.
                    expect(ru_page.locator('[data-panel="5"]')).to_be_visible(timeout=10000)
                    expect(ru_page.locator("#installed")).to_be_visible()
                    expect(ru_page.locator("#confirm-box")).to_be_hidden()
                    expect(ru_page.locator("#chatgpt-onboarding")).to_be_visible()
                    expect(ru_page.locator("#enroll-tunnel-key")).to_be_visible()
                    expect(ru_page.locator("#chatgpt-tunnel-id")).to_have_value(tid)
                    ru_page.locator("#check-tunnel-key").click()
                    expect(ru_page.locator("#tunnel-key-action-result")).to_contain_text(
                        "Проверка №1.", timeout=10000)
                    ru_page.locator("#check-tunnel-key").click()
                    expect(ru_page.locator("#tunnel-key-action-result")).to_contain_text(
                        "Проверка №2.", timeout=10000)
                    ru_page.locator("#check-tunnel-client").click()
                    expect(ru_page.locator("#tunnel-client-install-result")).to_contain_text(
                        "Проверка №1.", timeout=10000)
                    ru_page.locator("#check-tunnel-client").click()
                    expect(ru_page.locator("#tunnel-client-install-result")).to_contain_text(
                        "Проверка №2.", timeout=10000)
                    # Invalid/missing ID must produce an actionable message,
                    # not a silent operation or a generic permanent ERROR.
                    ru_page.locator("#chatgpt-tunnel-id").fill("")
                    ru_page.locator("#prepare-chatgpt").click()
                    expect(ru_page.locator("#chatgpt-setup-status")).to_contain_text(
                        "Tunnel ID", timeout=10000)
                    ru_page.locator("#tunnel-connect").click()
                    expect(ru_page.locator("#error")).to_contain_text(
                        "Tunnel ID", timeout=10000)
                    ru_page.locator("#chatgpt-tunnel-id").fill(tid)
                    expect(ru_page.locator("#tunnel-connect")).to_be_enabled()
                    expect(ru_page.locator("#step-counter")).to_have_text("6 / 6")
                    assert path.read_bytes() == saved_before_reopen, "read-only reopen changed config"
                    ru_page.close()
                    browser.close()
            finally:
                server.shutdown()
                thread.join(timeout=3)
    print("PASS: bilingual Browser UI; locale defaults, live language switch, preview/selection/settings preserved, enable/disable")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--screenshot", type=Path)
    arguments = parser.parse_args()
    smoke(arguments.screenshot)
