"""Real local graphical Browser maintenance flow, disposable config only."""
import copy
import os
from pathlib import Path
import sys
import tempfile
import threading

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from playwright.sync_api import sync_playwright, expect
from portable import browser
from portable.settings import DEFAULTS, write
from portable.wizard import PortableWizardServer

def main():
    if os.name!="nt":raise SystemExit("Windows only")
    with tempfile.TemporaryDirectory(prefix="blazar-maintenance-ui-") as temp:
        config=Path(temp)/"settings.json"
        selected=copy.deepcopy(DEFAULTS);selected["enabled_modules"] = ["browser", "core"]
        write(config,selected)
        root=browser.provision(config)
        worker=root/"browser-worker"
        marker=root/"browser-workspaces/default/chrome-data/fixture-marker"
        marker.write_bytes(b"keep")
        (worker/"server.cjs").write_bytes(b"fixture damage")
        with PortableWizardServer(config) as server:
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                chrome,_=browser.prerequisites()
                with sync_playwright() as pw:
                    app=pw.chromium.launch(executable_path=str(chrome),headless=True)
                    page=app.new_page()
                    errors=[]
                    page.on("pageerror",lambda exc:errors.append(str(exc)))
                    page.goto(f"http://127.0.0.1:{server.server_address[1]}/")
                    page.locator("#h0").wait_for()
                    def modules():
                        page.locator('[data-step="2"]').click()
                    def accept(count,replace):
                        page.locator('[data-step="4"]').click()
                        with page.expect_response(lambda r: r.url.endswith("/api/preview")) as preview_response:
                            page.locator("#preview").click()
                        preview = preview_response.value.json()
                        assert preview["replaces_settings"] is replace, preview
                        expect(page.locator("#preview-results")).to_be_visible()
                        expect(page.locator("#tool-count")).to_have_text(str(count),timeout=30000)
                        page.locator('[data-step="5"]').click()
                        if replace:page.locator("#replace-existing").check()
                        page.locator("#explicit-confirm").check()
                        page.locator("#apply").click()
                        page.locator("#installed:not(.hidden)").wait_for(timeout=90000)
                    modules()
                    expect(page.locator("#module-maintenance")).to_be_visible()
                    page.locator("#module-maintenance").select_option("browser:repair")
                    accept(9,False)
                    browser.check_runtime(config)
                    assert marker.read_bytes()==b"keep"
                    print("UI_REPAIR_PASS",flush=True)
                    modules()
                    page.locator("#module-list label").filter(has_text="Browser").locator("input").uncheck()
                    expect(page.locator("#module-maintenance")).not_to_be_visible()
                    accept(1,True)
                    assert worker.exists()
                    modules()
                    expect(page.locator("#module-maintenance")).to_be_visible()
                    page.locator("#module-maintenance").select_option("browser:remove")
                    accept(1,False)
                    assert not worker.exists() and marker.read_bytes()==b"keep"
                    assert not errors,errors
                    app.close()
                    print("UI_REMOVE_AND_PROFILE_PRESERVATION_PASS",flush=True)
            finally:
                server.shutdown();thread.join(timeout=5)
    print("PORTABLE_BROWSER_MAINTENANCE_UI_PASS",flush=True)
if __name__=="__main__":main()
