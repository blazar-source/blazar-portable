"""Actual isolated Chrome acceptance; never uses the owner's browser profile."""
from pathlib import Path
import argparse
import json
import tempfile
import threading
import socket
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

import uvicorn
from playwright.sync_api import sync_playwright,expect
from mcp.server.fastmcp import FastMCP
from portable.settings import write,DEFAULTS
from portable.wizard import PortableWizardServer


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--chrome",required=True)
    parser.add_argument("--tripo-discovery",action="store_true")
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as d:
        config=Path(d).resolve()/"settings.json"
        write(config,DEFAULTS)
        upstream=FastMCP("browser-fixture",json_response=True,stateless_http=True,log_level="ERROR")

        @upstream.tool()
        def echo(value:str)->dict:
            return {"echo":value}

        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            sock.listen()
            up_port=sock.getsockname()[1]
            up_server=uvicorn.Server(uvicorn.Config(upstream.streamable_http_app(),log_level="critical",lifespan="on"))
            up_thread=threading.Thread(target=up_server.run,kwargs={"sockets":[sock]},daemon=True)
            up_thread.start()
            for _ in range(100):
                if up_server.started:break
                time.sleep(.05)
            assert up_server.started
            wizard=PortableWizardServer(config,0)
            wizard_thread=threading.Thread(target=wizard.serve_forever,kwargs={"poll_interval":.05},daemon=True)
            wizard_thread.start()
            try:
                with sync_playwright() as pw:
                    browser=pw.chromium.launch(executable_path=args.chrome,headless=True)
                    try:
                        page=browser.new_page()
                        errors=[]
                        page.on("pageerror",lambda error:errors.append(str(error)))
                        page.on("dialog",lambda dialog:dialog.accept())
                        page.goto(f"http://127.0.0.1:{wizard.server_port}/external")
                        expect(page.locator("#ext-alias")).to_be_enabled(timeout=15000)
                        page.locator("#ext-alias").fill("fixture")
                        page.locator("#ext-url").fill(f"http://127.0.0.1:{up_port}/mcp")
                        page.locator("#ext-auth").select_option("none")
                        page.locator("#ext-add").click()
                        card=page.locator("#external-list article")
                        expect(card).to_have_count(1)
                        expect(card.get_by_role("heading",name="fixture")).to_be_visible()
                        card.get_by_role("button",name="Обновить и опубликовать инструменты").click()
                        expect(page.locator("#external-message")).to_contain_text("Опубликовано инструментов: 1",timeout=20000)
                        expect(card).to_contain_text("инструментов: 1")
                        page.reload()
                        expect(card).to_have_count(1)
                        expect(card).to_contain_text("инструментов: 1")
                        card.get_by_role("button",name="Отключить",exact=True).click()
                        expect(card).to_contain_text("Отключён")
                        card.get_by_role("button",name="Включить",exact=True).click()
                        expect(card.get_by_role("button",name="Обновить и опубликовать инструменты")).to_be_visible()
                        card.get_by_role("button",name="Удалить MCP").click()
                        expect(card).to_have_count(0)
                        script=Path(d)/"local_fixture.py"
                        script.write_text("from mcp.server.fastmcp import FastMCP\n"
                            "m=FastMCP('local-fixture',log_level='ERROR')\n"
                            "@m.tool()\ndef echo(value:str)->dict:return {'echo':value}\n"
                            "m.run()\n",encoding="utf-8")
                        # Ordinary locally installed server, no user configuration.
                        page.locator("#ext-transport").select_option("stdio")
                        page.locator("#ext-alias").fill("local")
                        page.locator("#ext-program").fill(sys.executable)
                        page.locator("#ext-argv").fill(json.dumps([str(script)]))
                        page.locator("#ext-cwd").fill(str(Path(d).resolve()))
                        page.locator("#ext-add").click()
                        expect(card).to_have_count(1)
                        expect(card).to_contain_text("Локальный запуск проверен")
                        card.get_by_role("button",name="Обновить и опубликовать инструменты").click()
                        expect(card).to_contain_text("инструментов: 1",timeout=20000)
                        script.write_text(script.read_text(encoding="utf-8")+"\n# reviewed change\n",encoding="utf-8")
                        page.reload()
                        expect(card).to_contain_text("Программа изменилась или недоступна")
                        card.get_by_role("button",name="Подтвердить обновлённую программу").click()
                        expect(card).to_contain_text("Локальный запуск проверен")
                        expect(card).to_contain_text("инструментов: 0")
                        card.get_by_role("button",name="Обновить и опубликовать инструменты").click()
                        expect(card).to_contain_text("инструментов: 1",timeout=20000)
                        card.get_by_role("button",name="Удалить MCP").click()
                        expect(card).to_have_count(0)
                        print("LOCAL_STDIO_REAL_CHROME_PASS")
                        page.locator("#ext-transport").select_option("http")
                        if args.tripo_discovery:
                            page.locator("#ext-auth").select_option("oauth")
                            page.locator("#ext-url").fill("https://msapi.tripo3d.ai/mcp")
                            page.locator("#ext-discover").click()
                            expect(page.locator("#ext-issuer")).to_have_value("https://oauth.tripo3d.ai/",timeout=25000)
                            expect(page.locator("#ext-add")).to_be_enabled()
                            print("TRIPO_BROWSER_DISCOVERY_PASS (no registration or account calls)")
                        assert not errors, "Browser JS errors"
                        print("EXTERNAL_MANAGER_REAL_CHROME_PASS add, publish, reload, disable, enable, remove; JS errors=0")
                    finally:browser.close()
            finally:
                wizard.shutdown();wizard.server_close();wizard_thread.join(3)
                up_server.should_exit=True;up_thread.join(5)


if __name__=="__main__":
    main()
