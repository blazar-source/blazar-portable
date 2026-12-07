"""Browser module integration, using disposable config paths only."""
import asyncio
import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from portable.catalog import enabled_tools
from portable.settings import DEFAULTS, write
from portable.server import build
from portable.wizard import WizardService, WizardError
from portable import browser

@unittest.skipUnless(os.name=="nt","Windows browser module")
class BrowserModuleTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.config=Path(self.temp.name)/"portable.json"
        self.selected=copy.deepcopy(DEFAULTS)
        self.selected["enabled_modules"].append("browser")

    def test_catalog_and_build_are_side_effect_free(self):
        expected={"portable_status",*browser.TOOLS}
        self.assertEqual(enabled_tools(self.selected),expected)
        self.assertEqual({t.name for t in asyncio.run(build(self.selected).list_tools())},expected)
        self.assertFalse(browser.state_root(self.config).exists())
        self.assertFalse(self.config.exists())

    def test_wizard_provision_requires_one_use_confirmation(self):
        wizard=WizardService(self.config)
        selection={"topology":"local","enabled_modules":["core","browser"]}
        with patch.object(browser,"prerequisites",return_value=(Path("chrome"),Path("node"))), patch.object(browser,"provision") as provision:
            plan=wizard.preview(selection,None)
            self.assertEqual(plan["tool_count"],9)
            self.assertFalse(self.config.exists())
            provision.assert_not_called()
            with self.assertRaises(WizardError):
                wizard.apply(plan["ticket"],"wrong",False)
            provision.assert_not_called()
            plan=wizard.preview(selection,None)
            wizard.apply(plan["ticket"],"create-portable-local-settings",False)
            provision.assert_called_once_with(self.config)
            plan=wizard.preview({"topology":"local","enabled_modules":["core"]},wizard.state()["revision"])
            result=wizard.apply(plan["ticket"],"create-portable-local-settings",True)
            self.assertEqual(result["tools"],["portable_status"])

    def test_missing_runtime_is_not_ready_and_disabled_is_denied(self):
        write(self.config,self.selected)
        runtime=browser.Runtime(self.config)
        self.assertFalse(runtime.status()["ready"])
        write(self.config,DEFAULTS)
        self.assertFalse(runtime.call("start",{"url":"https://example.org"})["ok"])

    def test_no_operator_rights_for_explicit_viewer(self):
        with patch.dict(os.environ,{"BLAZAR_STDIO_ROLE":"viewer"}):
            server=build(self.selected,self.config)
            with self.assertRaises(PermissionError):
                server.authorize("browser_start")
            server.authorize("browser_status")

if __name__=="__main__":unittest.main()
