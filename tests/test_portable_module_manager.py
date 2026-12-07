import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from portable.module_manager import ModuleManager, Action
from portable.settings import DEFAULTS
from portable.catalog import CatalogError
from portable.inventory import compatibility

class ManagerTests(unittest.TestCase):
    def test_core_diagnostics_selection_and_planned_denial(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"settings.json"
            mgr=ModuleManager(path)
            selected=copy.deepcopy(DEFAULTS)
            selected["enabled_modules"].append("diagnostics")
            self.assertEqual(mgr.plan(DEFAULTS,selected),[])
            entries={x["id"]:x for x in mgr.describe(selected)}
            self.assertTrue(entries["diagnostics"]["enabled"])
            self.assertEqual(entries["hyper-v"]["health"],"planned")
            self.assertFalse(path.exists())
            with self.assertRaises(ValueError):mgr.plan(DEFAULTS,selected,{"module":"hyper-v","action":"repair"})
            with self.assertRaises(ValueError):mgr.execute([Action("hyper-v","remove")])
            selected["enabled_modules"].append("hyper-v")
            with self.assertRaises(CatalogError):mgr.plan(DEFAULTS,selected)

    def test_browser_adapter_dispatch(self):
        from portable import module_manager as mm
        import os
        if os.name!="nt":self.skipTest("Windows Browser")
        with tempfile.TemporaryDirectory() as tmp:
            manager=ModuleManager(Path(tmp)/"settings.json")
            chosen=copy.deepcopy(DEFAULTS)
            chosen["enabled_modules"].append("browser")
            with patch.object(mm.ADAPTERS["browser"],"plan",return_value="install") as planned, \
                 patch.object(mm.ADAPTERS["browser"],"execute",return_value={"ok":True,"action":"install"}) as run:
                actions=manager.plan(DEFAULTS,chosen)
                self.assertEqual(actions,[Action("browser","install")])
                run.assert_not_called()
                self.assertEqual(manager.execute(actions)[0]["module"],"browser")
                run.assert_called_once()

    def test_inventory_compatibility_not_confused_with_release(self):
        from portable.catalog import modules
        inv={"system":"Windows","programs":{"blender":"detected","reaper":"not_detected"},"hyper_v":"present"}
        defs=modules()
        self.assertEqual(compatibility(defs["blender"],inv),"compatible" if defs["blender"]["state"]=="available" else "requirements_not_verified")
        self.assertEqual(compatibility(defs["reaper"],inv),"dependency_not_detected")
        self.assertEqual(compatibility(defs["hyper-v"],inv),"present")
        inv["system"]="Linux"
        self.assertEqual(compatibility(defs["hyper-v"],inv),"unsupported_os")
