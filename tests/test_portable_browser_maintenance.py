"""Native local lifecycle smoke using a disposable, bundled Browser runtime."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from portable import browser, browser_deps, browser_maintenance as bm
from portable.settings import DEFAULTS, write, read
from portable.wizard import WizardService, WizardError
from installers.safe_files import InstallError

@unittest.skipUnless(os.name=="nt" and browser_deps.PAYLOAD.exists(),"Windows and verified build payload required")
class BrowserMaintenanceTests(unittest.TestCase):
    def test_repair_remove_reenable_preserve_profile_and_foreign_files(self):
        with tempfile.TemporaryDirectory(prefix="blazar-browser-maintenance-") as temp:
            config=Path(temp)/"settings.json"
            chosen=copy.deepcopy(DEFAULTS);chosen["enabled_modules"].append("browser")
            write(config,chosen)
            root=browser.provision(config)
            worker=root/"browser-worker"
            marker=root/"browser-workspaces/default/chrome-data/synthetic-profile-marker"
            marker.write_bytes(b"synthetic profile data")
            unknown=worker/"owner-note.txt"
            unknown.write_bytes(b"do not delete")
            damaged=worker/"server.cjs"
            damaged.write_bytes(b"synthetic damage")
            with self.assertRaises(ValueError):browser.check_runtime(config)
            with bm.WorkerLease(root):
                with self.assertRaisesRegex(ValueError,"in use"):bm.repair(config)
            self.assertEqual(damaged.read_bytes(),b"synthetic damage")
            wizard=WizardService(config)
            selection={"topology":"local","enabled_modules":["core","browser"]}
            plan=wizard.preview(selection,wizard.state()["revision"],"repair")
            self.assertEqual(plan["browser_action"],"repair")
            self.assertEqual(damaged.read_bytes(),b"synthetic damage")
            result=wizard.apply(plan["ticket"],"create-portable-local-settings",True)
            self.assertTrue(result["browser_maintenance"]["profile_preserved"])
            browser.check_runtime(config)
            retained=Path(result["browser_maintenance"]["retained"])/"worker"
            self.assertEqual((retained/"owner-note.txt").read_bytes(),b"do not delete")
            self.assertEqual((retained/"server.cjs").read_bytes(),b"synthetic damage")
            self.assertEqual(marker.read_bytes(),b"synthetic profile data")
            with self.assertRaisesRegex(ValueError,"Disable Browser"):bm.remove(config)
            plan=wizard.preview({"topology":"local","enabled_modules":["core"]},wizard.state()["revision"])
            wizard.apply(plan["ticket"],"create-portable-local-settings",True)
            plan=wizard.preview({"topology":"local","enabled_modules":["core"]},wizard.state()["revision"],"remove")
            self.assertEqual(plan["browser_action"],"remove")
            self.assertTrue(worker.exists())
            with bm.WorkerLease(root):
                with self.assertRaisesRegex(WizardError,"in use"):
                    wizard.apply(plan["ticket"],"create-portable-local-settings",True)
            self.assertTrue(worker.exists())
            plan=wizard.preview({"topology":"local","enabled_modules":["core"]},wizard.state()["revision"],"remove")
            result=wizard.apply(plan["ticket"],"create-portable-local-settings",True)
            self.assertGreater(result["browser_maintenance"]["stock_files_removed"],100)
            self.assertFalse(worker.exists())
            self.assertEqual(marker.read_bytes(),b"synthetic profile data")
            self.assertEqual(read(config)["enabled_modules"],["core"])
            plan=wizard.preview(selection,wizard.state()["revision"])
            self.assertEqual(plan["browser_action"],"repair")
            result=wizard.apply(plan["ticket"],"create-portable-local-settings",True)
            self.assertTrue(result["browser_maintenance"]["profile_preserved"])
            browser.check_runtime(config)
            self.assertEqual(marker.read_bytes(),b"synthetic profile data")
            self.assertEqual((retained/"owner-note.txt").read_bytes(),b"do not delete")
            # Simulate failure of post-publish validation; prior bytes restored.
            damaged.write_bytes(b"rollback marker")
            with patch.object(browser,"check_runtime",side_effect=ValueError("injected verify failure")):
                with self.assertRaisesRegex(ValueError,"injected verify failure"):bm.repair(config)
            self.assertEqual(damaged.read_bytes(),b"rollback marker")
            self.assertEqual(marker.read_bytes(),b"synthetic profile data")

    def test_upgrade_receipt_and_preserve_workspace(self):
        from installers.safe_files import atomic_json,read_regular
        import hashlib
        with tempfile.TemporaryDirectory(prefix="blazar-browser-upgrade-") as temp:
            config=Path(temp)/"settings.json"
            chosen=copy.deepcopy(DEFAULTS);chosen["enabled_modules"].append("browser")
            write(config,chosen)
            root=browser.provision(config)
            receipt=root/"portable-browser.json"
            original=read_regular(receipt);old=json.loads(original);old["worker_version"]="0.4.2"
            atomic_json(receipt,old,hashlib.sha256(original).hexdigest())
            marker=root/"browser-workspaces/default/chrome-data/fixture-state"
            marker.write_bytes(b"preserve")
            with bm.profile_maintenance_lease(root):
                with self.assertRaisesRegex(ValueError,"reserved"):bm.repair(config)
            with patch.object(browser,"check_runtime",side_effect=ValueError("injected validation")):
                with self.assertRaisesRegex(ValueError,"injected validation"):bm.repair(config)
            self.assertEqual(json.loads(read_regular(receipt)),old)
            self.assertEqual(marker.read_bytes(),b"preserve")
            self.assertTrue(bm.repair(config)["profile_preserved"])
            self.assertEqual(json.loads(read_regular(receipt))["worker_version"],"0.4.3")
            self.assertEqual(marker.read_bytes(),b"preserve")
            browser.check_runtime(config)

    def test_no_foreign_or_legacy_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            config=Path(temp)/"settings.json";write(config,DEFAULTS)
            root=browser.state_root(config);root.mkdir()
            marker=root/"user-file";marker.write_text("keep",encoding="utf-8")
            with self.assertRaises((ValueError,OSError,InstallError)) as caught:
                bm.remove(config)
            self.assertIsNotNone(caught.exception)
            self.assertEqual(marker.read_text(encoding="utf-8"),"keep")

if __name__=="__main__":unittest.main()
